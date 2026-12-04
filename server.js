'use strict';
// Vsemuzyka auth server. Node 18+, no dependencies.
// Google + Telegram share one flow: the app asks /auth/start, opens the returned URL
// in the system browser, then polls /auth/poll until the server has confirmed the user.
// Email: 6-digit code, sent through the EmailJS REST API (swap sendMail() for nodemailer if you like).
const http = require('http');
const crypto = require('crypto');
const E = process.env;

const PORT = +E.PORT || 8787;
const BASE = (E.PUBLIC_URL || `http://localhost:${PORT}`).replace(/\/+$/, '');
const SECRET = E.AUTH_SECRET || '';
if (SECRET.length < 24) { console.error('Set AUTH_SECRET (24+ random characters)'); process.exit(1); }

const G_ID = E.GOOGLE_CLIENT_ID, G_SECRET = E.GOOGLE_CLIENT_SECRET;
const G_TOKEN_URL = E.GOOGLE_TOKEN_URL || 'https://oauth2.googleapis.com/token';
const TG_TOKEN = E.TELEGRAM_BOT_TOKEN, TG_BOT = (E.TELEGRAM_BOT_USERNAME || '').replace(/^@/, '');
const TG_API = E.TELEGRAM_API || 'https://api.telegram.org';
const DRY = E.EMAIL_DRY_RUN === '1';
const HAS_MAIL = DRY || !!(E.EMAILJS_SERVICE_ID && E.EMAILJS_TEMPLATE_ID && E.EMAILJS_PUBLIC_KEY);
const SESSION_MS = (+E.SESSION_DAYS || 30) * 864e5;

// ---------- tokens (stateless, HMAC-signed) ----------
const b64u = b => Buffer.from(b).toString('base64url');
const sign = s => crypto.createHmac('sha256', SECRET).update(s).digest('base64url');
const makeToken = user => { const p = b64u(JSON.stringify({ ...user, exp: Date.now() + SESSION_MS })); return p + '.' + sign(p); };
function readToken(t) {
  if (typeof t !== 'string') return null;
  const [p, s] = t.split('.');
  if (!p || !s) return null;
  const a = Buffer.from(s), b = Buffer.from(sign(p));
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try { const u = JSON.parse(Buffer.from(p, 'base64url')); return u.exp > Date.now() ? u : null; } catch { return null; }
}
const publicUser = u => ({ id: u.id, name: u.name, provider: u.provider, email: u.email, avatar: u.avatar, username: u.username });

// ---------- in-memory state ----------
const pending = new Map(); // start token -> {prov, st:'wait'|'ok'|'err', user, exp}
const codes = new Map();   // email -> {h, exp, tries, last}
const hits = new Map();    // rate-limit buckets
function limited(key, max, ms) {
  const now = Date.now(), a = (hits.get(key) || []).filter(t => now - t < ms);
  if (a.length >= max) { hits.set(key, a); return true; }
  a.push(now); hits.set(key, a); return false;
}
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of pending) if (v.exp < now) pending.delete(k);
  for (const [k, v] of codes) if (v.exp < now) codes.delete(k);
  for (const [k, v] of hits) if (!v.some(t => now - t < 36e5)) hits.delete(k);
}, 6e4).unref();

// ---------- http helpers ----------
const CORS = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'Content-Type, Authorization', 'Access-Control-Allow-Methods': 'GET, POST, OPTIONS' };
const json = (res, code, obj) => { res.writeHead(code, { ...CORS, 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }); res.end(JSON.stringify(obj)); };
const fail = (res, code, error) => json(res, code, { error });
const page = (res, code, title, text) => {
  res.writeHead(code, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(`<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>${title}</title>` +
    `<body style="margin:0;min-height:100vh;display:grid;place-items:center;background:#0b0912;color:#f3f4fb;font:16px system-ui;text-align:center">` +
    `<div style="padding:24px"><h1 style="font-size:24px">${title}</h1><p style="color:#a0a6bd">${text}</p></div>`);
};
function body(req) {
  return new Promise((ok, no) => {
    let s = '';
    req.on('data', c => { s += c; if (s.length > 4096) { no(new Error('big')); req.destroy(); } });
    req.on('end', () => { try { ok(s ? JSON.parse(s) : {}); } catch { no(new Error('json')); } });
    req.on('error', no);
  });
}
const clientIp = req => (E.TRUST_PROXY === '1' && String(req.headers['x-forwarded-for'] || '').split(',')[0].trim()) || req.socket.remoteAddress;

// ---------- Google ----------
function googleGo(q, res) {
  const t = q.get('t'), p = pending.get(t);
  if (!G_ID || !p || p.prov !== 'google' || p.st !== 'wait') return page(res, 400, 'Ссылка устарела', 'Вернитесь в приложение и начните вход заново.');
  const u = new URL('https://accounts.google.com/o/oauth2/v2/auth');
  u.search = new URLSearchParams({ client_id: G_ID, redirect_uri: BASE + '/auth/google/callback', response_type: 'code', scope: 'openid email profile', state: t, prompt: 'select_account' });
  res.writeHead(302, { Location: u.toString() }); res.end();
}
async function googleCallback(q, res) {
  const t = q.get('state'), p = pending.get(t);
  if (!p || p.prov !== 'google' || p.st !== 'wait') return page(res, 400, 'Ссылка устарела', 'Вернитесь в приложение и начните вход заново.');
  if (q.get('error') || !q.get('code')) { p.st = 'err'; return page(res, 400, 'Вход отменён', 'Можно закрыть эту вкладку.'); }
  try {
    const r = await fetch(G_TOKEN_URL, {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ code: q.get('code'), client_id: G_ID, client_secret: G_SECRET, redirect_uri: BASE + '/auth/google/callback', grant_type: 'authorization_code' })
    });
    const j = await r.json();
    if (!r.ok || !j.id_token) throw new Error(j.error || 'no id_token');
    // The id_token came straight from Google over TLS in exchange for our secret, so claims are trusted; we still check them.
    const c = JSON.parse(Buffer.from(j.id_token.split('.')[1], 'base64url'));
    if (c.aud !== G_ID || c.exp * 1000 < Date.now() || !/^(https:\/\/)?accounts\.google\.com$/.test(c.iss) || c.email_verified === false) throw new Error('bad id_token');
    p.user = { id: 'google:' + c.sub, name: c.name || c.email, email: c.email, avatar: c.picture, provider: 'google' };
    p.st = 'ok';
    page(res, 200, 'Готово ✅', 'Вернитесь в приложение — вход завершится сам.');
  } catch (e) {
    p.st = 'err'; console.error('google:', e.message);
    page(res, 500, 'Не удалось войти', 'Попробуйте ещё раз из приложения.');
  }
}

// ---------- Telegram (bot long polling; no domain / BotFather /setdomain needed) ----------
const tgSay = (chat_id, text) => fetch(`${TG_API}/bot${TG_TOKEN}/sendMessage`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ chat_id, text }) }).catch(() => {});
function onTelegram(m) {
  if (!m || !m.from || !m.chat || m.chat.type !== 'private') return;
  const mt = /^\/start\s+([\w-]{8,64})$/.exec((m.text || '').trim());
  if (!mt) return tgSay(m.chat.id, 'Нажмите «Войти через Telegram» в приложении Всемузыка — оно откроет этого бота с нужной ссылкой.');
  const p = pending.get(mt[1]);
  if (!p || p.prov !== 'telegram' || p.st !== 'wait' || p.exp < Date.now()) return tgSay(m.chat.id, 'Ссылка устарела. Вернитесь в приложение и нажмите вход ещё раз.');
  const f = m.from;
  p.user = { id: 'telegram:' + f.id, name: [f.first_name, f.last_name].filter(Boolean).join(' ') || f.username || 'id' + f.id, username: f.username, provider: 'telegram' };
  p.st = 'ok';
  tgSay(m.chat.id, 'Готово ✅ Вернитесь в приложение. Если вход начали не вы — просто проигнорируйте это сообщение.');
}
async function telegramLoop() {
  let off = 0;
  for (;;) {
    try {
      const r = await fetch(`${TG_API}/bot${TG_TOKEN}/getUpdates?timeout=25&offset=${off}&allowed_updates=${encodeURIComponent('["message"]')}`);
      const j = await r.json();
      if (!j.ok) throw new Error(j.description || 'getUpdates failed');
      for (const u of j.result) { off = u.update_id + 1; onTelegram(u.message); }
    } catch (e) { console.error('telegram:', e.message); await new Promise(r => setTimeout(r, 3000)); }
  }
}

// ---------- Email code (EmailJS REST) ----------
async function sendMail(to, code) {
  if (DRY) { console.log(`[dry-run] code for ${to}: ${code}`); return; }
  const r = await fetch('https://api.emailjs.com/api/v1.0/email/send', {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      service_id: E.EMAILJS_SERVICE_ID, template_id: E.EMAILJS_TEMPLATE_ID, user_id: E.EMAILJS_PUBLIC_KEY,
      accessToken: E.EMAILJS_PRIVATE_KEY, template_params: { to_email: to, code, app: 'Всемузыка' }
    })
  });
  if (!r.ok) throw new Error('emailjs ' + r.status + ' ' + await r.text());
}
const normEmail = s => { s = String(s || '').trim().toLowerCase(); return s.length <= 254 && /^[^\s@]{1,64}@[^\s@]+\.[^\s@]+$/.test(s) ? s : null; };
const codeHash = (email, code) => crypto.createHash('sha256').update(`${email}:${code}:${SECRET}`).digest();

// ---------- router ----------
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, BASE), path = url.pathname, q = url.searchParams, ip = clientIp(req);
  if (req.method === 'OPTIONS') { res.writeHead(204, CORS); return res.end(); }
  try {
    if (path === '/auth/config') return json(res, 200, { google: !!(G_ID && G_SECRET), telegram: !!(TG_TOKEN && TG_BOT), email: HAS_MAIL });

    if (path === '/auth/start' && req.method === 'POST') {
      if (limited('start:' + ip, 30, 36e5)) return fail(res, 429, 'Слишком много попыток, попробуйте позже');
      const prov = (await body(req)).provider;
      if (prov === 'google' && !(G_ID && G_SECRET)) return fail(res, 501, 'Вход через Google не настроен на сервере');
      if (prov === 'telegram' && !(TG_TOKEN && TG_BOT)) return fail(res, 501, 'Вход через Telegram не настроен на сервере');
      if (prov !== 'google' && prov !== 'telegram') return fail(res, 400, 'Неизвестный способ входа');
      const token = b64u(crypto.randomBytes(18)); // 24 chars, valid as a Telegram /start parameter
      pending.set(token, { prov, st: 'wait', exp: Date.now() + 5 * 6e4 });
      return json(res, 200, { token, url: prov === 'google' ? `${BASE}/auth/google/go?t=${token}` : `https://t.me/${TG_BOT}?start=${token}` });
    }
    if (path === '/auth/google/go') return googleGo(q, res);
    if (path === '/auth/google/callback') return googleCallback(q, res);

    if (path === '/auth/poll') {
      const t = q.get('t'), p = pending.get(t);
      if (!p || p.exp < Date.now()) { pending.delete(t); return json(res, 200, { status: 'expired' }); }
      if (p.st === 'wait') return json(res, 200, { status: 'wait' });
      pending.delete(t); // single use
      if (p.st === 'err') return json(res, 200, { status: 'error' });
      return json(res, 200, { status: 'ok', token: makeToken(p.user), user: publicUser(p.user) });
    }

    if (path === '/auth/email/request' && req.method === 'POST') {
      if (!HAS_MAIL) return fail(res, 501, 'Вход по почте не настроен на сервере');
      const email = normEmail((await body(req)).email);
      if (!email) return fail(res, 400, 'Проверьте адрес почты');
      if (limited('mail-ip:' + ip, 10, 36e5)) return fail(res, 429, 'Слишком много запросов, попробуйте позже');
      const old = codes.get(email);
      if (old && Date.now() - old.last < 6e4) return fail(res, 429, 'Код уже отправлен, повторите через минуту');
      const code = String(crypto.randomInt(0, 1e6)).padStart(6, '0');
      codes.set(email, { h: codeHash(email, code), exp: Date.now() + 10 * 6e4, tries: 0, last: Date.now() });
      try { await sendMail(email, code); } catch (e) { codes.delete(email); console.error('mail:', e.message); return fail(res, 502, 'Не удалось отправить письмо'); }
      return json(res, 200, { ok: true });
    }
    if (path === '/auth/email/verify' && req.method === 'POST') {
      if (limited('verify-ip:' + ip, 30, 36e5)) return fail(res, 429, 'Слишком много попыток, попробуйте позже');
      const b = await body(req), email = normEmail(b.email), c = email && codes.get(email);
      if (!c || c.exp < Date.now()) return fail(res, 400, 'Код истёк — запросите новый');
      if (++c.tries > 5) { codes.delete(email); return fail(res, 429, 'Слишком много неверных кодов — запросите новый'); }
      if (!/^\d{6}$/.test(String(b.code || '')) || !crypto.timingSafeEqual(c.h, codeHash(email, String(b.code)))) return fail(res, 400, 'Неверный код');
      codes.delete(email);
      const user = { id: 'email:' + email, name: email.split('@')[0], email, provider: 'email' };
      return json(res, 200, { token: makeToken(user), user: publicUser(user) });
    }

    if (path === '/auth/me') {
      const u = readToken((req.headers.authorization || '').replace(/^Bearer\s+/i, ''));
      return u ? json(res, 200, { user: publicUser(u) }) : fail(res, 401, 'Сессия недействительна');
    }
    fail(res, 404, 'Not found');
  } catch (e) {
    if (!res.headersSent) fail(res, 400, 'Некорректный запрос');
  }
});

server.listen(PORT, () => {
  console.log(`auth server on ${BASE} (port ${PORT}) — google:${!!(G_ID && G_SECRET)} telegram:${!!(TG_TOKEN && TG_BOT)} email:${HAS_MAIL}`);
  if (TG_TOKEN && TG_BOT) telegramLoop();
});
