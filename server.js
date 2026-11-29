'use strict';
require('./lib/env')();

const http = require('http');
const crypto = require('crypto');
const { db, nowIso } = require('./lib/db');
const sec = require('./lib/security');
const authLib = require('./lib/auth');
const cryptoField = require('./lib/crypto-field');
const { verifyTurnstile } = require('./lib/captcha');
const { isDisposableEmail } = require('./lib/disposable-domains');
const { sendTransactionalEmail } = require('./lib/mailer');
const {
  readJsonBody, parseCookies, setCookie, clearCookie,
  sendJson, applyCors, applySecurityHeaders, rateLimit, clientIp,
} = require('./lib/http-utils');

const PORT = process.env.PORT || 8787;
const SETUP_TOKEN = process.env.SETUP_TOKEN || '';
const COOKIE_NAME = 'sid';
const IP_ALLOWLIST = (process.env.ADMIN_IP_ALLOWLIST || '')
  .split(',').map((s) => s.trim()).filter(Boolean);

/* ============================================================
   Мелкие хелперы
   ============================================================ */

function uid(prefix) {
  return `${prefix}_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;
}

function csvEscape(val) {
  const s = String(val === null || val === undefined ? '' : val);
  return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
}
function toCsv(headers, rows) {
  return '\uFEFF' + [headers.join(','), ...rows.map((r) => r.map(csvEscape).join(','))].join('\r\n');
}

function ipAllowed(ip) {
  if (IP_ALLOWLIST.length === 0) return true; // allowlist выключен, если не задан
  return IP_ALLOWLIST.includes(ip);
}

/** Достаёт сессию из cookie. Возвращает {admin, session} или null. */
function requireSession(req) {
  const cookies = parseCookies(req);
  const sid = cookies[COOKIE_NAME];
  if (!sid) return null;
  return authLib.getSession(sid);
}

/** Для мутирующих запросов — сверка CSRF-токена (double-submit: cookie сессии + заголовок). */
function csrfOk(req, session) {
  const header = req.headers['x-csrf-token'];
  return !!header && header === session.csrf_token;
}

/* ============================================================
   Роутинг
   ============================================================ */

const routes = []; // { method, regex, keys, handler }

function route(method, pattern, handler) {
  const keys = [];
  const regexStr = pattern.replace(/:([a-zA-Z]+)/g, (_, key) => {
    keys.push(key);
    return '([^/]+)';
  });
  routes.push({ method, regex: new RegExp(`^${regexStr}$`), keys, handler });
}

async function dispatch(req, res) {
  const url = new URL(req.url, 'http://localhost');
  const pathname = url.pathname;

  applyCors(req, res);
  applySecurityHeaders(res);

  if (req.method === 'OPTIONS') {
    res.writeHead(204);
    res.end();
    return;
  }

  for (const r of routes) {
    if (r.method !== req.method) continue;
    const match = r.regex.exec(pathname);
    if (!match) continue;
    const params = {};
    r.keys.forEach((k, i) => { params[k] = decodeURIComponent(match[i + 1]); });
    try {
      await r.handler(req, res, params, url);
    } catch (e) {
      if (e.message === 'invalid_json') return sendJson(res, 400, { error: 'invalid_json' });
      if (e.message === 'payload_too_large') return sendJson(res, 413, { error: 'payload_too_large' });
      console.error('Unhandled error:', e);
      sendJson(res, 500, { error: 'internal_error' });
    }
    return;
  }
  sendJson(res, 404, { error: 'not_found' });
}

/* ============================================================
   AUTH: setup, login, logout, me
   ============================================================ */

route('POST', '/api/auth/setup', async (req, res) => {
  const body = await readJsonBody(req);
  const ip = clientIp(req);

  const existing = db.prepare('SELECT COUNT(*) AS n FROM admins').get();
  if (existing.n > 0) return sendJson(res, 403, { error: 'already_initialized' });

  if (!SETUP_TOKEN || body.setupToken !== SETUP_TOKEN) {
    return sendJson(res, 403, { error: 'invalid_setup_token' });
  }
  const { username, password } = body;
  if (!username || !password || password.length < 12) {
    return sendJson(res, 400, { error: 'weak_credentials', message: 'Пароль должен быть не короче 12 символов.' });
  }

  const { hash, salt } = sec.hashPassword(password);
  const totpSecret = sec.generateTotpSecret();
  const info = db.prepare(
    `INSERT INTO admins (username, password_hash, password_salt, totp_secret_enc, totp_enabled, created_at)
     VALUES (?, ?, ?, ?, 0, ?)`
  ).run(username, hash, salt, cryptoField.encryptField(totpSecret), nowIso());

  authLib.logAction({ adminUsername: username, action: 'admin_created', entityType: 'auth', ip });

  sendJson(res, 200, {
    ok: true,
    otpauthUrl: sec.buildOtpauthUrl(totpSecret, username, process.env.TOTP_ISSUER || 'SiriuS Admin'),
    secretBase32: totpSecret,
    message: 'Отсканируйте otpauthUrl / введите secretBase32 в приложение-аутентификатор, затем вызовите /api/auth/setup/confirm с кодом из приложения.',
  });
});

route('POST', '/api/auth/setup/confirm', async (req, res) => {
  const body = await readJsonBody(req);
  const ip = clientIp(req);
  const admin = db.prepare('SELECT * FROM admins WHERE username = ?').get(body.username || '');
  if (!admin || admin.totp_enabled) return sendJson(res, 400, { error: 'invalid_request' });

  const totpSecret = cryptoField.decryptField(admin.totp_secret_enc);
  if (!sec.verifyTotp(totpSecret, body.totpToken)) {
    return sendJson(res, 400, { error: 'invalid_totp_code' });
  }
  db.prepare('UPDATE admins SET totp_enabled = 1 WHERE id = ?').run(admin.id);

  const backupCodes = sec.generateBackupCodes(8);
  const insert = db.prepare(
    'INSERT INTO backup_codes (admin_id, code_hash, code_salt, used, created_at) VALUES (?, ?, ?, 0, ?)'
  );
  for (const code of backupCodes) {
    const { hash, salt } = sec.hashBackupCode(code);
    insert.run(admin.id, hash, salt, nowIso());
  }

  authLib.logAction({ adminUsername: admin.username, action: '2fa_enabled', entityType: 'auth', ip });
  sendJson(res, 200, {
    ok: true,
    backupCodes,
    message: 'Сохраните резервные коды в надёжном месте — каждый показывается только один раз.',
  });
});

route('POST', '/api/auth/login', async (req, res) => {
  const ip = clientIp(req);
  const body = await readJsonBody(req);
  const username = String(body.username || '').slice(0, 200);

  if (!ipAllowed(ip)) {
    authLib.logAction({ adminUsername: username, action: 'login_blocked_ip', entityType: 'auth', ip });
    return sendJson(res, 403, { error: 'ip_not_allowed' });
  }

  const rl = rateLimit(`login:${ip}:${username}`, { max: 5, windowMs: 15 * 60 * 1000 });
  if (!rl.allowed) {
    res.setHeader('Retry-After', String(rl.retryAfterSec));
    return sendJson(res, 429, { error: 'too_many_attempts', retryAfterSec: rl.retryAfterSec });
  }

  const admin = db.prepare('SELECT * FROM admins WHERE username = ?').get(username);
  const genericFail = () => {
    authLib.logAction({ adminUsername: username, action: 'login_failed', entityType: 'auth', ip });
    return sendJson(res, 401, { error: 'invalid_credentials' });
  };

  if (!admin) return genericFail();
  if (!sec.verifyPassword(String(body.password || ''), admin.password_hash, admin.password_salt)) {
    return genericFail();
  }
  if (!admin.totp_enabled) {
    return sendJson(res, 403, { error: '2fa_not_configured' });
  }

  let secondFactorOk = sec.verifyTotp(cryptoField.decryptField(admin.totp_secret_enc), body.totpToken);

  if (!secondFactorOk && body.backupCode) {
    const codes = db.prepare('SELECT * FROM backup_codes WHERE admin_id = ? AND used = 0').all(admin.id);
    const match = codes.find((c) => sec.verifyBackupCode(body.backupCode, c.code_hash, c.code_salt));
    if (match) {
      db.prepare('UPDATE backup_codes SET used = 1 WHERE id = ?').run(match.id);
      secondFactorOk = true;
      authLib.logAction({ adminUsername: username, action: 'backup_code_used', entityType: 'auth', ip });
    }
  }
  if (!secondFactorOk) return genericFail();

  db.prepare('UPDATE admins SET last_login_at = ? WHERE id = ?').run(nowIso(), admin.id);
  const { id: sessionId, csrfToken } = authLib.createSession(admin.id, ip, req.headers['user-agent']);
  const trustHttps = process.env.TRUST_HTTPS !== 'false';
  setCookie(res, COOKIE_NAME, sessionId, {
    maxAge: authLib.SESSION_TTL_MS / 1000,
    sameSite: trustHttps ? 'None' : 'Lax',
    secure: trustHttps,
  });

  authLib.logAction({ adminUsername: username, action: 'login_success', entityType: 'auth', ip });
  sendJson(res, 200, { ok: true, username: admin.username, csrfToken });
});

route('POST', '/api/auth/logout', async (req, res) => {
  const found = requireSession(req);
  if (found) {
    authLib.destroySession(found.session.id);
    authLib.logAction({ adminUsername: found.admin.username, action: 'logout', entityType: 'auth', ip: clientIp(req) });
  }
  clearCookie(res, COOKIE_NAME);
  sendJson(res, 200, { ok: true });
});

route('GET', '/api/auth/me', async (req, res) => {
  const found = requireSession(req);
  if (!found) return sendJson(res, 401, { error: 'not_authenticated' });
  sendJson(res, 200, { username: found.admin.username, csrfToken: found.session.csrf_token });
});

route('POST', '/api/auth/change-password', async (req, res) => {
  const found = requireSession(req);
  if (!found) return sendJson(res, 401, { error: 'not_authenticated' });
  if (!csrfOk(req, found.session)) return sendJson(res, 403, { error: 'invalid_csrf_token' });

  const ip = clientIp(req);
  const body = await readJsonBody(req);
  const admin = db.prepare('SELECT * FROM admins WHERE id = ?').get(found.admin.id);

  if (!sec.verifyPassword(String(body.currentPassword || ''), admin.password_hash, admin.password_salt)) {
    authLib.logAction({ adminUsername: admin.username, action: 'change_password_failed', entityType: 'auth', ip });
    return sendJson(res, 401, { error: 'invalid_current_password' });
  }
  if (!sec.verifyTotp(cryptoField.decryptField(admin.totp_secret_enc), body.totpToken)) {
    return sendJson(res, 401, { error: 'invalid_totp_code' });
  }
  const newPassword = String(body.newPassword || '');
  if (newPassword.length < 12) {
    return sendJson(res, 400, { error: 'weak_password', message: 'Новый пароль должен быть не короче 12 символов.' });
  }

  const { hash, salt } = sec.hashPassword(newPassword);
  db.prepare('UPDATE admins SET password_hash = ?, password_salt = ? WHERE id = ?').run(hash, salt, admin.id);

  // Регенерация сессий: убиваем ВСЕ существующие сессии этого админа (в т.ч. на других
  // устройствах), затем выдаём новую текущему запросу — старый sessionId становится
  // недействительным даже для того, кто его отправил.
  authLib.destroyAllSessionsForAdmin(admin.id);
  const { id: sessionId, csrfToken } = authLib.createSession(admin.id, ip, req.headers['user-agent']);
  const trustHttps = process.env.TRUST_HTTPS !== 'false';
  setCookie(res, COOKIE_NAME, sessionId, {
    maxAge: authLib.SESSION_TTL_MS / 1000,
    sameSite: trustHttps ? 'None' : 'Lax',
    secure: trustHttps,
  });

  authLib.logAction({ adminUsername: admin.username, action: 'password_changed', entityType: 'auth', ip });
  sendJson(res, 200, { ok: true, csrfToken });
});

/* ============================================================
   Admin-guard middleware (используется вручную в каждом защищённом роуте)
   ============================================================ */

function guard(req, res, { mutating = false } = {}) {
  const ip = clientIp(req);
  if (!ipAllowed(ip)) { sendJson(res, 403, { error: 'ip_not_allowed' }); return null; }
  const found = requireSession(req);
  if (!found) { sendJson(res, 401, { error: 'not_authenticated' }); return null; }
  if (mutating && !csrfOk(req, found.session)) {
    sendJson(res, 403, { error: 'invalid_csrf_token' });
    return null;
  }
  return found;
}

/* ============================================================
   AUDIT LOG (только чтение)
   ============================================================ */

route('GET', '/api/admin/audit-log', async (req, res, params, url) => {
  const found = guard(req, res);
  if (!found) return;
  const limit = Math.min(Number(url.searchParams.get('limit')) || 200, 1000);
  const rows = authLib.getAuditLog({ limit });
  authLib.logAction({ adminUsername: found.admin.username, action: 'view', entityType: 'audit_log', ip: clientIp(req) });
  sendJson(res, 200, { items: rows });
});

/* ============================================================
   ABOUT (единый JSON-блок)
   ============================================================ */

const DEFAULT_ABOUT = {
  title: { ru: 'Идеи, рождённые на грани света и тьмы.', en: 'Ideas born at the edge of light and dark.' },
  p1: { ru: '', en: '' }, p2: { ru: '', en: '' },
  quote: { ru: '', en: '' }, author: 'SIRIUS STAR PRODUCTION',
};

function getKv(key, fallback) {
  const row = db.prepare('SELECT value FROM kv_store WHERE key = ?').get(key);
  return row ? JSON.parse(row.value) : fallback;
}
function setKv(key, value) {
  db.prepare(
    `INSERT INTO kv_store (key, value, updated_at) VALUES (?, ?, ?)
     ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`
  ).run(key, JSON.stringify(value), nowIso());
}

route('GET', '/api/admin/about', async (req, res) => {
  const found = guard(req, res); if (!found) return;
  sendJson(res, 200, getKv('about', DEFAULT_ABOUT));
});
route('PUT', '/api/admin/about', async (req, res) => {
  const found = guard(req, res, { mutating: true }); if (!found) return;
  const body = await readJsonBody(req);
  setKv('about', body);
  authLib.logAction({ adminUsername: found.admin.username, action: 'update', entityType: 'about', ip: clientIp(req) });
  sendJson(res, 200, { ok: true });
});
// публичный read-only доступ — нужен фронтенду сайта, не только админке
route('GET', '/api/public/about', async (req, res) => {
  sendJson(res, 200, getKv('about', DEFAULT_ABOUT));
});

/* ============================================================
   GAMEPAGE — тексты страницы game.html (редактируются в админке)
   Все двуязычные поля хранятся как { ru, en }, plain-text (на сайте
   выводятся с экранированием, HTML внутри не исполняется).
   ============================================================ */

const GAMEPAGE_BI_KEYS = [
  'eyebrow', 'titleMain', 'titleAccent', 'sub', 'placeholderTitle', 'placeholderText',
  'dlEyebrow', 'dlTitle', 'dlButton',
  'cbEyebrow', 'cbTitle', 'cbP1', 'cbP2', 'cbP3', 'cbPhotoAlt',
  'pdfLabel', 'pdfMeta', 'pdfButton',
];
const DEFAULT_GAMEPAGE = {
  eyebrow: { ru: 'БРАУЗЕРНАЯ ИГРА', en: 'BROWSER GAME' },
  titleMain: { ru: 'Играй в', en: 'Play' },
  titleAccent: { ru: 'Pantheon of Light', en: 'Pantheon of Light' },
  sub: {
    ru: 'Игра прямо в облаке — без установки. Для тех, у кого трудности с интернетом, можно скачать оффлайн версию для Windows по ссылке под самой игрой.',
    en: 'Play right in the cloud — no installation needed. If you have trouble with your internet connection, you can download an offline Windows version using the link right below the game.',
  },
  placeholderTitle: { ru: 'Игра скоро здесь', en: 'Game coming soon' },
  placeholderText: { ru: 'Мы готовим запуск — загляните чуть позже.', en: 'We are preparing the launch — please check back soon.' },
  dlEyebrow: { ru: 'OFFLINE-ВЕРСИЯ', en: 'OFFLINE VERSION' },
  dlTitle: { ru: 'Версию игры на Windows можно получить по ссылке здесь', en: 'The Windows version of the game is available via this link' },
  dlButton: { ru: 'Скачать', en: 'Download' },
  cbEyebrow: { ru: 'VR-РЕЖИМ', en: 'VR MODE' },
  cbTitle: { ru: 'Пятый мир — в VR', en: 'The Fifth World — in VR' },
  cbP1: {
    ru: 'В пятом мире Вам будет полезен этот прибор. Для тех, кто испытывает трудности с покупкой пластикового VR-шлема, вот шаблон-чертёж, с которого вы можете сделать картонный VR-шлем для своего смартфона, найдя в интернете видео, как собрать своими руками Google Cardboard Glass. Чертёж прикреплён ниже в PDF файле.',
    en: 'In the fifth world, you will find this device useful. If you have trouble buying a plastic VR headset, here is a blueprint template you can use to make a cardboard VR headset for your smartphone — just find a video online showing how to build Google Cardboard glasses by hand. The blueprint is attached below as a PDF file.',
  },
  cbP2: { ru: 'Ссылка на программное обеспечение для VR на iOS и Android:', en: 'Link to the VR software for iOS and Android:' },
  cbP3: {
    ru: 'Также можно использовать VRidge для трансляции игры с компьютера на смартфон, превращая картонные очки в бюджетный аналог шлема виртуальной реальности.',
    en: 'You can also use VRidge to stream the game from your computer to your smartphone, turning cardboard glasses into a budget-friendly alternative to a virtual reality headset.',
  },
  cbPhotoAlt: { ru: 'Google Cardboard VR-очки со смартфоном', en: 'Google Cardboard VR glasses with a smartphone' },
  pdfLabel: { ru: 'Шаблон-Чертёж', en: 'Blueprint Template' },
  pdfMeta: { ru: 'PDF · Google Cardboard v1.2', en: 'PDF · Google Cardboard v1.2' },
  pdfButton: { ru: 'Скачать', en: 'Download' },
  cbLinkUrl: 'https://arvr.google.com/cardboard/',
};

function getGamepage() {
  const stored = getKv('gamepage', {});
  const out = {};
  for (const k of GAMEPAGE_BI_KEYS) {
    const v = stored[k] && typeof stored[k] === 'object' ? stored[k] : {};
    out[k] = {
      ru: typeof v.ru === 'string' ? v.ru : DEFAULT_GAMEPAGE[k].ru,
      en: typeof v.en === 'string' ? v.en : DEFAULT_GAMEPAGE[k].en,
    };
  }
  out.cbLinkUrl = typeof stored.cbLinkUrl === 'string' ? stored.cbLinkUrl : DEFAULT_GAMEPAGE.cbLinkUrl;
  return out;
}

route('GET', '/api/admin/gamepage', async (req, res) => {
  const found = guard(req, res); if (!found) return;
  sendJson(res, 200, getGamepage());
});
route('PUT', '/api/admin/gamepage', async (req, res) => {
  const found = guard(req, res, { mutating: true }); if (!found) return;
  const body = await readJsonBody(req);
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return sendJson(res, 400, { error: 'invalid_body' });
  }
  const clean = {};
  for (const k of GAMEPAGE_BI_KEYS) {
    const v = body[k] && typeof body[k] === 'object' ? body[k] : {};
    clean[k] = { ru: String(v.ru || '').slice(0, 3000), en: String(v.en || '').slice(0, 3000) };
  }
  // ссылка попадает в href — разрешаем только http(s), иначе возможен javascript:-URL
  const url = String(body.cbLinkUrl || '').trim().slice(0, 500);
  clean.cbLinkUrl = /^https?:\/\//i.test(url) ? url : '';
  setKv('gamepage', clean);
  authLib.logAction({ adminUsername: found.admin.username, action: 'update', entityType: 'gamepage', ip: clientIp(req) });
  sendJson(res, 200, { ok: true });
});
route('DELETE', '/api/admin/gamepage', async (req, res) => {
  const found = guard(req, res, { mutating: true }); if (!found) return;
  db.prepare('DELETE FROM kv_store WHERE key = ?').run('gamepage');
  authLib.logAction({ adminUsername: found.admin.username, action: 'reset', entityType: 'gamepage', ip: clientIp(req) });
  sendJson(res, 200, { ok: true });
});
route('GET', '/api/public/gamepage', async (req, res) => {
  sendJson(res, 200, getGamepage());
});

/* ============================================================
   LINKS (единый JSON-блок)
   ============================================================ */

const DEFAULT_LINKS = {
  tiktok: '#', beatport: '#', soundcloud: '#', youtubevideo: '#', yandexmusic: '#',
  vk: '#', vkvideo: '#', spotify: '#', youtubemusic: '#', vkmusic: '#',
  tickets: '#contact', merch: '', gamedownload: ''
};

route('GET', '/api/admin/links', async (req, res) => {
  const found = guard(req, res); if (!found) return;
  sendJson(res, 200, getKv('links', DEFAULT_LINKS));
});
route('PUT', '/api/admin/links', async (req, res) => {
  const found = guard(req, res, { mutating: true }); if (!found) return;
  const body = await readJsonBody(req);
  setKv('links', body);
  authLib.logAction({ adminUsername: found.admin.username, action: 'update', entityType: 'links', ip: clientIp(req) });
  sendJson(res, 200, { ok: true });
});
// публичный read-only доступ — нужен фронтенду сайта, не только админке
route('GET', '/api/public/links', async (req, res) => {
  sendJson(res, 200, getKv('links', DEFAULT_LINKS));
});

/* ============================================================
   TICKETS
   ============================================================ */

function ticketRowToJson(r) {
  return {
    id: r.id, city: { ru: r.city_ru, en: r.city_en }, date: r.date, time: r.time,
    live: !!r.live, comingSoon: !!r.coming_soon,
    openAir: !!r.open_air, showProgram: !!r.show_program,
    link: r.link || '',
  };
}

route('GET', '/api/admin/tickets', async (req, res) => {
  const found = guard(req, res); if (!found) return;
  const rows = db.prepare('SELECT * FROM tickets ORDER BY sort_order ASC').all();
  sendJson(res, 200, { items: rows.map(ticketRowToJson) });
});
route('GET', '/api/public/tickets', async (req, res) => {
  const rows = db.prepare('SELECT * FROM tickets ORDER BY sort_order ASC').all();
  sendJson(res, 200, { items: rows.map(ticketRowToJson) });
});
route('POST', '/api/admin/tickets', async (req, res) => {
  const found = guard(req, res, { mutating: true }); if (!found) return;
  const b = await readJsonBody(req);
  if (!b.city || !b.city.ru || !b.city.en || !b.date || !b.time) return sendJson(res, 400, { error: 'missing_fields' });
  const id = uid('tk');
  const maxOrder = db.prepare('SELECT COALESCE(MAX(sort_order), -1) AS m FROM tickets').get().m;
  db.prepare(
    `INSERT INTO tickets (id, city_ru, city_en, date, time, live, coming_soon, open_air, show_program, link, sort_order)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    id, b.city.ru, b.city.en, b.date, b.time,
    b.live ? 1 : 0, b.comingSoon ? 1 : 0, b.openAir ? 1 : 0, b.showProgram ? 1 : 0,
    b.link || '', maxOrder + 1
  );
  authLib.logAction({ adminUsername: found.admin.username, action: 'create', entityType: 'ticket', entityId: id, ip: clientIp(req) });
  sendJson(res, 201, { ok: true, id });
});
route('PUT', '/api/admin/tickets/:id', async (req, res, params) => {
  const found = guard(req, res, { mutating: true }); if (!found) return;
  const b = await readJsonBody(req);
  const existing = db.prepare('SELECT id FROM tickets WHERE id = ?').get(params.id);
  if (!existing) return sendJson(res, 404, { error: 'not_found' });
  db.prepare(
    `UPDATE tickets SET city_ru=?, city_en=?, date=?, time=?, live=?, coming_soon=?, open_air=?, show_program=?, link=? WHERE id=?`
  ).run(
    b.city.ru, b.city.en, b.date, b.time,
    b.live ? 1 : 0, b.comingSoon ? 1 : 0, b.openAir ? 1 : 0, b.showProgram ? 1 : 0,
    b.link || '', params.id
  );
  authLib.logAction({ adminUsername: found.admin.username, action: 'update', entityType: 'ticket', entityId: params.id, ip: clientIp(req) });
  sendJson(res, 200, { ok: true });
});
route('DELETE', '/api/admin/tickets/:id', async (req, res, params) => {
  const found = guard(req, res, { mutating: true }); if (!found) return;
  db.prepare('DELETE FROM tickets WHERE id = ?').run(params.id);
  authLib.logAction({ adminUsername: found.admin.username, action: 'delete', entityType: 'ticket', entityId: params.id, ip: clientIp(req) });
  sendJson(res, 200, { ok: true });
});

/* ============================================================
   CONTACTS
   ============================================================ */

function contactRowToJson(r) {
  return { id: r.id, label: { ru: r.label_ru, en: r.label_en }, type: r.type, value: r.value };
}

route('GET', '/api/admin/contacts', async (req, res) => {
  const found = guard(req, res); if (!found) return;
  const rows = db.prepare('SELECT * FROM contacts ORDER BY sort_order ASC').all();
  sendJson(res, 200, { items: rows.map(contactRowToJson) });
});
route('GET', '/api/public/contacts', async (req, res) => {
  const rows = db.prepare('SELECT * FROM contacts ORDER BY sort_order ASC').all();
  sendJson(res, 200, { items: rows.map(contactRowToJson) });
});
route('POST', '/api/admin/contacts', async (req, res) => {
  const found = guard(req, res, { mutating: true }); if (!found) return;
  const b = await readJsonBody(req);
  if (!b.label || !b.label.ru || !b.label.en || !b.value || !b.type) return sendJson(res, 400, { error: 'missing_fields' });
  const id = uid('ct');
  const maxOrder = db.prepare('SELECT COALESCE(MAX(sort_order), -1) AS m FROM contacts').get().m;
  db.prepare(
    'INSERT INTO contacts (id, label_ru, label_en, type, value, sort_order) VALUES (?, ?, ?, ?, ?, ?)'
  ).run(id, b.label.ru, b.label.en, b.type, b.value, maxOrder + 1);
  authLib.logAction({ adminUsername: found.admin.username, action: 'create', entityType: 'contact', entityId: id, ip: clientIp(req) });
  sendJson(res, 201, { ok: true, id });
});
route('PUT', '/api/admin/contacts/:id', async (req, res, params) => {
  const found = guard(req, res, { mutating: true }); if (!found) return;
  const b = await readJsonBody(req);
  const existing = db.prepare('SELECT id FROM contacts WHERE id = ?').get(params.id);
  if (!existing) return sendJson(res, 404, { error: 'not_found' });
  db.prepare('UPDATE contacts SET label_ru=?, label_en=?, type=?, value=? WHERE id=?')
    .run(b.label.ru, b.label.en, b.type, b.value, params.id);
  authLib.logAction({ adminUsername: found.admin.username, action: 'update', entityType: 'contact', entityId: params.id, ip: clientIp(req) });
  sendJson(res, 200, { ok: true });
});
route('DELETE', '/api/admin/contacts/:id', async (req, res, params) => {
  const found = guard(req, res, { mutating: true }); if (!found) return;
  db.prepare('DELETE FROM contacts WHERE id = ?').run(params.id);
  authLib.logAction({ adminUsername: found.admin.username, action: 'delete', entityType: 'contact', entityId: params.id, ip: clientIp(req) });
  sendJson(res, 200, { ok: true });
});

/* ============================================================
   PRODUCTS
   ============================================================ */

// Допустимые размеры одежды. Порядок = порядок показа в выпадающем списке.
// Пустой массив sizes у товара означает «товар без размера».
const PRODUCT_SIZES = ['S', 'M', 'L', 'XL', 'XXL'];

function sanitizeSizes(input) {
  const arr = Array.isArray(input) ? input : [];
  const wanted = new Set(arr.map((x) => String(x).trim().toUpperCase()));
  return PRODUCT_SIZES.filter((s) => wanted.has(s));
}

function parseSizes(raw) {
  try { return sanitizeSizes(JSON.parse(raw || '[]')); } catch (e) { return []; }
}

function productRowToJson(r) {
  return {
    id: r.id, name: r.name, sub: r.sub, price: r.price,
    nameEn: r.name_en || '', subEn: r.sub_en || '', priceEn: r.price_en || '',
    images: JSON.parse(r.images || '[]'), oos: !!r.oos,
    sizes: parseSizes(r.sizes),
  };
}

route('GET', '/api/admin/products', async (req, res) => {
  const found = guard(req, res); if (!found) return;
  const rows = db.prepare('SELECT * FROM products ORDER BY sort_order ASC').all();
  sendJson(res, 200, { items: rows.map(productRowToJson) });
});
route('GET', '/api/public/products', async (req, res) => {
  const rows = db.prepare('SELECT * FROM products ORDER BY sort_order ASC').all();
  sendJson(res, 200, { items: rows.map(productRowToJson) });
});
route('POST', '/api/admin/products', async (req, res) => {
  const found = guard(req, res, { mutating: true }); if (!found) return;
  const b = await readJsonBody(req, 12_000_000);
  if (!b.name) return sendJson(res, 400, { error: 'missing_fields' });
  const id = uid('pr');
  const maxOrder = db.prepare('SELECT COALESCE(MAX(sort_order), -1) AS m FROM products').get().m;
  db.prepare(
    'INSERT INTO products (id, name, sub, price, name_en, sub_en, price_en, images, oos, sizes, sort_order) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
  ).run(id, b.name, b.sub || '', b.price || '', String(b.nameEn || '').slice(0, 300), String(b.subEn || '').slice(0, 300), String(b.priceEn || '').slice(0, 100), JSON.stringify(b.images || []), b.oos ? 1 : 0, JSON.stringify(sanitizeSizes(b.sizes)), maxOrder + 1);
  authLib.logAction({ adminUsername: found.admin.username, action: 'create', entityType: 'product', entityId: id, ip: clientIp(req) });
  sendJson(res, 201, { ok: true, id });
});
route('PUT', '/api/admin/products/:id', async (req, res, params) => {
  const found = guard(req, res, { mutating: true }); if (!found) return;
  const b = await readJsonBody(req, 12_000_000);
  const existing = db.prepare('SELECT id, sizes FROM products WHERE id = ?').get(params.id);
  if (!existing) return sendJson(res, 404, { error: 'not_found' });
  // Если клиент не прислал sizes (старая версия страницы) — не затираем сохранённые размеры.
  const sizes = b.sizes === undefined ? parseSizes(existing.sizes) : sanitizeSizes(b.sizes);
  db.prepare('UPDATE products SET name=?, sub=?, price=?, name_en=?, sub_en=?, price_en=?, images=?, oos=?, sizes=? WHERE id=?')
    .run(b.name, b.sub || '', b.price || '', String(b.nameEn || '').slice(0, 300), String(b.subEn || '').slice(0, 300), String(b.priceEn || '').slice(0, 100), JSON.stringify(b.images || []), b.oos ? 1 : 0, JSON.stringify(sizes), params.id);
  authLib.logAction({ adminUsername: found.admin.username, action: 'update', entityType: 'product', entityId: params.id, ip: clientIp(req) });
  sendJson(res, 200, { ok: true });
});
route('DELETE', '/api/admin/products/:id', async (req, res, params) => {
  const found = guard(req, res, { mutating: true }); if (!found) return;
  db.prepare('DELETE FROM products WHERE id = ?').run(params.id);
  authLib.logAction({ adminUsername: found.admin.username, action: 'delete', entityType: 'product', entityId: params.id, ip: clientIp(req) });
  sendJson(res, 200, { ok: true });
});

/* ============================================================
   SUBSCRIBERS (Рассылка)
   ============================================================ */

function subscriberRowToJson(r) {
  return {
    id: r.id,
    email: cryptoField.decryptField(r.email_enc),
    verified: !!r.verified,
    consent: !!r.consent,
    createdAt: r.created_at,
  };
}

route('POST', '/api/public/subscribe', async (req, res) => {
  const ip = clientIp(req);
  const rl = rateLimit(`subscribe:${ip}`, { max: 10, windowMs: 60 * 60 * 1000 });
  if (!rl.allowed) return sendJson(res, 429, { error: 'too_many_requests' });

  const b = await readJsonBody(req);
  const email = String(b.email || '').trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return sendJson(res, 400, { error: 'invalid_email' });
  if (!b.consent) return sendJson(res, 400, { error: 'consent_required' });
  if (isDisposableEmail(email)) return sendJson(res, 400, { error: 'disposable_email' });

  const captcha = await verifyTurnstile(b.turnstileToken, ip);
  if (!captcha.ok) return sendJson(res, 400, { error: 'captcha_failed' });

  const emailHash = cryptoField.lookupHash(email);
  const existing = db.prepare('SELECT id, verified FROM subscribers WHERE email_hash = ?').get(emailHash);
  if (existing) {
    // Не сообщаем, что email уже есть в базе (защита от enumeration) —
    // просто отвечаем так же, как при успешной новой подписке.
    return sendJson(res, 201, { ok: true });
  }

  const verifyToken = crypto.randomBytes(24).toString('hex');
  const verifyTokenHash = cryptoField.lookupHash(verifyToken);
  const verifyExpires = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
  const id = uid('sub');

  db.prepare(
    `INSERT INTO subscribers (id, email_enc, email_hash, verified, verify_token_hash, verify_expires, consent, consent_at, created_at)
     VALUES (?, ?, ?, 0, ?, ?, 1, ?, ?)`
  ).run(id, cryptoField.encryptField(email), emailHash, verifyTokenHash, verifyExpires, nowIso(), nowIso());

  const siteUrl = process.env.PUBLIC_API_URL || `http://localhost:${PORT}`;
  const verifyUrl = `${siteUrl}/api/public/subscribe/verify?token=${verifyToken}`;
  await sendTransactionalEmail({
    to: email,
    subject: 'Подтвердите подписку на новости SiriuS',
    html: `<p>Спасибо за подписку! Подтвердите email, перейдя по ссылке:</p><p><a href="${verifyUrl}">${verifyUrl}</a></p><p>Ссылка действительна 24 часа. Если вы не подписывались — просто проигнорируйте это письмо.</p>`,
  });

  sendJson(res, 201, { ok: true });
});

route('GET', '/api/public/subscribe/verify', async (req, res, params, url) => {
  const token = url.searchParams.get('token') || '';
  const tokenHash = cryptoField.lookupHash(token);
  const row = db.prepare('SELECT * FROM subscribers WHERE verify_token_hash = ?').get(tokenHash);

  const html = (title, text) =>
    `<!DOCTYPE html><html lang="ru"><meta charset="utf-8"><title>${title}</title>
     <body style="font-family:sans-serif;background:#08080c;color:#eee;display:flex;height:100vh;align-items:center;justify-content:center;">
     <div style="text-align:center;max-width:420px;"><h2>${title}</h2><p>${text}</p></div></body></html>`;

  if (!row || !row.verify_expires || new Date(row.verify_expires).getTime() < Date.now()) {
    res.setHeader('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'");
    res.writeHead(400, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(html('Ссылка недействительна', 'Срок действия ссылки истёк или она уже была использована.'));
  }
  db.prepare('UPDATE subscribers SET verified = 1, verify_token_hash = NULL, verify_expires = NULL WHERE id = ?').run(row.id);
  res.setHeader('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'");
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(html('Email подтверждён ✓', 'Спасибо! Вы подписаны на новости SiriuS.'));
});

route('GET', '/api/admin/subscribers', async (req, res) => {
  const found = guard(req, res); if (!found) return;
  const rows = db.prepare('SELECT * FROM subscribers ORDER BY created_at DESC').all();
  authLib.logAction({ adminUsername: found.admin.username, action: 'view', entityType: 'subscribers', ip: clientIp(req) });
  sendJson(res, 200, { items: rows.map(subscriberRowToJson) });
});
route('GET', '/api/admin/subscribers/export.csv', async (req, res) => {
  const found = guard(req, res); if (!found) return;
  const rows = db.prepare('SELECT * FROM subscribers ORDER BY created_at DESC').all();
  authLib.logAction({ adminUsername: found.admin.username, action: 'export_csv', entityType: 'subscribers', ip: clientIp(req) });
  const items = rows.map(subscriberRowToJson);
  const csv = toCsv(['Email', 'Verified', 'Date'], items.map((r) => [r.email, r.verified ? 'yes' : 'no', r.createdAt]));
  res.writeHead(200, { 'Content-Type': 'text/csv; charset=utf-8', 'Content-Disposition': 'attachment; filename="subscribers.csv"' });
  res.end(csv);
});
route('DELETE', '/api/admin/subscribers/:id', async (req, res, params) => {
  const found = guard(req, res, { mutating: true }); if (!found) return;
  db.prepare('DELETE FROM subscribers WHERE id = ?').run(params.id);
  authLib.logAction({ adminUsername: found.admin.username, action: 'delete', entityType: 'subscriber', entityId: params.id, ip: clientIp(req) });
  sendJson(res, 200, { ok: true });
});
route('DELETE', '/api/admin/subscribers', async (req, res) => {
  const found = guard(req, res, { mutating: true }); if (!found) return;
  db.prepare('DELETE FROM subscribers').run();
  authLib.logAction({ adminUsername: found.admin.username, action: 'clear_all', entityType: 'subscribers', ip: clientIp(req) });
  sendJson(res, 200, { ok: true });
});

/* ============================================================
   LEADS / Обращения
   ============================================================ */

// Темы обращения (значение — стабильный ключ, не зависит от языка интерфейса).
// Подписи для CSV-выгрузки — на русском.
const LEAD_TOPICS = {
  volunteering: 'Волонтерство',
  collaboration: 'Музыкальная коллаборация',
  venue: 'Музыкальная площадка',
  partnership: 'Партнерство',
  filming: 'Съемки',
  other: 'Прочее',
};

function leadRowToJson(r) {
  return {
    id: r.id,
    topic: LEAD_TOPICS[r.topic] ? r.topic : '',
    name: cryptoField.decryptField(r.name_enc),
    email: cryptoField.decryptField(r.email_enc),
    message: cryptoField.decryptField(r.message_enc),
    consent: !!r.consent,
    createdAt: r.created_at,
  };
}

route('POST', '/api/public/leads', async (req, res) => {
  const ip = clientIp(req);
  const rl = rateLimit(`leads:${ip}`, { max: 10, windowMs: 60 * 60 * 1000 });
  if (!rl.allowed) return sendJson(res, 429, { error: 'too_many_requests' });

  const b = await readJsonBody(req);
  const name = String(b.name || '').trim().slice(0, 200);
  const email = String(b.email || '').trim().slice(0, 200);
  const message = String(b.message || '').trim().slice(0, 5000);
  const topic = String(b.topic || '').trim();
  // Все поля формы обязательны: имя, email, тема, сообщение.
  if (!name || !email || !topic || !message) return sendJson(res, 400, { error: 'missing_fields' });
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return sendJson(res, 400, { error: 'invalid_email' });
  // Тема — только из фиксированного списка.
  if (!Object.prototype.hasOwnProperty.call(LEAD_TOPICS, topic)) return sendJson(res, 400, { error: 'invalid_topic' });
  if (!b.consent) return sendJson(res, 400, { error: 'consent_required' });

  const captcha = await verifyTurnstile(b.turnstileToken, ip);
  if (!captcha.ok) return sendJson(res, 400, { error: 'captcha_failed' });

  db.prepare(
    `INSERT INTO leads (id, topic, name_enc, email_enc, message_enc, consent, consent_at, created_at)
     VALUES (?, ?, ?, ?, ?, 1, ?, ?)`
  ).run(uid('lead'), topic, cryptoField.encryptField(name), cryptoField.encryptField(email), cryptoField.encryptField(message), nowIso(), nowIso());
  sendJson(res, 201, { ok: true });
});

route('GET', '/api/admin/leads', async (req, res) => {
  const found = guard(req, res); if (!found) return;
  const rows = db.prepare('SELECT * FROM leads ORDER BY created_at DESC').all();
  authLib.logAction({ adminUsername: found.admin.username, action: 'view', entityType: 'leads', ip: clientIp(req) });
  sendJson(res, 200, { items: rows.map(leadRowToJson) });
});
route('GET', '/api/admin/leads/export.csv', async (req, res) => {
  const found = guard(req, res); if (!found) return;
  const rows = db.prepare('SELECT * FROM leads ORDER BY created_at DESC').all();
  authLib.logAction({ adminUsername: found.admin.username, action: 'export_csv', entityType: 'leads', ip: clientIp(req) });
  const items = rows.map(leadRowToJson);
  const csv = toCsv(['Topic', 'Name', 'Email', 'Message', 'Date'], items.map((r) => [LEAD_TOPICS[r.topic] || '', r.name, r.email, r.message, r.createdAt]));
  res.writeHead(200, { 'Content-Type': 'text/csv; charset=utf-8', 'Content-Disposition': 'attachment; filename="leads.csv"' });
  res.end(csv);
});
route('DELETE', '/api/admin/leads/:id', async (req, res, params) => {
  const found = guard(req, res, { mutating: true }); if (!found) return;
  db.prepare('DELETE FROM leads WHERE id = ?').run(params.id);
  authLib.logAction({ adminUsername: found.admin.username, action: 'delete', entityType: 'lead', entityId: params.id, ip: clientIp(req) });
  sendJson(res, 200, { ok: true });
});
route('DELETE', '/api/admin/leads', async (req, res) => {
  const found = guard(req, res, { mutating: true }); if (!found) return;
  db.prepare('DELETE FROM leads').run();
  authLib.logAction({ adminUsername: found.admin.username, action: 'clear_all', entityType: 'leads', ip: clientIp(req) });
  sendJson(res, 200, { ok: true });
});

/* ============================================================
   PREORDERS (предзаказ товара "нет в наличии")
   ============================================================ */

function preorderRowToJson(r) {
  return {
    id: r.id,
    productId: r.product_id,
    productName: r.product_name,
    name: cryptoField.decryptField(r.name_enc),
    contact: cryptoField.decryptField(r.contact_enc),
    comment: cryptoField.decryptField(r.comment_enc),
    consent: !!r.consent,
    createdAt: r.created_at,
  };
}

route('POST', '/api/public/preorders', async (req, res) => {
  const ip = clientIp(req);
  const rl = rateLimit(`preorder:${ip}`, { max: 10, windowMs: 60 * 60 * 1000 });
  if (!rl.allowed) return sendJson(res, 429, { error: 'too_many_requests' });

  const b = await readJsonBody(req);
  const name = String(b.name || '').trim().slice(0, 200);
  const contact = String(b.contact || '').trim().slice(0, 200);
  const comment = String(b.comment || '').trim().slice(0, 2000);
  const productId = String(b.productId || '').trim().slice(0, 200);
  const productName = String(b.productName || '').trim().slice(0, 300);
  if (!name || !contact) return sendJson(res, 400, { error: 'missing_fields' });
  if (!b.consent) return sendJson(res, 400, { error: 'consent_required' });

  const captcha = await verifyTurnstile(b.turnstileToken, ip);
  if (!captcha.ok) return sendJson(res, 400, { error: 'captcha_failed' });

  db.prepare(
    `INSERT INTO preorders (id, product_id, product_name, name_enc, contact_enc, comment_enc, consent, consent_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)`
  ).run(
    uid('po'), productId, productName,
    cryptoField.encryptField(name), cryptoField.encryptField(contact), cryptoField.encryptField(comment),
    nowIso(), nowIso()
  );
  sendJson(res, 201, { ok: true });
});

route('GET', '/api/admin/preorders', async (req, res) => {
  const found = guard(req, res); if (!found) return;
  const rows = db.prepare('SELECT * FROM preorders ORDER BY created_at DESC').all();
  authLib.logAction({ adminUsername: found.admin.username, action: 'view', entityType: 'preorders', ip: clientIp(req) });
  sendJson(res, 200, { items: rows.map(preorderRowToJson) });
});
route('GET', '/api/admin/preorders/export.csv', async (req, res) => {
  const found = guard(req, res); if (!found) return;
  const rows = db.prepare('SELECT * FROM preorders ORDER BY created_at DESC').all();
  authLib.logAction({ adminUsername: found.admin.username, action: 'export_csv', entityType: 'preorders', ip: clientIp(req) });
  const items = rows.map(preorderRowToJson);
  const csv = toCsv(
    ['Product', 'Name', 'Contact', 'Comment', 'Date'],
    items.map((r) => [r.productName, r.name, r.contact, r.comment, r.createdAt])
  );
  res.writeHead(200, { 'Content-Type': 'text/csv; charset=utf-8', 'Content-Disposition': 'attachment; filename="preorders.csv"' });
  res.end(csv);
});
route('DELETE', '/api/admin/preorders/:id', async (req, res, params) => {
  const found = guard(req, res, { mutating: true }); if (!found) return;
  db.prepare('DELETE FROM preorders WHERE id = ?').run(params.id);
  authLib.logAction({ adminUsername: found.admin.username, action: 'delete', entityType: 'preorder', entityId: params.id, ip: clientIp(req) });
  sendJson(res, 200, { ok: true });
});
route('DELETE', '/api/admin/preorders', async (req, res) => {
  const found = guard(req, res, { mutating: true }); if (!found) return;
  db.prepare('DELETE FROM preorders').run();
  authLib.logAction({ adminUsername: found.admin.username, action: 'clear_all', entityType: 'preorders', ip: clientIp(req) });
  sendJson(res, 200, { ok: true });
});

/* ============================================================
   Health check
   ============================================================ */
route('GET', '/api/health', async (req, res) => sendJson(res, 200, { ok: true, time: nowIso() }));

/* ============================================================
   Запуск сервера
   ============================================================ */

const server = http.createServer((req, res) => {
  dispatch(req, res).catch((e) => {
    console.error(e);
    if (!res.headersSent) sendJson(res, 500, { error: 'internal_error' });
  });
});

if (require.main === module) {
  server.listen(PORT, () => {
    console.log(`SiriuS admin backend listening on port ${PORT}`);
  });
}

module.exports = { server };
