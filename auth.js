'use strict';

const { db, nowIso } = require('./db');
const { randomToken } = require('./security');

const SESSION_TTL_MS = (Number(process.env.SESSION_MINUTES) || 30) * 60 * 1000; // по умолчанию 30 минут скользящего тайм-аута

function createSession(adminId, ip, userAgent) {
  const id = randomToken(32);
  const csrfToken = randomToken(24);
  const now = Date.now();
  db.prepare(
    `INSERT INTO sessions (id, admin_id, csrf_token, ip, user_agent, created_at, expires_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  ).run(id, adminId, csrfToken, ip, userAgent || '', new Date(now).toISOString(), new Date(now + SESSION_TTL_MS).toISOString());
  return { id, csrfToken };
}

/** Возвращает сессию + данные админа, если сессия валидна и не истекла. Продлевает TTL (sliding). */
function getSession(sessionId) {
  if (!sessionId) return null;
  const row = db.prepare('SELECT * FROM sessions WHERE id = ?').get(sessionId);
  if (!row) return null;
  if (new Date(row.expires_at).getTime() < Date.now()) {
    db.prepare('DELETE FROM sessions WHERE id = ?').run(sessionId);
    return null;
  }
  // sliding expiration
  const newExpiry = new Date(Date.now() + SESSION_TTL_MS).toISOString();
  db.prepare('UPDATE sessions SET expires_at = ? WHERE id = ?').run(newExpiry, sessionId);

  const admin = db.prepare('SELECT id, username FROM admins WHERE id = ?').get(row.admin_id);
  if (!admin) return null;
  return { session: row, admin };
}

function destroySession(sessionId) {
  db.prepare('DELETE FROM sessions WHERE id = ?').run(sessionId);
}

function destroyAllSessionsForAdmin(adminId) {
  db.prepare('DELETE FROM sessions WHERE admin_id = ?').run(adminId);
}

/** Периодическая уборка истёкших сессий. */
function cleanupExpiredSessions() {
  db.prepare('DELETE FROM sessions WHERE expires_at < ?').run(new Date().toISOString());
}
setInterval(cleanupExpiredSessions, 10 * 60 * 1000).unref();

/* ---------------- Audit log ---------------- */

function logAction({ adminUsername, action, entityType, entityId, details, ip }) {
  db.prepare(
    `INSERT INTO audit_log (admin_username, action, entity_type, entity_id, details, ip, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  ).run(
    adminUsername || null,
    action,
    entityType || null,
    entityId != null ? String(entityId) : null,
    details ? String(details).slice(0, 2000) : null,
    ip || null,
    nowIso()
  );
}

function getAuditLog({ limit = 200, offset = 0 } = {}) {
  return db
    .prepare('SELECT * FROM audit_log ORDER BY id DESC LIMIT ? OFFSET ?')
    .all(limit, offset);
}

/**
 * Ретенция audit-лога (принцип минимизации данных): бесконечно растущий
 * журнал сам по себе становится персональными данными на хранении без
 * цели. По умолчанию храним 180 дней — этого достаточно для расследования
 * инцидента, но не превращает лог в вечный архив. Настраивается через
 * AUDIT_LOG_RETENTION_DAYS (0 — не удалять никогда).
 */
function purgeOldAuditLogs() {
  const days = Number(process.env.AUDIT_LOG_RETENTION_DAYS);
  if (!days || days <= 0) return; // 0 или не задано — ретенция выключена явно
  const cutoff = new Date(Date.now() - days * 24 * 60 * 60 * 1000).toISOString();
  db.prepare('DELETE FROM audit_log WHERE created_at < ?').run(cutoff);
}
setInterval(purgeOldAuditLogs, 24 * 60 * 60 * 1000).unref();
purgeOldAuditLogs(); // и сразу при старте — на случай, если сервер был выключен дольше суток

module.exports = {
  createSession,
  getSession,
  destroySession,
  destroyAllSessionsForAdmin,
  logAction,
  getAuditLog,
  purgeOldAuditLogs,
  SESSION_TTL_MS,
};
