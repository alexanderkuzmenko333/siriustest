'use strict';
/**
 * Хранилище данных: встроенный node:sqlite (Node >= 22.5), без внешних
 * зависимостей. Все запросы — через подготовленные выражения (prepared
 * statements), как того требует OWASP / п.4 нашего чек-листа безопасности.
 *
 * Принцип наименьших привилегий для файла БД: у SQLite нет понятия
 * "пользователь БД" как у Postgres/MySQL — это просто файл. Поэтому
 * "наименьшие привилегии" здесь реализованы через файловые права
 * доступа (chmod 600 — читать/писать может только владелец процесса).
 */

const path = require('path');
const fs = require('fs');
const { DatabaseSync } = require('node:sqlite');

const DATA_DIR = path.join(__dirname, '..', 'data');
if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });

const DB_PATH = process.env.DB_PATH || path.join(DATA_DIR, 'sirius.db');
const db = new DatabaseSync(DB_PATH);

// Принцип наименьших привилегий на уровне ФС: файл БД читаем/писать может
// только владелец процесса. SQLite не имеет ролей пользователей как
// Postgres/MySQL — это ближайший эквивалент для файловой БД.
try {
  fs.chmodSync(DB_PATH, 0o600);
} catch (e) { /* платформы без chmod (напр. некоторые контейнеры) — не критично */ }

db.exec('PRAGMA journal_mode = WAL;');
db.exec('PRAGMA foreign_keys = ON;');

db.exec(`
CREATE TABLE IF NOT EXISTS admins (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  password_salt TEXT NOT NULL,
  totp_secret_enc TEXT NOT NULL,
  totp_enabled INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS backup_codes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  admin_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  code_salt TEXT NOT NULL,
  used INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  admin_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  csrf_token TEXT NOT NULL,
  ip TEXT,
  user_agent TEXT,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  admin_username TEXT,
  action TEXT NOT NULL,
  entity_type TEXT,
  entity_id TEXT,
  details TEXT,
  ip TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS kv_store (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tickets (
  id TEXT PRIMARY KEY,
  city_ru TEXT NOT NULL,
  city_en TEXT NOT NULL,
  date TEXT NOT NULL,
  time TEXT NOT NULL,
  live INTEGER NOT NULL DEFAULT 0,
  coming_soon INTEGER NOT NULL DEFAULT 0,
  open_air INTEGER NOT NULL DEFAULT 0,
  show_program INTEGER NOT NULL DEFAULT 0,
  link TEXT DEFAULT '',
  sort_order INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS contacts (
  id TEXT PRIMARY KEY,
  label_ru TEXT NOT NULL,
  label_en TEXT NOT NULL,
  type TEXT NOT NULL,
  value TEXT NOT NULL,
  sort_order INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS products (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  sub TEXT DEFAULT '',
  price TEXT DEFAULT '',
  images TEXT NOT NULL DEFAULT '[]',
  oos INTEGER NOT NULL DEFAULT 0,
  sort_order INTEGER NOT NULL DEFAULT 0
);

-- email хранится дважды: email_enc (AES-256-GCM, для отображения/экспорта
-- админом) и email_hash (HMAC, необратимый — только для проверки дублей).
CREATE TABLE IF NOT EXISTS subscribers (
  id TEXT PRIMARY KEY,
  email_enc TEXT NOT NULL,
  email_hash TEXT NOT NULL UNIQUE,
  verified INTEGER NOT NULL DEFAULT 0,
  verify_token_hash TEXT,
  verify_expires TEXT,
  consent INTEGER NOT NULL DEFAULT 0,
  consent_at TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS leads (
  id TEXT PRIMARY KEY,
  name_enc TEXT DEFAULT '',
  email_enc TEXT DEFAULT '',
  message_enc TEXT DEFAULT '',
  consent INTEGER NOT NULL DEFAULT 0,
  consent_at TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS preorders (
  id TEXT PRIMARY KEY,
  product_id TEXT,
  product_name TEXT DEFAULT '',
  name_enc TEXT DEFAULT '',
  contact_enc TEXT DEFAULT '',
  comment_enc TEXT DEFAULT '',
  consent INTEGER NOT NULL DEFAULT 0,
  consent_at TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_admin ON sessions(admin_id);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at DESC);
`);

// Миграция: английские тексты и цена в долларах для карточек мерча.
// Безопасна для уже существующих баз — колонки добавляются только если их ещё нет.
{
  const productCols = db.prepare("PRAGMA table_info(products)").all().map((c) => c.name);
  for (const col of ['name_en', 'sub_en', 'price_en']) {
    if (!productCols.includes(col)) {
      db.exec(`ALTER TABLE products ADD COLUMN ${col} TEXT NOT NULL DEFAULT ''`);
    }
  }
  // Размеры товара: JSON-массив из S/M/L/XL/XXL. Пустой массив = товар без размера.
  if (!productCols.includes('sizes')) {
    db.exec(`ALTER TABLE products ADD COLUMN sizes TEXT NOT NULL DEFAULT '[]'`);
  }
}

// Миграция: тема обращения (ключ из фиксированного списка, см. LEAD_TOPICS в server.js).
// Это не персональные данные, поэтому хранится открытым текстом (удобно фильтровать).
{
  const leadCols = db.prepare("PRAGMA table_info(leads)").all().map((c) => c.name);
  if (!leadCols.includes('topic')) {
    db.exec(`ALTER TABLE leads ADD COLUMN topic TEXT NOT NULL DEFAULT ''`);
  }
}

// Права доступа к файлу БД: только владелец процесса (принцип наименьших
// привилегий для файлового хранилища — аналог отдельного пользователя БД
// с минимальными правами в "настоящих" СУБД).
for (const suffix of ['', '-wal', '-shm']) {
  const p = DB_PATH + suffix;
  if (fs.existsSync(p)) {
    try { fs.chmodSync(p, 0o600); } catch (e) { /* игнорируем на файловых системах без прав unix (напр. некоторые сетевые диски) */ }
  }
}

function nowIso() {
  return new Date().toISOString();
}

module.exports = { db, nowIso };
