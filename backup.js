'use strict';
/**
 * Безопасный бэкап SQLite-базы: используется встроенный backup() у
 * node:sqlite, который корректно снимает копию даже пока сервер работает
 * и пишет в WAL (в отличие от простого cp файла, что может дать
 * повреждённую копию при параллельной записи).
 *
 * Запуск: node scripts/backup.js
 * Cron-пример (каждый день в 3:15 ночи):
 *   15 3 * * *  cd /path/to/sirius-backend && node scripts/backup.js >> backups.log 2>&1
 *
 * Файлы складываются в ./data/backups/sirius-YYYY-MM-DDTHH-MM-SS.db и
 * старше BACKUP_KEEP_DAYS (по умолчанию 30) — удаляются автоматически.
 */
require('../lib/env')();
const path = require('node:path');
const fs = require('node:fs');
const { DatabaseSync } = require('node:sqlite');

const DATA_DIR = path.join(__dirname, '..', 'data');
const DB_PATH = process.env.DB_PATH || path.join(DATA_DIR, 'sirius.db');
const BACKUP_DIR = path.join(DATA_DIR, 'backups');
const KEEP_DAYS = Number(process.env.BACKUP_KEEP_DAYS) || 30;

if (!fs.existsSync(DB_PATH)) {
  console.error(`База данных не найдена по пути ${DB_PATH} — нечего бэкапить.`);
  process.exit(1);
}

fs.mkdirSync(BACKUP_DIR, { recursive: true, mode: 0o700 });

const stamp = new Date().toISOString().replace(/[:.]/g, '-');
const destPath = path.join(BACKUP_DIR, `sirius-${stamp}.db`);

const source = new DatabaseSync(DB_PATH, { readOnly: true });
source.exec(`VACUUM INTO '${destPath.replace(/'/g, "''")}'`);
source.close();
fs.chmodSync(destPath, 0o600);

console.log(`Бэкап создан: ${destPath} (${(fs.statSync(destPath).size / 1024).toFixed(1)} KB)`);

// Уборка старых бэкапов
const cutoff = Date.now() - KEEP_DAYS * 24 * 60 * 60 * 1000;
for (const file of fs.readdirSync(BACKUP_DIR)) {
  const full = path.join(BACKUP_DIR, file);
  const stat = fs.statSync(full);
  if (stat.mtimeMs < cutoff) {
    fs.unlinkSync(full);
    console.log(`Удалён старый бэкап (старше ${KEEP_DAYS} дней): ${file}`);
  }
}
