'use strict';
/**
 * Шифрование чувствительных полей "at rest" (AES-256-GCM), без внешних
 * зависимостей — только встроенный node:crypto.
 *
 * Честная граница возможностей: это шифрование ПОЛЕЙ (email, имя,
 * сообщение, TOTP-секрет), а не шифрование всего файла БД целиком
 * (для этого в реальном мире используют SQLCipher — нативное расширение,
 * которое нельзя поставить без npm/интернета). Для полной защиты диска
 * дополнительно включите шифрование тома на уровне хостинга (LUKS /
 * encrypted EBS / encrypted persistent disk) — это отдельный слой,
 * см. README.
 *
 * Формат хранения: base64(iv[12] || authTag[16] || ciphertext).
 * Ключ — DATA_ENCRYPTION_KEY из .env, 32 байта (64 hex-символа).
 */

const crypto = require('crypto');

function getKey() {
  const hex = process.env.DATA_ENCRYPTION_KEY;
  if (!hex || hex.length !== 64) {
    throw new Error(
      'DATA_ENCRYPTION_KEY не задан или имеет неверную длину (нужно ровно 64 hex-символа = 32 байта). ' +
      'Сгенерируйте: node -e "console.log(require(\'crypto\').randomBytes(32).toString(\'hex\'))"'
    );
  }
  return Buffer.from(hex, 'hex');
}

/** Шифрует строку. Возвращает base64-блоб для хранения в TEXT-колонке. */
function encryptField(plaintext) {
  if (plaintext === null || plaintext === undefined) return null;
  const key = getKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const enc = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return Buffer.concat([iv, authTag, enc]).toString('base64');
}

/** Расшифровывает блоб, созданный encryptField. Бросает исключение при подделке/повреждении. */
function decryptField(blobBase64) {
  if (blobBase64 === null || blobBase64 === undefined) return null;
  const key = getKey();
  const buf = Buffer.from(blobBase64, 'base64');
  const iv = buf.subarray(0, 12);
  const authTag = buf.subarray(12, 28);
  const ciphertext = buf.subarray(28);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(authTag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
}

/**
 * Детерминированный HMAC-хеш значения — нужен для точного поиска/дедупликации
 * (например "уже подписан этот email?") без расшифровки всей таблицы,
 * и без хранения значения в открытом виде. НЕ обратим.
 */
function lookupHash(value) {
  const key = getKey();
  return crypto.createHmac('sha256', key).update(String(value).toLowerCase().trim()).digest('hex');
}

module.exports = { encryptField, decryptField, lookupHash };
