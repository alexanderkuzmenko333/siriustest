'use strict';
/**
 * Криптографический модуль. Намеренно без внешних npm-зависимостей —
 * использует только встроенный модуль node:crypto.
 *
 * Пароли: scrypt (N=16384, r=8, p=1, keylen=64) + случайная соль на пользователя
 * + статичный "pepper" из переменной окружения (хранится отдельно от БД).
 * scrypt официально признан OWASP как равноценная Argon2id/bcrypt альтернатива
 * для хранения паролей при правильных параметрах стоимости.
 *
 * 2FA: TOTP по RFC 6238 (HMAC-SHA1, шаг 30 секунд, 6 цифр), совместим с
 * Google Authenticator / Authy / любым стандартным приложением-аутентификатором.
 */

const crypto = require('crypto');

const SCRYPT_PARAMS = { N: 16384, r: 8, p: 1 };
const KEY_LEN = 64;

function getPepper() {
  const pepper = process.env.PASSWORD_PEPPER;
  if (!pepper || pepper.length < 16) {
    throw new Error(
      'PASSWORD_PEPPER не задан или слишком короткий (нужно >=16 символов). ' +
      'Задайте его в .env — см. .env.example.'
    );
  }
  return pepper;
}

/** Хеширует пароль. Возвращает { hash, salt } — оба хранятся в БД как hex. */
function hashPassword(password) {
  const pepper = getPepper();
  const salt = crypto.randomBytes(16);
  const peppered = password + pepper;
  const derived = crypto.scryptSync(peppered, salt, KEY_LEN, SCRYPT_PARAMS);
  return { hash: derived.toString('hex'), salt: salt.toString('hex') };
}

/** Проверяет пароль против сохранённых hash/salt. Timing-safe сравнение. */
function verifyPassword(password, storedHashHex, storedSaltHex) {
  const pepper = getPepper();
  const salt = Buffer.from(storedSaltHex, 'hex');
  const peppered = password + pepper;
  const derived = crypto.scryptSync(peppered, salt, KEY_LEN, SCRYPT_PARAMS);
  const stored = Buffer.from(storedHashHex, 'hex');
  if (derived.length !== stored.length) return false;
  return crypto.timingSafeEqual(derived, stored);
}

/** Случайный токен для сессий/CSRF/setup-кодов (hex). */
function randomToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('hex');
}

/* ---------------- Base32 (RFC 4648) — нужен для TOTP-секретов ---------------- */

const B32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32Encode(buffer) {
  let bits = 0, value = 0, output = '';
  for (let i = 0; i < buffer.length; i++) {
    value = (value << 8) | buffer[i];
    bits += 8;
    while (bits >= 5) {
      output += B32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) output += B32_ALPHABET[(value << (5 - bits)) & 31];
  return output;
}

function base32Decode(str) {
  const clean = str.toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0, value = 0;
  const bytes = [];
  for (let i = 0; i < clean.length; i++) {
    const idx = B32_ALPHABET.indexOf(clean[i]);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

/* ---------------- TOTP (RFC 6238 / HOTP RFC 4226) ---------------- */

function generateTotpSecret() {
  return base32Encode(crypto.randomBytes(20)); // 160-bit secret, стандарт для TOTP
}

function hotp(secretBuffer, counter) {
  const buf = Buffer.alloc(8);
  // 64-bit big-endian counter
  buf.writeUInt32BE(Math.floor(counter / 2 ** 32), 0);
  buf.writeUInt32BE(counter % 2 ** 32, 4);
  const hmac = crypto.createHmac('sha1', secretBuffer).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0xf;
  const code =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(code % 1_000_000).padStart(6, '0');
}

function totpAt(base32Secret, timeStepSeconds = 30, unixSeconds = Date.now() / 1000) {
  const secretBuffer = base32Decode(base32Secret);
  const counter = Math.floor(unixSeconds / timeStepSeconds);
  return hotp(secretBuffer, counter);
}

/** Проверяет TOTP-код с окном допуска ±1 шаг (компенсация рассинхронизации часов). */
function verifyTotp(base32Secret, token, window = 1, timeStepSeconds = 30) {
  if (!/^\d{6}$/.test(String(token || ''))) return false;
  const now = Date.now() / 1000;
  for (let w = -window; w <= window; w++) {
    const expected = totpAt(base32Secret, timeStepSeconds, now + w * timeStepSeconds);
    if (crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(String(token)))) {
      return true;
    }
  }
  return false;
}

function buildOtpauthUrl(secretBase32, username, issuer = 'SiriuS Admin') {
  const label = encodeURIComponent(`${issuer}:${username}`);
  const params = new URLSearchParams({
    secret: secretBase32,
    issuer,
    algorithm: 'SHA1',
    digits: '6',
    period: '30',
  });
  return `otpauth://totp/${label}?${params.toString()}`;
}

/** Одноразовые резервные коды на случай утери устройства с 2FA. */
function generateBackupCodes(count = 8) {
  const codes = [];
  for (let i = 0; i < count; i++) {
    // формат XXXX-XXXX, только заглавные буквы/цифры, без похожих символов (0/O, 1/I)
    const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    let code = '';
    const bytes = crypto.randomBytes(8);
    for (let j = 0; j < 8; j++) {
      code += alphabet[bytes[j] % alphabet.length];
      if (j === 3) code += '-';
    }
    codes.push(code);
  }
  return codes;
}

function hashBackupCode(code) {
  // Резервные коды хешируем тем же scrypt-механизмом, что и пароли (с pepper).
  return hashPassword(code.toUpperCase());
}
function verifyBackupCode(code, hash, salt) {
  return verifyPassword(code.toUpperCase(), hash, salt);
}

module.exports = {
  hashPassword,
  verifyPassword,
  randomToken,
  base32Encode,
  base32Decode,
  generateTotpSecret,
  verifyTotp,
  totpAt,
  buildOtpauthUrl,
  generateBackupCodes,
  hashBackupCode,
  verifyBackupCode,
};
