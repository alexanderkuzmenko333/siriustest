'use strict';
/**
 * Блокировка одноразовых/временных почтовых доменов при регистрации.
 * Список намеренно компактный (самые распространённые сервисы) —
 * без внешних зависимостей и без сетевых запросов к сторонним спискам.
 * Можно расширить через .env (DISPOSABLE_EXTRA_DOMAINS=domain1,domain2).
 */

const BUILTIN_DISPOSABLE_DOMAINS = new Set([
  'mailinator.com', 'guerrillamail.com', 'guerrillamail.info', '10minutemail.com',
  '10minutemail.net', 'tempmail.com', 'temp-mail.org', 'throwawaymail.com',
  'yopmail.com', 'trashmail.com', 'getnada.com', 'maildrop.cc', 'dispostable.com',
  'fakeinbox.com', 'sharklasers.com', 'mailnesia.com', 'mintemail.com',
  'moakt.com', 'emailondeck.com', 'mohmal.com', 'tempinbox.com', 'spambog.com',
  'discard.email', 'discardmail.com', 'mailcatch.com', 'einrot.com',
  'byom.de', 'anonbox.net', 'burnermail.io', '33mail.com', 'tempr.email',
]);

function loadExtraDomains() {
  const extra = process.env.DISPOSABLE_EXTRA_DOMAINS || '';
  return extra.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
}

function isDisposableEmail(email) {
  const at = String(email || '').lastIndexOf('@');
  if (at === -1) return false;
  const domain = email.slice(at + 1).trim().toLowerCase();
  if (BUILTIN_DISPOSABLE_DOMAINS.has(domain)) return true;
  if (loadExtraDomains().includes(domain)) return true;
  return false;
}

module.exports = { isDisposableEmail };
