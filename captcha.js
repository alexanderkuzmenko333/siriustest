'use strict';
/**
 * Проверка Cloudflare Turnstile CAPTCHA на сервере.
 * Использует встроенный fetch (Node >= 18) — без внешних зависимостей.
 *
 * Честная граница: если TURNSTILE_SECRET_KEY не задан в .env, проверка
 * пропускается (возвращает ok=true), чтобы сайт не блокировался "из
 * коробки" до того, как вы заведёте ключи на dash.cloudflare.com/turnstile.
 * Как только секрет задан — проверка становится обязательной, отсутствие
 * токена от фронтенда автоматически отклоняется.
 */

let warnedOnce = false;

async function verifyTurnstile(token, remoteIp) {
  const secret = process.env.TURNSTILE_SECRET_KEY;
  if (!secret) {
    if (!warnedOnce) {
      console.warn(
        '[captcha] TURNSTILE_SECRET_KEY не задан — проверка CAPTCHA ОТКЛЮЧЕНА. ' +
        'Это нормально для локальной разработки, но перед продакшеном задайте ключ в .env.'
      );
      warnedOnce = true;
    }
    return { ok: true, skipped: true };
  }
  if (!token) return { ok: false, reason: 'missing_token' };

  try {
    const params = new URLSearchParams({ secret, response: token });
    if (remoteIp) params.set('remoteip', remoteIp);

    const res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: params.toString(),
    });
    const data = await res.json();
    return { ok: !!data.success, reason: data.success ? null : (data['error-codes'] || []).join(',') };
  } catch (e) {
    console.error('[captcha] Ошибка обращения к Turnstile API:', e.message);
    // Fail closed: сетевая ошибка проверки не должна означать "пропустить капчу".
    return { ok: false, reason: 'verification_unavailable' };
  }
}

module.exports = { verifyTurnstile };
