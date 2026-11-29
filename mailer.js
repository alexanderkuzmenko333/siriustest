'use strict';
/**
 * Отправка транзакционных писем (верификация email) через HTTP API
 * почтового провайдера — без SMTP-клиента и без npm-зависимостей
 * (используется встроенный fetch).
 *
 * По умолчанию рассчитан на Resend (resend.com) — простой REST API,
 * щедрый бесплатный тариф, JSON-запрос из одной строки. Чтобы
 * использовать другой провайдер с похожим REST API (Postmark, Brevo и
 * т.п.), поменяйте buildRequest() под его формат.
 *
 * Честная граница: если EMAIL_API_KEY не задан — письмо не отправляется,
 * событие просто пишется в консоль/audit-лог с пометкой "не настроено".
 * Аккаунт при этом всё равно создаётся как неподтверждённый — так сайт
 * не ломается, пока вы не подключите реального провайдера почты.
 */

let warnedOnce = false;

async function sendTransactionalEmail({ to, subject, html }) {
  const apiKey = process.env.EMAIL_API_KEY;
  const from = process.env.EMAIL_FROM || 'SiriuS <no-reply@example.com>';
  const apiUrl = process.env.EMAIL_API_URL || 'https://api.resend.com/emails';

  if (!apiKey) {
    if (!warnedOnce) {
      console.warn(
        '[mailer] EMAIL_API_KEY не задан — реальная отправка писем ОТКЛЮЧЕНА. ' +
        'Письма логируются в консоль вместо отправки. Задайте ключ в .env перед продакшеном.'
      );
      warnedOnce = true;
    }
    console.log(`[mailer] (dev-режим, письмо НЕ отправлено) to=${to} subject="${subject}"`);
    return { ok: true, skipped: true };
  }

  try {
    const res = await fetch(apiUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${apiKey}` },
      body: JSON.stringify({ from, to, subject, html }),
    });
    if (!res.ok) {
      const text = await res.text();
      console.error('[mailer] Провайдер вернул ошибку:', res.status, text.slice(0, 300));
      return { ok: false };
    }
    return { ok: true };
  } catch (e) {
    console.error('[mailer] Сетевая ошибка отправки письма:', e.message);
    return { ok: false };
  }
}

module.exports = { sendTransactionalEmail };
