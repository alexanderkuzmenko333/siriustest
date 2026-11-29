'use strict';
/*
 * Первичная настройка администратора — вместо ручных curl-запросов.
 *
 *   1) запустите сервер:        npm start          (в одном окне терминала)
 *   2) в другом окне запустите:  npm run setup-admin
 *
 * Скрипт читает SETUP_TOKEN и PORT из вашего .env, спрашивает логин и пароль,
 * создаёт администратора, показывает ключ для приложения-аутентификатора
 * (Google Authenticator, Authy, Яндекс.Ключ и т. п.), просит ввести первый код
 * и в конце печатает 8 резервных кодов. Email для этого НЕ нужен.
 *
 * Работает только пока в базе нет ни одного администратора.
 */
const path = require('path');
const readline = require('readline');

require(path.join(__dirname, '..', 'lib', 'env.js'))();

const BASE = (process.env.SETUP_URL || `http://localhost:${process.env.PORT || 3000}`).replace(/\/+$/, '');
const SETUP_TOKEN = process.env.SETUP_TOKEN || '';

const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
const ask = (q) => new Promise((resolve) => rl.question(q, (a) => resolve(a.trim())));

async function post(p, body) {
  let res;
  try {
    res = await fetch(BASE + p, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
  } catch (e) {
    console.error(`\nНе удалось подключиться к ${BASE}. Сервер запущен (npm start в другом окне)?`);
    process.exit(1);
  }
  let data = {};
  try { data = await res.json(); } catch (e) { /* пустой ответ */ }
  return { status: res.status, data };
}

(async () => {
  if (!SETUP_TOKEN) {
    console.error('В .env не задан SETUP_TOKEN. Скопируйте .env.local-ready в .env и перезапустите сервер.');
    process.exit(1);
  }

  console.log('Создание администратора SiriuS\n');
  const username = (await ask('Логин [admin]: ')) || 'admin';
  let password = '';
  while (password.length < 12) {
    password = await ask('Пароль (не короче 12 символов): ');
    if (password.length < 12) console.log('  Слишком короткий пароль, попробуйте ещё раз.');
  }

  const setup = await post('/api/auth/setup', { setupToken: SETUP_TOKEN, username, password });
  if (setup.status === 403 && setup.data.error === 'already_initialized') {
    console.error('\nАдминистратор уже создан. Если нужно начать заново (локально) — остановите сервер,');
    console.error('удалите файл data/sirius.db и повторите запуск.');
    process.exit(1);
  }
  if (setup.status === 403) {
    console.error('\nSETUP_TOKEN не подходит. Сервер запущен с тем же .env? После правки .env сервер нужно перезапустить.');
    process.exit(1);
  }
  if (!setup.data.ok) {
    console.error('\nОшибка:', setup.data.message || setup.data.error || setup.status);
    process.exit(1);
  }

  console.log('\nШаг 2/2 — двухфакторная аутентификация.');
  console.log('В приложении-аутентификаторе выберите «Ввести ключ вручную» и вставьте:\n');
  console.log('  Ключ:     ' + setup.data.secretBase32);
  console.log('  Название: SiriuS Admin (любое)');
  console.log('  Тип:      по времени (TOTP), 6 цифр\n');
  console.log('(Либо вставьте эту ссылку в любой генератор QR-кода и отсканируйте:)');
  console.log('  ' + setup.data.otpauthUrl + '\n');

  // Администратор уже создан, но 2FA ещё не подтверждена — даём несколько попыток.
  for (let attempt = 1; attempt <= 5; attempt++) {
    const code = (await ask('Введите 6-значный код из приложения: ')).replace(/\s+/g, '');
    const confirm = await post('/api/auth/setup/confirm', { username, totpToken: code });
    if (confirm.data.ok) {
      console.log('\nГотово! Администратор создан, 2FA включена.\n');
      console.log('РЕЗЕРВНЫЕ КОДЫ (каждый работает один раз вместо кода из приложения).');
      console.log('Сохраните их сейчас — повторно они не показываются:\n');
      (confirm.data.backupCodes || []).forEach((c) => console.log('  ' + c));
      console.log('\nТеперь откройте сайт, нажмите «Админка» внизу страницы и войдите: логин, пароль, код 2FA.');
      rl.close();
      return;
    }
    console.log('  Код не подошёл (проверьте, что на телефоне верное время). Попытка ' + attempt + ' из 5.');
  }
  console.error('\nНе удалось подтвердить 2FA. Остановите сервер, удалите data/sirius.db и запустите настройку заново.');
  rl.close();
  process.exit(1);
})();
