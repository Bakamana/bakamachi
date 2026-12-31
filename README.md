# bakamachi · Облачная веб-платформа сканлейт-команды

Единое облачное рабочее пространство для координации сканлейт-команды: Канбан-пайплайн на 5 этапов с автотриггерами и оптимистичной блокировкой, облачное хранилище файлов с Presigned URL и серверной gzip-архивацией, глобальный антидубль (`SourceUrl`, `SHA-256`, `pHash ≥ 88%`), кастомная обложка главной страницы с предпросмотром для администраторов, древовидная система комментариев к главам и файлам, учёт вклада в XP и синхронизация в реальном времени.

## Быстрый локальный запуск (без установки внешних пакетов)

1. Установите **Node.js 20+** (поддерживается Node.js 22/24).
2. В Windows запустите `Start-Windows.bat` или выполните в терминале:
   ```bash
   node start.mjs
   ```
3. Откройте `http://127.0.0.1:4173` и введите пароль из терминала (или задайте свой через `BAKAMACHI_PASSWORD` в `.env`).
4. Выберите профиль участника. Правами администратора по умолчанию обладают **Виолетта** и **Оксана**.

В локальном режиме сервер автоматически сохраняет состояние таблиц и бинарные объекты в `./data/` и синхронизирует все изменения между открытыми вкладками и браузерами в реальном времени по SSE (`/api/realtime`).

## Подключение облачной БД (PostgreSQL / Supabase) и S3 / R2 / Supabase Storage

1. Примените SQL-миграцию из `supabase/schema.sql` в SQL Editor вашего проекта Supabase (создаёт таблицы `titles`, `members`, `chapters`, `files`, `comments`, `events`, индексы, триггеры защиты последнего администратора, политики RLS, бакет `bakamachi` и публикацию Realtime).
2. Скопируйте `.env.example` в `.env` и укажите:
   - `SUPABASE_URL` и `SUPABASE_SERVICE_ROLE_KEY` (для таблиц PostgreSQL и Supabase Storage Presigned URL);
   - при необходимости S3/R2 хранилища — `S3_ENDPOINT`, `S3_BUCKET`, `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`;
   - `BAKAMACHI_PASSWORD` (или `TEAM_PASSWORD_RECORD` для продакшен-воркера) и `SESSION_SECRET`.
3. Запустите сервер (`node start.mjs`) или соберите бандл воркера (`node scripts/build.mjs` → `dist/server/index.js`). При первом подключении к пустой БД автоматически создаются стартовый тайтл и профили команды (хранилище глав и файлов изначально чистое — команда создаёт главы с нуля).

## Как разместить сайт в интернете (деплой)

Проект не имеет внешних `npm`-зависимостей, поэтому разворачивается за пару минут на любом хостинге:

### Вариант А: Render / Railway / Timeweb Cloud / Koyeb / VPS (Node.js или Docker)
1. Загрузите папку проекта в свой GitHub-репозиторий (или загрузите архив на VPS / хостинг контейнеров).
   - Для **Render.com** уже готов файл `render.yaml`, для **Docker / Timeweb / Coolify / Fly.io** — готовый `Dockerfile`.
2. Укажите переменные окружения в панели хостинга:
   - `HOST=0.0.0.0`
   - `BAKAMACHI_PASSWORD=ваш_общий_пароль_команды`
   - `SESSION_SECRET=любая_длинная_случайная_строка`
   - *(Рекомендуется для облака)* `SUPABASE_URL` и `SUPABASE_SERVICE_ROLE_KEY` (после выполнения `supabase/schema.sql` в SQL Editor Supabase). Если Supabase не указан, сервер использует встроенное файловое хранилище в `./data` (на VPS/Docker подключите volume `/app/data`).
3. Команда сборки: `node scripts/build.mjs`, команда запуска: `node start.mjs` (healthcheck: `/healthz`).

### Вариант Б: Cloudflare Workers + Supabase
1. Выполните `supabase/schema.sql` в проекте Supabase.
2. Сгенерируйте PBKDF2-запись пароля команды:
   ```bash
   node scripts/hash-password.mjs "ВашПарольКоманды"
   ```
3. Задайте секреты воркера (`TEAM_PASSWORD_RECORD`, `SESSION_SECRET`, `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`) через `npx wrangler secret put <NAME>` и опубликуйте сайт командой `npx wrangler deploy` (конфигурация уже в `wrangler.toml`).

## Сборка и автоматические проверки

```bash
npm test
```

Команда выполняет сборку (`scripts/build.mjs`) и полный набор интеграционных проверок (`scripts/check.mjs`):
- PBKDF2-SHA256 (`100 000` итераций, constant-time сравнение), защита от брутфорса (`429` + `Retry-After`), закрытый доступ до авторизации (`404`/`401`), заголовки безопасности и строгий CSP без `'unsafe-inline'` для скриптов;
- RBAC по 6 ролям (`admin`, `scout`, `cleaner`, `translator`, `typesetter`, `publisher`), переназначение задач и защита от удаления последнего администратора;
- загрузка, валидация, предпросмотр и сброс кастомной обложки главной страницы (`titles.cover_url` / `cover_storage_key`) только администраторами;
- комментарии к главам и файлам (`comments`), ветки ответов (`parent_id`), редактирование и каскадное удаление;
- оптимистичная блокировка карточек (`chapters.version` → `409 Conflict`), автотриггер «Клин + Перевод → Тайпсет» и защита от повторного начисления XP (`paid_stages`);
- антидубль по нормализованному URL, `SHA-256` и `pHash` (`≥ 88%`), проверка сигнатуры ZIP (`0x504b0304`), Presigned URL загрузки/скачивания, серверная `gzip`-архивация опубликованных глав и каскадное удаление;
- Realtime-синхронизация событий без перезагрузки страницы.

## Структура проекта

- `supabase/schema.sql` — схема таблиц PostgreSQL / Supabase, индексы, триггеры, RLS-политики, бакет Storage и Realtime.
- `worker/auth.js` — аутентификация PBKDF2, rate limiting, HMAC-токены сессий, подпись Presigned URL и серверный RBAC.
- `worker/store.js` — облачный репозиторий (адаптеры Supabase PostgreSQL + Storage / S3 SigV4 и встроенное серверное хранилище).
- `worker/index.js` — HTTP API, Realtime SSE, заголовки безопасности (CSP, HSTS) и бизнес-логика пайплайна.
- `src/index.html`, `src/gate.js`, `src/style.css`, `src/app.js` — клиентское приложение с дизайн-системой «жидкого стекла» (Liquid Glass + WCAG AA fallback), Web Worker для `pHash`/`SHA-256`, опциональным клиентским шифрованием `AES-GCM` и сборкой релизного архива `bakamachi_<N>.zip` (CRC32).
- `scripts/build.mjs`, `scripts/check.mjs` — сборка серверного бандла и автотесты.
- `start.mjs`, `Start-Windows.bat` — локальный многопользовательский сервер с поддержкой `.env`, персистентностью и SSE-потоком.
