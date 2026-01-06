# AuthService (C++ / Drogon) — План разработки

Дата: 2026-01-03  
Стек: C++20 + Drogon (REST) + gRPC (internal) + PostgreSQL (+ опционально Redis позже)  
Цель: сервис авторизации/регистрации для фронта и микросервисов, чтобы любое действие в системе было связано с результатами авторизации.

---

## 1. Контекст и требования (по ответам + уточнения)

### 1.1 Потребители
- **Front-end клиент**: регистрация/логин/refresh/управление аккаунтом.
- **Микросервисы (server-to-server)**: принимают результат авторизации и защищают действия пользователя токеном.

### 1.2 Протоколы
- **REST/JSON наружу** (для клиента).
- **gRPC внутрь** (для микросервисов и внутренних операций).

### 1.3 Функции (MVP + расширение на будущее)
**MVP-ядро:**
- Создание аккаунта
- Первый вход в аккаунт (логин)
- Вход с другого устройства/аккаунта (обычный логин, отдельная сессия)
- Забывание пароля
- Управление аккаунтом (смена пароля)
- Выход со всех устройств кроме текущего
- Выход с текущего устройства

**Уточнение (обязательно для email-регистрации):**
- Если регистрация идёт по почте, нужна **отправка письма подтверждения** и **подтверждение email** (email verification flow).

**На будущее:**
- Логин через **QR-код** с другого устройства (device-to-device login).

### 1.4 Идентификаторы пользователя
- Если регистрация по почте → **email** (уникальный)
- Если email отсутствует → **master-key (МК)** (уникальный)
- Разрешить хранить **оба** как уникальные ключи (nullable unique).

### 1.5 Security-политика (пока базовая)
- Требования к сложности пароля: **нет** (на старте).
- Ограничение попыток входа: **3**
- Блокировка: **3 минуты** после превышения.

### 1.6 Роли/права
- Ролей нет: **одна роль клиента**.
- Возможная будущая идея: “main device” vs “slave devices” (не в MVP).

### 1.7 Ownership данных
- AuthService владеет **только данными входа** (credentials/сессии/верификации), профиль пользователя живёт отдельно.

### 1.8 Наблюдаемость
- Пока **без метрик и трассировки**, максимум обычные логи.

### 1.9 Deploy
- На старте: **один контейнер AuthService** + контейнер Postgres.
- Потом: спрятать за Gateway.

### 1.10 Тесты
- GitHub Actions не нужен.
- Unit-тесты можно.
- Интеграционные позже.

---

## 2. Архитектура решения

### 2.1 Основная модель токенов (под logout-ы и устройства)
Чтобы работали “logout current / logout others”, нужна модель с сессиями устройств:

- **Access Token**: JWT, короткий TTL (10–15 минут)
  - Используется микросервисами для авторизации запросов.
  - Подпись **RS256** (приватный ключ у AuthService, публичный ключ у сервисов для проверки).

- **Refresh Token**: длинный (30–90 дней), **привязан к сессии устройства**
  - В БД хранится **хэш refresh-токена**.
  - Включаем **rotation** (каждый refresh выдаёт новый refresh; старый становится недействительным).
  - Это даёт:
    - logout текущего устройства (ревок сессии)
    - logout всех кроме текущего (ревок всех, кроме session_id текущего)

> Redis на MVP не обязателен. Позже можно добавить для rate limit/blacklist, но сейчас Postgres хватит.

### 2.2 Взаимодействие
- Клиент:
  1) register/login → получает access+refresh
  2) ходит в сервисы с `Authorization: Bearer <access>`
  3) refresh по необходимости

- Микросервисы:
  - В идеале **валидируют JWT локально** (публичным ключом), чтобы не долбить AuthService на каждый запрос.
  - gRPC использовать для редких операций (например, принудительный revoke, выдача JWKS, сервисные проверки).

---

## 3. JSON и сериализация

- Используем **JSON из Drogon** (Json::Value / Json::Reader / Json::FastWriter и т.п. через drogon/json).
- **nlohmann/json не подключаем** на старте, чтобы не раздувать зависимости и оверхед.

---

## 4. API (REST наружу)

Базовый prefix: `/auth`

### 4.1 Регистрация
- `POST /auth/register`
  - input: `{ email? , masterKey? , password, deviceInfo? }`
  - output (если email не используется): `{ accessToken, refreshToken }`
  - output (если email используется): `{ ok: true }` + отправка verification (см. ниже)

Правила:
- Должен быть хотя бы один идентификатор: email или masterKey.
- email и masterKey уникальные (если присутствуют).
- Если регистрация по email:
  - аккаунт создаётся в состоянии `email_verified = false`
  - логин до подтверждения либо запрещён, либо ограничен (для MVP проще: запрещён).

### 4.2 Подтверждение email
- `POST /auth/email/send-verification`
  - auth: (опционально) после регистрации или по запросу
  - output: `{ ok: true }`

- `POST /auth/email/verify`
  - input: `{ token }`
  - output: `{ ok: true }`

Примечание:
- На старте отправка письма может быть заглушкой:
  - логирование verification link/token в stdout
  - или запись в таблицу “outbox” (потом подключить NotificationService/Kafka/SMTP).

### 4.3 Логин
- `POST /auth/login`
  - input: `{ emailOrMasterKey, password, deviceInfo? }`
  - output: `{ accessToken, refreshToken }`

Security:
- 3 неудачных попытки → lock 3 минуты.

### 4.4 Refresh
- `POST /auth/refresh`
  - input: `{ refreshToken }`
  - output: `{ accessToken, refreshToken }` (новый refresh)

### 4.5 Logout (текущее устройство)
- `POST /auth/logout`
  - input: `{ refreshToken }`
  - output: `{ ok: true }`

### 4.6 Logout other devices
- `POST /auth/logout-others`
  - auth: Bearer access + подтверждение текущей сессии (через refresh/session id)
  - output: `{ ok: true, revoked: N }`

### 4.7 Change password
- `POST /auth/change-password`
  - auth: Bearer access
  - input: `{ oldPassword, newPassword }`
  - output: `{ ok: true }`
  - side effects:
    - обновить password_hash
    - увеличить `token_version` (см. ниже)
    - revoke sessions (по политике: все кроме текущей или все полностью, решение в реализации)

### 4.8 Forgot password (reset flow)
- `POST /auth/forgot-password`
  - input: `{ emailOrMasterKey }`
  - output: `{ ok: true }` (не палим, существует ли пользователь)
  - side effects:
    - создать reset token (хранить хэш), выставить expires
    - на старте токен можно логировать/складывать в outbox

- `POST /auth/reset-password`
  - input: `{ resetToken, newPassword }`
  - output: `{ ok: true }`
  - side effects:
    - обновить password_hash
    - увеличить token_version
    - revoke sessions (обычно все)

---

## 5. gRPC API (внутренний)

Минимально и практично:

- `ValidateToken(accessToken) -> { valid, userId, tokenVersion, claims }`
  - опционально, если какие-то сервисы не хотят локальную проверку

- `RevokeUserSessions(userId, exceptSessionId?) -> { revokedCount }`
  - удобно для внутренних процессов (logout others, security events)

- `GetJWKS() -> { keys }` или `GetPublicKey()`
  - можно сделать и через HTTP endpoint для сервисов

---

## 6. QR-login (на будущее)

Сценарий: устройство A хочет войти, устройство B уже авторизовано.

Идея:
1) Устройство A запрашивает `POST /auth/qr/start` → получает `qr_session_id` и короткий `qr_code_payload`.
2) Устройство B сканирует QR и вызывает `POST /auth/qr/confirm` (auth: Bearer access).
3) Устройство A делает polling/WebSocket: `GET /auth/qr/status?qr_session_id=...`
4) После подтверждения устройство A получает токены.

Хранилище:
- таблица `qr_login_sessions` (ttl 1–3 минуты), state machine: `pending -> confirmed -> consumed/expired`.

Это НЕ MVP, но архитектуру лучше не ломать, поэтому закладываем “место” в дизайне.

---

## 7. Схема БД (PostgreSQL)

### 7.1 users
- `id` uuid pk
- `email` text null unique
- `master_key` text null unique
- `password_hash` text not null
- `email_verified` boolean not null default false
- `token_version` int not null default 0
- `failed_attempts` int not null default 0
- `locked_until` timestamptz null
- `created_at` timestamptz not null
- `updated_at` timestamptz not null

### 7.2 sessions (по устройствам)
- `id` uuid pk
- `user_id` uuid fk users(id)
- `device_id` text not null
- `refresh_token_hash` text not null
- `created_at` timestamptz not null
- `last_seen_at` timestamptz not null
- `revoked_at` timestamptz null
- `replaced_by` uuid null (для rotation)
- `ip` text null
- `user_agent` text null

### 7.3 email_verifications
- `id` uuid pk
- `user_id` uuid fk
- `token_hash` text not null
- `expires_at` timestamptz not null
- `used_at` timestamptz null
- `created_at` timestamptz not null

### 7.4 password_resets
- `id` uuid pk
- `user_id` uuid fk
- `reset_token_hash` text not null
- `expires_at` timestamptz not null
- `used_at` timestamptz null
- `created_at` timestamptz not null

*(опционально позже)* `qr_login_sessions`

---

## 8. Token strategy details (чтобы потом не было сюрпризов)

### 8.1 token_version
- В JWT кладём claim `tv` (token_version).
- При смене пароля/важных событиях увеличиваем `users.token_version`.
- В AuthService:
  - refresh всегда сверяет актуальный token_version
  - при несоответствии отклоняет refresh и требует логин

### 8.2 Refresh rotation
- refresh токен хранится только у клиента, в БД только хэш.
- refresh endpoint:
  - ищет сессию по хэшу
  - проверяет, что не revoked и не expired
  - создаёт новый refresh, старый помечает replaced_by

---

## 9. Технологии и библиотеки

### 9.1 C++ / Backend
- Drogon (HTTP REST + встроенный JSON)
- gRPC + protobuf (internal)
- libpqxx (Postgres)
- Argon2 (пароли)
- OpenSSL + jwt-cpp (JWT RS256)

### 9.2 Сборка и упаковка
- CMake
- Docker multi-stage build
- docker-compose (AuthService + Postgres)

---

## 10. Конфигурация и секреты

На старте:
- `.env` + переменные окружения в compose:
  - `DB_DSN`
  - `JWT_ISSUER`
  - `JWT_AUDIENCE`
  - `JWT_PRIVATE_KEY_PATH`
  - `ACCESS_TTL_SECONDS`
  - `REFRESH_TTL_SECONDS`
  - `EMAIL_VERIFICATION_TTL_SECONDS`

Ключи:
- dev: ключи в файле, примонтированы volume
- later: docker secrets / vault

---

## 11. Этапы разработки (итерациями, “по чуть-чуть”)

### Итерация 0 — Скелет
- Drogon сервис
- `/health`
- базовая структура проекта
- Dockerfile (сборка) + compose (run)
- базовый конфиг env

**Готовность:** контейнер поднимается, health отвечает.

### Итерация 1 — БД и миграции
- Postgres подключение (libpqxx)
- SQL миграции (users, sessions, email_verifications, password_resets)
- репозитории (UserRepo, SessionRepo, EmailVerificationRepo, ResetRepo)

**Готовность:** сервис стартует с БД, умеет простую DB-операцию.

### Итерация 2 — Регистрация + Email verification
- `POST /register`
  - для masterKey: сразу выдаём токены
  - для email: создаём юзера `email_verified=false`, создаём verification token, “отправляем”
- `POST /email/verify`
- запрет логина до `email_verified=true` (MVP-просто и безопасно)

**Готовность:** email-регистрация работает с подтверждением.

### Итерация 3 — Login + lock policy
- `POST /login`
- Argon2id хеширование/проверка
- failed attempts: 3 → lock 3 мин

**Готовность:** можно входить безопасно, блокировки работают.

### Итерация 4 — JWT + Refresh sessions
- JWT RS256 access token
- refresh tokens + session table
- `POST /refresh` с rotation

**Готовность:** полный auth цикл для клиента.

### Итерация 5 — Logout flows
- `POST /logout` (current session)
- `POST /logout-others`
- учёт device_id

**Готовность:** управление устройствами работает.

### Итерация 6 — Forgot/Reset password
- `POST /forgot-password` (генерация reset)
- `POST /reset-password` (применение)
- увеличение token_version + revoke sessions

**Готовность:** восстановление пароля работает.

### Итерация 7 (опционально позже)
- gRPC: ValidateToken/RevokeSessions/GetJWKS
- Redis для rate limit / blacklists
- Unit tests (репозитории, handlers), позже интеграционные

### Итерация 8 (опционально, будущее)
- QR-login:
  - start/confirm/status
  - ttl-сессии
  - polling или websocket

---

## 12. Definition of Done (что считаем “сделали”)
- Докер-композ запускается одной командой
- Есть миграции БД
- Register/Login/Refresh/Logout/Logout-others/Change-password/Forgot-reset работают
- Email verification работает для email-регистрации
- Пароли хешируются Argon2id
- 3 неудачных логина → lock 3 минуты
- Сессии устройств управляются корректно (refresh rotation, revoke)
- Минимальная документация API (README)

---
