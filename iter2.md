# Итерация 2 (AuthService C++/Drogon): Регистрация + Email Verification (+ Outbox)

Цель: реализовать регистрацию пользователя (email/masterKey) и подтверждение email.
Логин/токены/refresh/lock-policy — НЕ в этой итерации.

---

## 0) Что уже есть (из итерации 1)
- PostgreSQL через Drogon `DbClient` (fail-fast + ретраи `SELECT 1`)
- Миграции автопрогоняются при старте (`schema_migrations`)
- Таблицы: `users`, `sessions`, `email_verifications`, `password_resets`
- Repo layer (sync execSqlSync)
- `GET /db/ping`

---

## 1) Главный результат итерации 2
Добавить REST API:

1) `POST /auth/register`
2) `POST /auth/email/verify`
3) (желательно) `POST /auth/email/send-verification` для повторной отправки

Добавить инфраструктуру “отправки письма” без реального SMTP:
- записывать задание на отправку в таблицу **outbox_messages**
- в dev логировать verification link/token
- реальная отправка делается позднее отдельным воркером/сервисом

---

## 2) Бизнес-правила

### 2.1 Идентичность пользователя (пока так, позже будет bind)
- Разрешаем регистрацию:
  - только по `email`
  - только по `masterKey`
  - по обоим сразу (`email` + `masterKey`)
- В будущем email можно будет привязывать из личного кабинета (в эту итерацию не входит).

### 2.2 Email verification обязательно только когда email указан
- Если `email` указан при регистрации:
  - `users.email_verified = false`
  - создаём verification token
  - логин в будущем будет запрещён до подтверждения (не реализуем здесь, но правило фиксируем)
- Если `email` НЕ указан (регистрация по masterKey):
  - verification не создаём

### 2.3 Политика verification токенов: строгая (один активный)
При создании нового verification токена для `user_id`:
- все предыдущие неиспользованные токены этого `user_id` инвалидируются:
  - `used_at = now()`

---

## 3) REST API

### 3.1 POST `/auth/register`

#### Request (JSON)
Допускаются варианты:

Email:
```json
{ "email": "user@example.com", "password": "123" }
MasterKey:

json
Копировать код
{ "masterKey": "SOME_MASTER_KEY", "password": "123" }
Оба:

json
Копировать код
{ "email": "user@example.com", "masterKey": "SOME_MASTER_KEY", "password": "123" }
Валидация
password обязателен и не пустой

должен быть указан хотя бы один идентификатор: email или masterKey

email:

trim

lowercase

простая проверка формата (минимальная: наличие @ и точки после)

masterKey:

trim

без формата (пока)

Ошибки валидации
HTTP 400:

json
Копировать код
{ "error": "invalid_request" }
Конфликты
если email уже существует → HTTP 409 { "error": "email_already_registered" }

если masterKey уже существует → HTTP 409 { "error": "masterkey_already_registered" }

Поведение
нормализуем вход

проверяем конфликты через UserRepository

хешируем пароль Argon2id → password_hash

создаём пользователя в таблице users

если email указан:

создаём verification token (см. раздел 4)

добавляем outbox запись (см. раздел 5)

возвращаем ответ

Response
Если email указан:
HTTP 201:

json
Копировать код
{
  "status": "pending_email_verification",
  "userId": "<uuid>",
  "email": "user@example.com"
}
Если email не указан:
HTTP 201:

json
Копировать код
{
  "status": "registered",
  "userId": "<uuid>"
}
3.2 POST /auth/email/send-verification (рекомендуется)
Request
json
Копировать код
{ "email": "user@example.com" }
Поведение (важно: не палим существование)
Всегда возвращаем 200 {ok:true}.

Внутри:

если user не найден → ничего не делаем

если user.email_verified=true → ничего не делаем

если user найден и email_verified=false:

создаём новый verification token (строгая политика: старые инвалидируем)

пишем outbox сообщение

Response
HTTP 200:

json
Копировать код
{ "ok": true }
3.3 POST /auth/email/verify
Request
json
Копировать код
{ "token": "<raw_token>" }
Поведение
token → hash (SHA-256 hex)

найти email_verifications по token_hash

проверить:

used_at IS NULL

expires_at > now()

users.email_verified = true

email_verifications.used_at = now()

Успех
HTTP 200:

json
Копировать код
{ "ok": true }
Ошибка (не найден/истёк/использован)
HTTP 400:

json
Копировать код
{ "error": "invalid_or_expired_token" }
4) Verification token: генерация/хранение
4.1 Формат raw token
32 байта крипторандома

кодирование: base64url без padding (или hex 64 символа)

4.2 Хэш для БД
Raw token в БД не хранится.
Храним:

token_hash = SHA-256(raw_token) в hex

4.3 TTL
expires_at = now() + 24h

4.4 Строгая политика “один активный”
Перед созданием нового токена:

sql
Копировать код
UPDATE email_verifications
SET used_at = now()
WHERE user_id = $1 AND used_at IS NULL;
5) Outbox для “отправки письма” (вместо логов как единственного механизма)
5.1 Зачем
Чтобы не переделывать всё, когда появится реальная отправка email:

AuthService пишет “сообщение на отправку” в БД

отдельный воркер/сервис отправляет письмо и помечает запись как sent

5.2 Требования к таблице outbox (добавить миграцией 002_outbox.sql)
Создать таблицу:

id uuid pk default gen_random_uuid()

type text (например email_verification)

destination text (email)

payload jsonb (или text, если проще)

created_at timestamptz default now()

sent_at timestamptz null

error text null

индекс по sent_at (для выборки неотправленных)

Пример (вариант с jsonb):

sql
Копировать код
CREATE TABLE IF NOT EXISTS outbox_messages (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  type TEXT NOT NULL,
  destination TEXT NOT NULL,
  payload JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  sent_at TIMESTAMPTZ NULL,
  error TEXT NULL
);

CREATE INDEX IF NOT EXISTS idx_outbox_unsent ON outbox_messages(sent_at) WHERE sent_at IS NULL;
5.3 Поведение в итерации 2
при регистрации по email или resend:

создаём outbox запись с payload:

email

verification_token (raw) ИЛИ verification_link

дополнительно (dev):

логируем verification link/token

Реальная отправка SMTP/NotificationService — позже отдельной итерацией.

6) Слой бизнес-логики (НЕ микросервисы)
Это не “два сервиса” как микросервисы, а два класса внутри AuthService.

6.1 RegistrationService
Register(email?, masterKey?, password) -> RegisterResult

Шаги:

normalize email/masterKey

проверить конфликты через UserRepository

password_hash = Argon2id(password)

создать пользователя

если email есть:

вызвать EmailVerificationService.CreateAndEnqueue(userId, email)

вернуть статус + userId

6.2 EmailVerificationService
Методы:

CreateAndEnqueue(userId, email) -> rawToken (rawToken нужен для outbox/log)

Verify(rawToken)

CreateAndEnqueue:

инвалидировать старые токены пользователя (строгая политика)

сгенерировать rawToken

token_hash = sha256(rawToken)

repo.create(userId, token_hash, expires_at)

создать outbox сообщение (email + link/token)

(dev) лог

Verify:

token_hash = sha256(rawToken)

repo.findByHash

проверки expires/used

userRepo.setEmailVerified(userId, true)

repo.markUsed(id)

7) Password hashing: Argon2id (обязательно)
В итерации 2 пароль хранится только как Argon2id hash.

Требование: сделать интерфейс:

Hash(password) -> string

Verify(password, hash) -> bool (Verify пригодится в итерации 3)

Параметры Argon2id зафиксировать (константы/конфиг):

time cost

memory cost

parallelism

salt length

8) Репозитории: обязательные методы для итерации 2
8.1 UserRepository
CreateUser(email?, masterKey?, passwordHash) -> User

FindByEmail(email) -> optional<User>

FindByMasterKey(masterKey) -> optional<User>

SetEmailVerified(userId, true/false)

8.2 EmailVerificationRepository
InvalidateAllActiveForUser(userId) (или MarkUsedForUser(userId))

Create(userId, tokenHash, expiresAt)

FindByTokenHash(tokenHash)

MarkUsed(id)

8.3 OutboxRepository (если выносишь в репо)
Enqueue(type, destination, payload)

9) Definition of Done (Итерация 2)
Итерация 2 сделана, если:

POST /auth/register:

masterKey-only → user created, status=registered

email present → user created, status=pending_email_verification, создан verification token, создан outbox message

Повторная регистрация тем же email/masterKey → 409

POST /auth/email/verify:

валидный token → email_verified=true, token used

invalid/expired/used → 400 invalid_or_expired_token

POST /auth/email/send-verification (если включён):

всегда 200 ok:true

для непроверенного пользователя создаёт новый токен и outbox сообщение

старые токены становятся невалидными (строгая политика)

Пароль хранится Argon2id hash, без утечек в логи

10) Мини-проверки curl (ручные)
Регистрация email:

bash
Копировать код
curl -X POST http://localhost:8081/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email":"u@e.com","password":"123"}'
Проверить outbox:

в БД должна появиться запись outbox_messages типа email_verification

Подтверждение:

bash
Копировать код
curl -X POST http://localhost:8081/auth/email/verify \
  -H "Content-Type: application/json" \
  -d '{"token":"<TOKEN_FROM_OUTBOX_OR_LOG>"}'
Повторное подтверждение тем же токеном:

должно дать 400 invalid_or_expired_token

Итерация 2 выполнена по iter2.md
Что реализовано
1) Миграции: outbox
Добавлена миграция migrations/002_outbox.sql
таблица outbox_messages (payload JSONB, sent_at, error)
индекс idx_outbox_unsent по sent_at IS NULL
2) Репозитории
Добавлен OutboxRepository:
include/auth/repositories/OutboxRepository.h
src/repositories/OutboxRepository.cpp
метод enqueue(type, destination, payloadJson)
Расширен EmailVerificationRepository:
invalidateAllActiveForUser(userId) (строгая политика: “один активный”)
findActiveValidByTokenHash(tokenHash) (used_at is null и expires_at > now)
3) Крипто/пароли
Добавлен PasswordHasher на Argon2id через libsodium:
include/auth/security/PasswordHasher.h
src/security/PasswordHasher.cpp
Добавлены crypto утилиты на libsodium:
include/auth/crypto/Crypto.h
src/crypto/Crypto.cpp
sha256Hex(data)
randomTokenBase64UrlNoPadding(32) (raw token)
Плюс утилиты:
include/auth/utils/Strings.h (trim/lower)
include/auth/utils/Time.h (UTC timestamp строкой для TIMESTAMPTZ)
4) Бизнес-логика сервисами
EmailVerificationService:
createAndEnqueue(userId, email):
инвалидирует старые токены
генерит raw token (32 bytes → base64url)
хранит token_hash=sha256(raw) в email_verifications
пишет outbox type=email_verification, destination=email, payload={"email":..,"token":..}
в dev логирует токен
verify(rawToken):
sha256(raw) → ищет активный/валидный
ставит users.email_verified=true
помечает token used_at=now()
RegistrationService:
нормализация email/masterKey
проверка конфликтов
Argon2id хеш пароля
создаёт user
если email есть → создаёт verification + outbox
возвращает registered или pending_email_verification
5) REST API
Добавлен AuthController:

POST /auth/register
POST /auth/email/verify
POST /auth/email/send-verification (не палит существование: всегда {"ok":true})
6) Сборка/контейнер
CMakeLists.txt обновлён: добавлены новые .cpp и линковка libsodium
Dockerfile обновлён: установка libsodium-dev (build) и libsodium23 (runtime)
Проверка DoD (фактически прогнано)
/db/ping: {"db":"ok"}
Регистрация по email (POST /auth/register) возвращает:
201 {"status":"pending_email_verification","userId":"...","email":"u@e.com"}
Outbox запись создаётся:
select count(*) from outbox_messages; → 1
токен извлекался запросом payload->>'token'
Email verify:
первый раз {"ok":true}
повторно тем же токеном → HTTP 400 {"error":"invalid_or_expired_token"}
send-verification:
возвращает {"ok":true} (и ничего не ломает)
Статус
Итерация 2 полностью завершена, код собирается в Docker и ручные проверки из iter2.md проходят.