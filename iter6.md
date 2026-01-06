# Итерация 6 (AuthService C++ / Drogon)
## Forgot Password (reset flow) + Email bind (привязка почты из ЛК) + token_version bump (глобальный logout) + “Doc debt” (Doxygen стандарт) + чистка/housekeeping

Итерации 4–5 закрыли core-auth и управление сессиями:
- JWT RS256, refresh rotation, logout current
- logout-others, list sessions, revoke by sessionId
- unit-тесты (gtest/gmock), docs/api.md обновлён

Итерация 6 добавляет два обязательных пользовательских сценария:
- **“Забывание пароля”** (reset password)
- **“Привязка email из личного кабинета”** (email bind, если email отсутствует)

И одновременно вводит механизм “глобальной инвалидизации”:
- **token_version bump** для “logout everywhere / invalidate access tokens”

А ещё закрывает накопленный “doc debt”:
- привести Doxygen в ключевых header’ах к единому стандарту (см. раздел 1.4)

---

## 0) Definition of Done (DoD)

Итерация 6 завершена, если:

### 6.1 Функционал reset password
1) Реализован запрос на сброс пароля:
   - `POST /auth/password/forgot`
2) Реализовано подтверждение сброса:
   - `POST /auth/password/reset`
3) Сброс:
   - работает только по валидному токену
   - токен одноразовый
   - при успешном сбросе:
     - пароль обновлён (Argon2id)
     - все сессии пользователя отозваны (logout everywhere)
     - token_version увеличен

### 6.2 Функционал email bind (привязка почты)
4) Реализован старт привязки:
   - `POST /auth/email/bind/start`
5) Реализовано подтверждение привязки:
   - `POST /auth/email/bind/confirm`
6) Привязка:
   - доступна только авторизованному пользователю (access JWT)
   - email должен быть уникален
   - используется verification-токен (строгая политика “один активный”)
   - при успехе: у пользователя устанавливается email и `email_verified=true`

### 6.3 Token version / глобальный logout
7) Реализован endpoint:
   - `POST /auth/logout-all`
   который:
   - bump’ает `users.token_version`
   - ревокает все активные sessions пользователя
8) JWT guard/verify access:
   - при каждом запросе сравнивает `tv` из access token с `users.token_version`
   - если не совпадает → 401 invalid_access

### 6.4 Документация/комментарии (обязательный хвост из итерации 5)
9) Привести Doxygen-комментарии к единому стандарту “назначение/параметры/return/side effects/ошибки” в:
   - `include/auth/services/SessionManagementService.h`
   - `include/auth/repositories/ISessionRepository.h`
   - `include/auth/jwt/JwtService.h`
   (и аналогично для новых файлов итерации 6)

### 6.5 Тесты и docs
10) Добавить unit-тесты (gtest/gmock) для forgot/reset и email bind
11) Обновить `docs/api.md` (curl + expected responses для новых эндпоинтов)

---

## 1) Обязательный “Doc debt” пункт (чтобы не было вопросов)

### 1.1 Стандарт Doxygen для публичных API
Для каждого публичного класса/метода:
- @brief назначение (1–2 предложения)
- @param для каждого параметра
- @return что возвращается (и что означает)
- @throws / ошибки (если используешь исключения) или “error codes”
- @note side effects (DB writes): что меняется в БД и зачем
- @security (опционально): “не палит существование”, “идемпотентно”

### 1.2 Файлы, которые ОБЯЗАТЕЛЬНО дожать (перенос из итерации 5)
- `SessionManagementService.h` (дописать side effects и правила безопасности)
- `ISessionRepository.h` (идемпотентность и смысл возвращаемых значений)
- `JwtService.h` (что считается invalid_access, как сигнализируется ошибка)

---

## 2) Reset Password (forgot / reset)

### 2.1 Общая модель
Мы используем таблицу `password_resets` (она уже есть).
Токен:
- raw: 32 bytes random → base64url
- hash: sha256Hex(raw)
- TTL: 15–60 минут (конфиг), рекомендовано 30 минут
- строгая политика: “один активный” на пользователя (как в email verification)

Письмо:
- через outbox (`outbox_messages`, type=`password_reset`)
- payload: `{ "email": "...", "token": "...", "link": "..." }`
- в dev можно логировать токен

### 2.2 POST `/auth/password/forgot`
#### Request
```json
{ "email": "user@example.com" }
Response
Всегда 200:

json
Копировать код
{ "ok": true }
Поведение
normalize email

найти пользователя по email

если не найден → всё равно 200 ok:true

если найден:

инвалидировать все активные reset токены пользователя (used_at=now())

создать новый reset токен (hash + expires_at)

записать outbox сообщение на отправку

Безопасность
не палить существование email

2.3 POST /auth/password/reset
Request
json
Копировать код
{
  "token": "<raw_reset_token>",
  "newPassword": "newpass"
}
Response (успех)
200:

json
Копировать код
{ "ok": true }
Ошибки
400:

json
Копировать код
{ "error": "invalid_or_expired_token" }
Поведение
hash = sha256(raw token)

найти password_resets по hash, где:

used_at IS NULL

expires_at > now()

если нет → 400 invalid_or_expired_token

если есть:

обновить users.password_hash (Argon2id)

пометить reset token used_at=now()

logout everywhere:

bump users.token_version = token_version + 1

revoke all sessions for user (revoked_at=now() where revoked_at is null)

вернуть ok:true

Транзакционность
Рекомендуется выполнить шаги 4 в транзакции (чтобы не было “пароль сменился, а сессии остались”).

3) Email bind (привязка почты из ЛК)
3.1 Ограничения и правила
Доступно только авторизованному пользователю (access JWT)

Разрешаем bind только если:

у пользователя сейчас email IS NULL (или пусто)

(опционально) если email есть, можно сделать “change email” позже (не сейчас)

Новый email должен быть уникальным

После bind email считается подтверждённым только через verify токен

3.2 POST /auth/email/bind/start
Auth
Bearer access token (sub=userId)

Request
json
Копировать код
{ "email": "new@example.com" }
Response
200:

json
Копировать код
{ "ok": true }
Поведение
normalize email

проверить, что email не занят (unique)

инвалидировать активные verification-токены пользователя (строго один активный)

создать verification токен в email_verifications, но в payload надо сохранить pending email
Варианты хранения pending email:

В email_verifications добавить поле pending_email (миграция)

Или хранить pending email в outbox payload и в отдельной таблице pending_email_binds

Рекомендуемое решение: добавить pending_email в email_verifications.

записать outbox сообщение type=email_bind_verification

3.3 POST /auth/email/bind/confirm
Request
json
Копировать код
{ "token": "<raw_token>" }
Response
200:

json
Копировать код
{ "ok": true }
Ошибки
400:

json
Копировать код
{ "error": "invalid_or_expired_token" }
409:

json
Копировать код
{ "error": "email_already_registered" }
Поведение
hash token

найти активный verification по hash

проверить expires/used

взять pending_email из записи

ещё раз проверить уникальность email (на случай гонки)

установить пользователю:

users.email = pending_email

users.email_verified = true

пометить verification used_at=now()

вернуть ok:true

4) Token version bump + Logout everywhere
4.1 POST /auth/logout-all
Auth
Bearer access token

Request
json
Копировать код
{}
Response
200:

json
Копировать код
{ "ok": true }
Поведение
userId из JWT

users.token_version = users.token_version + 1

revoke all sessions пользователя (revoked_at=now() where revoked_at is null)

4.2 Access JWT guard должен учитывать token_version
При verify access token:

извлечь tv из токена

прочитать users.token_version из БД

если не совпало → 401 invalid_access

Важно: это делает access token “ревокабельным” на уровне пользователя.

5) Репозитории: что добавить
5.1 UserRepository
UpdatePasswordHash(userId, passwordHash)

IncrementTokenVersion(userId) -> newVersion

GetTokenVersion(userId) -> int

SetEmailAndVerified(userId, email) (для bind confirm)

5.2 SessionRepository
RevokeAllForUser(userId) -> int (уже есть)

использовать в reset и logout-all

5.3 PasswordResetRepository (новый или расширить существующий)
InvalidateAllActiveForUser(userId)

Create(userId, tokenHash, expiresAt)

FindActiveValidByTokenHash(tokenHash)

MarkUsed(id)

5.4 EmailVerificationRepository (расширение)
Если добавляем pending_email:

CreateForBind(userId, tokenHash, pendingEmail, expiresAt)

FindActiveValidByTokenHash(tokenHash) (уже есть)

MarkUsed(id)

6) Business layer: сервисы
6.1 PasswordResetService
Forgot(email)

Reset(tokenRaw, newPassword)

Reset должен:

сменить пароль (Argon2id)

mark used token

revoke sessions

bump token_version

6.2 EmailBindService
StartBind(userId, email)

ConfirmBind(tokenRaw)

6.3 LogoutAllService (или метод в UserService)
LogoutAll(userId) (bump token_version + revoke sessions)

7) Тесты (GoogleTest + gMock) — обязательно
7.1 tests/PasswordResetServiceTest.cpp
Сценарии:

forgot для несуществующего email → ok:true, outbox не обязателен

forgot для существующего → создаётся reset token + outbox

reset invalid token → invalid_or_expired_token

reset success:

UpdatePasswordHash вызван

MarkUsed вызван

RevokeAllForUser вызван

IncrementTokenVersion вызван

7.2 tests/EmailBindServiceTest.cpp
start bind email занят → email_already_registered

start bind success → create verification + outbox

confirm invalid token → invalid_or_expired_token

confirm success → set email + verified, mark used

7.3 tests/JwtGuardTokenVersionTest.cpp (или расширение JwtServiceTest)
access token tv != db token_version → invalid_access

совпадает → ok

8) docs/api.md (обновить обязательно)
Добавить curl и expected responses для:

POST /auth/password/forgot

POST /auth/password/reset

POST /auth/email/bind/start

POST /auth/email/bind/confirm

POST /auth/logout-all

9) Миграции (возможны)
Если нужен pending_email:

migrations/003_email_bind_pending_email.sql

ALTER TABLE email_verifications ADD COLUMN pending_email TEXT NULL;

индекс (опционально) не нужен

Если password_resets уже ок — миграций может не быть.

10) Что НЕ делать в итерации 6
“change email” если email уже есть (это отдельный кейс)

2FA

key rotation (kid rotation) если нет срочной нужды

rate limiting / Redis (можно позже)

Итерация 6 сделана
✅ Что реализовано по iter6.md
Reset password
POST /auth/password/forgot (всегда 200 {"ok":true}, не палит существование email)
POST /auth/password/reset (валидирует токен, меняет пароль Argon2id, помечает токен used, делает logout-everywhere: revoke sessions + bump token_version)
Email bind
миграция migrations/003_email_bind_pending_email.sql (pending_email)
POST /auth/email/bind/start (access JWT, unique email, строгая политика “один активный токен”, outbox)
POST /auth/email/bind/confirm (валидирует токен, проверка уникальности повторно, users.email + email_verified=true, mark used)
Logout everywhere
POST /auth/logout-all (access JWT, bump token_version + revoke all sessions)
Token version check (tv mismatch)
Вынесено в отдельный тестируемый модуль auth::security::AccessGuard:
зависит от IAccessTokenVerifier + IUserRepository
тест AccessGuardTest покрывает mismatch tv vs users.token_version
Unit-тесты (gtest/gmock)
PasswordResetServiceTest.cpp
EmailBindServiceTest.cpp
AccessGuardTest.cpp
всё собирается и ctest проходит
docs
docs/api.md обновлён (curl + expected responses для всех новых эндпоинтов Iter6)
Doc debt
Doxygen приведён к стандарту для:
SessionManagementService.h
ISessionRepository.h
JwtService.h
✅ Статус сборки/тестов
cmake --build build_tests + ctest --test-dir build_tests --output-on-failure проходят.
Итог
По текущему TODO всё закрыто, невыполненных пунктов Iter6 не осталось.

