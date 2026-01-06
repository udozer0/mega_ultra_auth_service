````md
# Итерация 3 (AuthService C++/Drogon): Login + lock (3 попытки / 3 минуты) + создание session (без JWT/refresh)

Цель итерации: реализовать **вход в аккаунт** (по email или masterKey), проверку пароля (Argon2id), запрет логина для непроверенного email, и политику блокировки после 3 неверных попыток.  
JWT/refresh/logout/token_version — НЕ в этой итерации.

---

## 0) Что уже есть (из итераций 1–2)

- PostgreSQL через Drogon DbClient (fail-fast, ретраи)
- Миграции (001_init.sql) и outbox (002_outbox.sql)
- Таблицы:
  - `users` (в т.ч. `password_hash`, `email_verified`, `failed_attempts`, `locked_until`)
  - `sessions` (в т.ч. `device_id`, `refresh_token_hash` NOT NULL)
  - `email_verifications`, `password_resets`, `outbox_messages`
- PasswordHasher: Argon2id через libsodium
- Registration + Email verification endpoints
- Repo layer: UserRepository, SessionRepository, EmailVerificationRepository, OutboxRepository и т.п.

---

## 1) Результат итерации (Definition of Done)

Итерация 3 считается завершённой, если:

1) Добавлен endpoint `POST /auth/login`, который:
   - принимает `email + password + deviceId` **или** `masterKey + password + deviceId`
   - проверяет пароль через Argon2id
   - запрещает логин по email, если `email_verified=false`
   - применяет lock policy: **3 неверных попытки → lock 3 минуты**
   - на успешный логин создаёт запись в `sessions` и возвращает `sessionId`

2) После 3 неверных попыток:
   - до истечения lock возвращает `HTTP 423 locked` с `lockedUntil`

3) После успешного логина:
   - `failed_attempts` сбрасывается в 0
   - `locked_until` становится NULL

4) Всё работает в Docker, не ломает миграции.

---

## 2) API: POST `/auth/login`

### 2.1 Request JSON

Вариант (email):
```json
{
  "email": "user@example.com",
  "password": "123",
  "deviceId": "dev-abc-123"
}
````

Вариант (masterKey):

```json
{
  "masterKey": "SOME_MASTER_KEY",
  "password": "123",
  "deviceId": "dev-abc-123"
}
```

### 2.2 Валидация

* `password` обязателен и не пустой
* `deviceId` обязателен и не пустой
* должно быть указано **ровно одно** из:

  * `email`
  * `masterKey`
* если указан `email`:

  * trim
  * lower-case
  * минимальная проверка формата

Ошибки валидации:

* HTTP 400

```json
{ "error": "invalid_request" }
```

---

## 3) Логика входа (строго по шагам)

### 3.1 Найти пользователя

* если `email`:

  * normalize (trim + lowercase)
  * `UserRepository.FindByEmail(email)`
* если `masterKey`:

  * trim
  * `UserRepository.FindByMasterKey(masterKey)`

Если пользователь не найден:

* HTTP 401

```json
{ "error": "invalid_credentials" }
```

> Важно: не выдавать пользователю, “существует ли аккаунт”.

### 3.2 Проверить блокировку (lock)

У пользователя есть:

* `failed_attempts` (int)
* `locked_until` (TIMESTAMPTZ nullable)

Правило:

* если `locked_until != null` и `locked_until > now()`:

  * отказ
  * HTTP 423

  ```json
  { "error": "locked", "lockedUntil": "<ISO-UTC>" }
  ```
* если `locked_until <= now()`:

  * считаем lock истёкшим
  * при успешном/следующем действии можно сбросить `locked_until=null`

### 3.3 Проверить email verified (только для email-логина)

Если вход выполняется по `email`, то:

* если `user.email_verified == false`:

  * HTTP 403

  ```json
  { "error": "email_not_verified" }
  ```

> MasterKey-only аккаунт может иметь `email_verified=false` и это нормально.

### 3.4 Проверить пароль (Argon2id)

* `PasswordHasher.Verify(password, user.password_hash)`

Если пароль неверный:

1. увеличить `failed_attempts` на 1
2. если `failed_attempts >= 3`:

   * установить `locked_until = now() + 3 minutes`
3. записать изменения в БД
4. вернуть:

   * обычно HTTP 401 `{ "error": "invalid_credentials" }`
   * если поставили lock прямо сейчас, допустимо вернуть HTTP 423 `{ "error":"locked", "lockedUntil": ... }`

     * **Рекомендуемое поведение для простоты**: если lock поставлен, возвращать 423 сразу.

### 3.5 Если пароль верный

1. сбросить:

   * `failed_attempts = 0`
   * `locked_until = NULL`
2. записать изменения в БД
3. создать `sessions` запись
4. вернуть успех

---

## 4) Создание session при логине (важно: без refresh пока)

Таблица `sessions` требует `refresh_token_hash NOT NULL`.
В итерации 3 refresh ещё нет, поэтому делаем **временную заглушку**:

### 4.1 Временный session-secret (заглушка)

* сгенерировать random 32 bytes
* `session_secret_hash = sha256Hex(raw)`
* записать `session_secret_hash` в `sessions.refresh_token_hash`

> Клиенту raw не возвращаем. Это чисто чтобы выполнить NOT NULL и иметь “сессию устройства”.

### 4.2 SessionRepository

Должен уметь:

* `CreateSession(userId, deviceId, refreshTokenHash, ip, userAgent) -> Session`

При создании сохраняем:

* `device_id` = request.deviceId
* `refresh_token_hash` = session_secret_hash (заглушка)
* `ip` = req peer ip (если доступно)
* `user_agent` = header User-Agent (если есть)
* `last_seen_at` = now

---

## 5) Репозитории: изменения/добавления

### 5.1 UserRepository (обязательно реализовать)

Добавить метод для обновления auth-состояния:

* `UpdateAuthState(userId, failedAttempts, lockedUntilNullable)`

или два метода:

* `UpdateFailedAttempts(userId, failedAttempts, lockedUntilNullable)`
* `ResetFailedAttempts(userId)`

**Требование:** изменения должны реально сохраняться в таблице `users`.

### 5.2 SessionRepository (обязательно реализовать)

* `CreateSession(...) -> Session`

---

## 6) Business layer (НЕ микросервисы, а классы внутри AuthService)

### 6.1 LoginService

Добавить класс `LoginService`:

Метод:

* `Login(email?, masterKey?, password, deviceId, ip, userAgent) -> LoginResult`

Шаги:

1. нормализовать вход
2. найти пользователя
3. проверить lock
4. проверить email_verified (если email-логин)
5. verify пароль Argon2id
6. обновить attempts/lock state
7. создать session
8. вернуть `userId`, `sessionId` (и при lock вернуть lockedUntil)

Ошибки как enum:

* `InvalidRequest`
* `InvalidCredentials`
* `EmailNotVerified`
* `Locked`
* `InternalError`

---

## 7) Контроллер

Расширить `AuthController`:

* `POST /auth/login`

Контроллер делает только:

* парсит JSON
* проверяет обязательные поля и “ровно одно из email/masterKey”
* вызывает `LoginService`
* мапит результат → HTTP

---

## 8) Ответы (формат)

### 8.1 Success

HTTP 200:

```json
{
  "ok": true,
  "userId": "<uuid>",
  "sessionId": "<uuid>"
}
```

### 8.2 invalid_request

HTTP 400:

```json
{ "error": "invalid_request" }
```

### 8.3 invalid_credentials

HTTP 401:

```json
{ "error": "invalid_credentials" }
```

### 8.4 email_not_verified

HTTP 403:

```json
{ "error": "email_not_verified" }
```

### 8.5 locked

HTTP 423:

```json
{ "error": "locked", "lockedUntil": "2026-01-04T18:12:00Z" }
```

---

## 9) Ручные проверки (curl)

### 9.1 Логин непроверенного email пользователя

```bash
curl -X POST http://localhost:8081/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"u@e.com","password":"123","deviceId":"dev1"}'
```

Ожидаемо: `403 email_not_verified`

### 9.2 Неверный пароль 3 раза (masterKey)

Запустить 3 раза:

```bash
curl -X POST http://localhost:8081/auth/login \
  -H "Content-Type: application/json" \
  -d '{"masterKey":"SOME_MASTER_KEY","password":"wrong","deviceId":"dev1"}'
```

Ожидаемо:

* 1–2 раз: `401 invalid_credentials`
* 3 раз: `423 locked` (рекомендуемо)

### 9.3 Во время lock

Сразу после lock:

```bash
curl -X POST http://localhost:8081/auth/login \
  -H "Content-Type: application/json" \
  -d '{"masterKey":"SOME_MASTER_KEY","password":"123","deviceId":"dev1"}'
```

Ожидаемо: `423 locked`

### 9.4 Успешный логин (после снятия lock или на чистом аккаунте)

```bash
curl -X POST http://localhost:8081/auth/login \
  -H "Content-Type: application/json" \
  -d '{"masterKey":"SOME_MASTER_KEY","password":"123","deviceId":"dev1"}'
```

Ожидаемо: `200` и вернёт `sessionId`

Проверка в БД:

* `users.failed_attempts` сброшен в 0
* `users.locked_until` NULL
* в `sessions` появилась запись с `device_id=dev1`

---

## 10) Что НЕ делать в итерации 3

* JWT access token
* Refresh token и rotation
* Logout / logout-others
* token_version bump
* role/permissions

Это следующая итерация.
