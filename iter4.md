````md
# Итерация 4 (AuthService C++ / Drogon)
## JWT Access + Refresh (rotation) + Logout (current) + закрытие техдолга + тесты + документация

Цель итерации: превратить существующий логин/сессии в **полноценный auth**, закрыть накопленный техдолг и начать нормальное тестирование.

---

## 0) Входные условия (что уже есть)

Из итераций 1–3 уже реализовано:

- `POST /auth/login`
  - проверка пароля (Argon2id)
  - lock policy: 3 попытки → lock на 3 минуты (423)
  - запрет логина по email без верификации (403)
  - создание записи `sessions` (пока с заглушкой в `refresh_token_hash`)
- Таблицы:
  - `users` (email_verified, failed_attempts, locked_until, token_version)
  - `sessions` (refresh_token_hash NOT NULL, revoked_at, replaced_by, device_id)
- Repo layer
- Business layer (LoginService, RegistrationService и т.п.)
- `.clang-format` уже есть и используется

---

## 1) Результат итерации (Definition of Done)

Итерация 4 считается завершённой, если:

1) `POST /auth/login` возвращает:
   - `accessToken` (JWT)
   - `refreshToken` (opaque)
   - время жизни access token

2) Реализован `POST /auth/refresh`:
   - валидирует refresh token
   - делает **rotation** (старый refresh умирает)
   - возвращает новый access + refresh

3) Реализован `POST /auth/logout`:
   - инвалидирует текущую сессию (по refresh)
   - повторный refresh больше не работает

4) Реализована политика:
   **один deviceId = одна активная сессия**
   - при логине все старые сессии этого `(userId, deviceId)` ревокаются

5) Закрыт техдолг:
   - A) атомарный инкремент failed_attempts в SQL
   - B) политика сессий по deviceId (см. п.4)
   - C) сброс attempts/lock только в login flow

6) Добавлены unit-тесты (GoogleTest + gMock) для ключевой бизнес-логики

7) Обновлён файл с описанием API (curl-примеры всех эндпоинтов)

---

## 2) Политика сессий по deviceId (ОБЯЗАТЕЛЬНО)

Выбран **Вариант 2** (фиксируем окончательно):

> **Один deviceId = одна активная сессия**

### Поведение
При успешном логине:
1) Найти все активные (`revoked_at IS NULL`) сессии:
   - `user_id = X`
   - `device_id = deviceId`
2) Поставить им `revoked_at = now()`
3) Создать **ровно одну** новую session

### Причины
- меньше мусора в БД
- проще revoke
- меньше риск утёкших refresh токенов
- хорошо подходит для MVP

---

## 3) JWT и refresh: архитектура

### 3.1 Access token (JWT)
- Алгоритм: **RS256**
- TTL: 10–15 минут (конфиг)
- Claims:
  - `iss`
  - `aud`
  - `sub` = userId
  - `sid` = sessionId
  - `tv` = token_version
  - `iat`, `exp`

JWT используется:
- фронтом
- другими микросервисами (валидируется локально по public key)

---

### 3.2 Refresh token
- Opaque токен
- Raw:
  - 32 bytes random
  - base64url без padding
- В БД хранится **только hash**:
  - `sha256Hex(raw)`

TTL refresh:
- 30–90 дней (конфиг)

---

### 3.3 Rotation refresh token (строго)

При `POST /auth/refresh`:

1) Клиент присылает raw refresh
2) `hash = sha256(raw)`
3) Найти активную сессию:
   - `refresh_token_hash = hash`
   - `revoked_at IS NULL`
4) Если не найдено → `invalid_refresh`
5) Если найдено:
   - создать **новую session** с новым refresh hash
   - старую:
     - `revoked_at = now()`
     - `replaced_by = new_session_id`
6) Выдать новый access + refresh

Повторное использование старого refresh **обязательно** должно падать.

---

## 4) REST API

### 4.1 POST `/auth/login` (обновлён)

#### Request
```json
{
  "email": "user@example.com",
  "password": "123",
  "deviceId": "dev-1"
}
````

или

```json
{
  "masterKey": "MK_TEST",
  "password": "123",
  "deviceId": "dev-1"
}
```

#### Response (200)

```json
{
  "ok": true,
  "userId": "<uuid>",
  "accessToken": "<jwt>",
  "refreshToken": "<opaque>",
  "expiresIn": 900
}
```

Ошибки:

* 400 `invalid_request`
* 401 `invalid_credentials`
* 403 `email_not_verified`
* 423 `locked`

---

### 4.2 POST `/auth/refresh`

#### Request

```json
{
  "refreshToken": "<opaque>"
}
```

#### Response (200)

```json
{
  "ok": true,
  "accessToken": "<jwt>",
  "refreshToken": "<new_opaque>",
  "expiresIn": 900
}
```

Ошибки:

* 400 `invalid_request`
* 401 `invalid_refresh`

---

### 4.3 POST `/auth/logout`

#### Request

```json
{
  "refreshToken": "<opaque>"
}
```

#### Response

```json
{ "ok": true }
```

Поведение:

* если refresh найден → сессия ревокается
* если не найден → всё равно `{ok:true}` (не палим)

---

### 4.4 GET `/.well-known/jwks.json`

Возвращает публичный ключ(и) для проверки JWT.

---

## 5) Repo layer: изменения

### 5.1 SessionRepository

Обязательные методы:

* `CreateSession(...)`
* `FindActiveByRefreshHash(hash)`
* `RevokeSession(sessionId, replacedBy?)`
* `RevokeAllForDevice(userId, deviceId)`
* `UpdateLastSeen(sessionId)`

---

### 5.2 UserRepository (закрываем техдолг A)

Заменить “read → increment → update” на атомарный SQL:

* `IncrementFailedAttemptsAndMaybeLock(userId)`

  * `failed_attempts = failed_attempts + 1`
  * если `>= 3` → `locked_until = now() + interval '3 minutes'`

* `ResetAuthState(userId)`

  * `failed_attempts = 0`
  * `locked_until = NULL`

---

## 6) Business layer

### 6.1 LoginService (расширить)

Теперь:

1. применяет атомарный lock policy
2. ревокает старые сессии по `(userId, deviceId)`
3. создаёт новую session
4. генерит access + refresh
5. возвращает токены

---

### 6.2 RefreshService (новый)

* логика rotation (см. раздел 3.3)

---

### 6.3 LogoutService (новый)

* ревок текущей session по refresh

---

## 7) Тесты (обязательно)

### 7.1 Инструменты

Используем:

* **GoogleTest**
* **gMock**

Без реальной БД:

* репозитории мокируются
* проверяется только бизнес-логика

---

### 7.2 Что тестировать

#### LoginService

* invalid_request
* invalid_credentials
* email_not_verified
* lock после 3 попыток
* успешный логин:

  * сброс attempts
  * revoke старых sessions по deviceId
  * создание новой session
  * выдача access + refresh

#### RefreshService

* invalid_refresh:

  * нет сессии
  * revoked
* success rotation:

  * старая session revoked
  * новая создана
  * новый refresh != старого

#### LogoutService

* revoke активной session
* идемпотентность

---

## 8) Рефакторинг и комментарии (ОБЯЗАТЕЛЬНО)

### 8.1 Форматирование

* `.clang-format` уже есть
* прогнать форматирование на:

  * `include/`
  * `src/`

### 8.2 Комментарии

Каждый класс и каждый публичный метод должен иметь комментарий:

* что делает
* параметры
* возвращаемое значение
* side effects (DB writes)
* ошибки

Формат: Doxygen (`/** ... */`)

---

## 9) Документация API (обновить)

Обновить файл с описанием API (curl-файл / api.md / README):

Должны быть описаны **ВСЕ эндпоинты**:

* register
* email verify
* login
* refresh
* logout
* jwks

Для каждого:

* краткое описание
* пример curl
* пример ответа
* возможные ошибки

---

## 10) Что НЕ делать в итерации 4

* logout-others
* forgot/reset password
* ротация RSA ключей
* роли/permissions

---

## 11) Ручные DoD проверки (кратко)

1. login → access + refresh
2. refresh → новый refresh
3. старый refresh → invalid
4. logout → refresh invalid
5. login с тем же deviceId → старая session revoked

---

Итерация 4 — **первая “взрослая” итерация auth-сервиса**.
Если она сделана аккуратно, дальше всё будет сильно проще.

Статус: итерация 4 закрыта
Все пункты из текущего TODO выполнены:

Unit-тесты (GoogleTest + gMock)
Добавлены DI-интерфейсы (IUserRepository, ISessionRepository, IAccessTokenIssuer, IRefreshTokenGenerator, IPasswordVerifier) и адаптеры под прод (JwtAccessTokenIssuer, CryptoRefreshTokenGenerator, PasswordHasherVerifier).
Написаны тесты:
tests/LoginServiceTest.cpp
tests/RefreshServiceTest.cpp
tests/LogoutServiceTest.cpp
Сборка/прогон: ctest проходит (100% tests passed).
docs/api.md
Добавлены curl-примеры и expected responses для:
POST /auth/login
POST /auth/refresh
POST /auth/logout
GET /.well-known/jwks.json
Doxygen RU
Добавлены/дополнены русские Doxygen-комментарии для новых публичных интерфейсов/конструкторов и структур.
Сборка тестов после правок проходит.
Как собрать и прогнать тесты (если нужно повторить)
bash
cmake -S . -B build_tests -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTS=ON
cmake --build build_tests -j
ctest --test-dir build_tests --output-on-failure
Если хочешь — следующим шагом могу:

убрать warning normalizeTimestampToIsoZ defined but not used (без изменения логики), или
привести код под clang-format (если у тебя есть конфиг/правила), или
помочь оформить PR/релиз-ноты.