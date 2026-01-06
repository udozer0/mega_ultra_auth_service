# Итерация 7 (AuthService C++ / Drogon)
## Change password (из ЛК) + security hardening + cleanup сессий/цепочек + docs/tests

Итерация 6 делает forgot/reset + email bind + logout-all + tv/token_version check.
Итерация 7 закрывает оставшийся обязательный сценарий "Управление аккаунтом (смена пароля)" и добавляет минимальные меры, чтобы это не было цирком.

---

## 0) Definition of Done (DoD)

Итерация 7 завершена, если:

1) Реализован endpoint смены пароля (auth-required):
   - `POST /auth/password/change`

2) Смена пароля:
   - требует access JWT (через AccessGuard)
   - требует `currentPassword` (если у пользователя есть пароль)
   - проверяет новый пароль (минимальная валидация)
   - обновляет password_hash (Argon2id)
   - делает "logout everywhere кроме текущего" ИЛИ "logout-all" (см. раздел 2.4)
   - bump token_version (чтобы access токены старые умерли)

3) Refresh токены после смены пароля:
   - старые refresh должны стать `invalid_refresh`

4) Добавлены unit-тесты (gtest/gmock) для смены пароля:
   - успех
   - неверный currentPassword
   - попытка с пустым/слабым newPassword (минимально)
   - проверка revoke sessions + bump tv

5) `docs/api.md` обновлён:
   - новый endpoint + curl + expected responses

6) Лёгкий housekeeping для сессий:
   - утилита/метод для "revoke all except current" используется повторно, без копипасты
   - опционально: cleanup цепочек replaced_by (см. раздел 6)

---

## 1) API: POST `/auth/password/change`

### 1.1 Auth
Требуется:
- `Authorization: Bearer <accessToken>`
- userId берём из `sub`, currentSessionId из `sid` (через AccessGuard)

### 1.2 Request
```json
{
  "currentPassword": "oldpass",
  "newPassword": "newpass"
}
1.3 Response (успех)
HTTP 200

json
Копировать код
{ "ok": true }
1.4 Ошибки
400 invalid_request (битый JSON/нет поля)

401 invalid_access (JWT/guard)

403 invalid_current_password

400 weak_password (если newPassword не проходит минимальную проверку)

Примеры:

json
Копировать код
{ "error": "invalid_current_password" }
json
Копировать код
{ "error": "weak_password" }
2) Бизнес-правила смены пароля
2.1 Валидация newPassword (минимальная, но не нулевая)
Чтобы не устраивать “пароль = 1”, ставим минимум:

длина >= 8

не пустой
(без сложных политик, но хотя бы так)

2.2 Проверка currentPassword
Получаем пользователя по userId (sub)

Сравниваем currentPassword с users.password_hash через Argon2 verify

Если неверно → 403 invalid_current_password

2.3 Обновление пароля
users.password_hash = Argon2id(newPassword)

(опционально) users.password_changed_at = now() (если поля нет — не добавляем сейчас)

2.4 Что делать с сессиями
Нужно выбрать поведение.

Выбираем безопасное и удобное (рекомендовано):

отозвать все сессии пользователя кроме текущей (по sid из access)

затем bump token_version (чтобы даже access токены старых устройств умерли)

Почему не "logout-all включая текущую":

UX хуже, пользователь сразу вылетает

но при этом безопасность почти та же, если мы оставляем только текущую

Итого:

SessionRepository.RevokeAllExcept(userId, currentSessionId)

UserRepository.IncrementTokenVersion(userId)

Важно: bump tv убивает access токены и текущего устройства тоже, если его access был со старым tv.
Поэтому порядок:

bump token_version

выдать пользователю НОВЫЙ access/refresh? (см. 2.5)

2.5 Возврат новых токенов после смены пароля (обязательно решить)
Варианты:

Вариант A (лучший UX):

после смены пароля возвращать новый accessToken и refreshToken для текущей сессии

Тогда response будет:

json
Копировать код
{
  "ok": true,
  "accessToken": "<new>",
  "refreshToken": "<new>",
  "expiresIn": 900
}
Вариант B (проще):

вернуть просто {ok:true} и клиент должен перелогиниться

но тогда bump tv убьёт текущий access, и пользователь “вылетит” моментально

Чтобы не делать цирк, в итерации 7 берём Вариант A.

Как сделать A правильно:

после обновления пароля:

rotation refresh для текущей session (как в refresh flow)

выдать новый access с новым tv

это требует доступа к:

IAccessTokenIssuer

IRefreshTokenGenerator

ISessionRepository (rotate/recreate session)

если rotate сложно: можно создать новую session для текущего deviceId и ревокнуть старую.

3) Repo layer: что нужно
3.1 UserRepository
GetById(userId) (если ещё нет)

UpdatePasswordHash(userId, newHash)

IncrementTokenVersion(userId) -> newVersion

3.2 SessionRepository
Нужно уже имеющееся:

RevokeAllExcept(userId, currentSessionId)

плюс для варианта 2.5A:

либо RotateCurrentSession(sessionId, newRefreshHash, newSessionId?)

либо CreateSession(...) + RevokeSession(oldSessionId, replacedByNew) (как refresh rotation)

4) Business layer
4.1 PasswordChangeService (новый)
Метод:

ChangePassword(userId, currentSessionId, currentPassword, newPassword, deviceId/ip/ua?) -> ChangePasswordResult

Шаги:

validate newPassword

load user

verify currentPassword

update password_hash

bump token_version

revoke all sessions except current

выдать новые access+refresh для текущей сессии (вариант A)

вернуть токены

Ошибки:

InvalidCurrentPassword

WeakPassword

NotFound/InvalidAccess (если user не найден)

InternalError

5) Контроллер
Добавить в AuthController:

POST /auth/password/change
Требует AccessGuard.

6) Housekeeping сессий (минимально)
Цель: не плодить мусор.

6.1 Убедиться, что revoke-операции:
идемпотентны (revoked_at IS NULL)

не ломают цепочки refresh rotation

6.2 Опционально (если легко): cleanup endpoint
Можно добавить НЕ ПУБЛИЧНЫЙ endpoint (или вообще не делать HTTP):

метод репозитория DeleteRevokedOlderThan(days)
Но это можно вынести дальше. В итерации 7 достаточно не ухудшить.

7) Тесты (GoogleTest + gMock)
7.1 tests/PasswordChangeServiceTest.cpp
Сценарии:

success:

verify currentPassword OK

UpdatePasswordHash вызван

IncrementTokenVersion вызван

RevokeAllExcept вызван с currentSessionId

возвращены новые tokens

invalid current password:

UpdatePasswordHash не вызывается

sessions не трогаются

weak password:

вообще никаких side effects

internal errors (repo throws/returns error) → корректный error mapping

8) docs/api.md
Добавить:

POST /auth/password/change

curl пример с Authorization

success response (с новыми токенами)

ошибки 401/403/400

9) Ручные проверки (curl)
Логин → получить access/refresh

Change password:

bash
Копировать код
curl -sS -i -X POST http://localhost:8081/auth/password/change \
  -H "Authorization: Bearer <ACCESS>" \
  -H "Content-Type: application/json" \
  --data-binary '{"currentPassword":"123","newPassword":"12345678"}'
Ожидаемо: 200 и новые tokens.

Старый refresh → invalid_refresh

Старый access → invalid_access (tv mismatch) или 401 после проверки

10) Что НЕ делать в итерации 7
QR login (это итерация 8)

change email (если email уже есть)

rate limiting/redis

key rotation (kid rotation)

Iter7 выполнена по iter7.md
✅ Реализовано
Endpoint
POST /auth/password/change (AccessGuard обязателен)
Бизнес-логика смены пароля (PasswordChangeService)
Проверка newPassword:
не пустой
длина >= 8 → иначе 400 weak_password
Проверка currentPassword через Argon2 verify → иначе 403 invalid_current_password
Обновление users.password_hash (Argon2id)
bump token_version (incrementTokenVersion() теперь возвращает новый tv)
logout-everywhere кроме текущего: revokeAllExcept(userId, currentSessionId)
Чтобы не “убить” текущую сессию UX’ом, реализован вариант A:
refresh rotation для текущей сессии через создание новой session + revoke старой с replaced_by
возвращаются новые accessToken/refreshToken/expiresIn с новым tv
Housekeeping/переиспользование
Используется revokeAllExcept (без копипасты).
Цепочки refresh rotation сохраняются: revokeSession(old, replacedByNew).
Repo изменения (ровно под Iter7)
ISessionRepository::findById() + реализация в SessionRepository
IUserRepository::updatePasswordHash() добавлен
IUserRepository::incrementTokenVersion() теперь возвращает int newVersion
обновлены моки/стабы и места вызова (logout-all и тестовые репозитории)
Unit-тесты
tests/PasswordChangeServiceTest.cpp:
success
invalid current password
weak password
проверка side effects (update hash, bump tv, revokeAllExcept, rotation)
docs
docs/api.md обновлён: добавлен POST /auth/password/change с curl и expected responses.
✅ Сборка/тесты
cmake --build build_tests и ctest проходят.
Статус
Все пункты Iter7 из iter7.md выполнены, TODO по Iter7 закрыт полностью.

