# Итерация 8 (AuthService C++ / Drogon)
## QR / Device Login (вход через другое устройство) + защита от спама + тесты + docs

Цель итерации: реализовать “вход при помощи другого устройства” через QR-код:
- устройство A (неавторизовано) показывает QR
- устройство B (авторизовано) сканирует и подтверждает
- устройство A получает access/refresh и становится авторизованным

Это отдельный мини-протокол. Делаем безопасно, но без лишней бюрократии.

---

## 0) Definition of Done (DoD)

Итерация 8 завершена, если:

1) Реализован flow device-login (QR):
   - A: `POST /auth/device-login/start` → получает `requestId` + `code` (для QR)
   - A: `GET /auth/device-login/poll?requestId=...&code=...` → ждёт approve и получает токены
   - B: `POST /auth/device-login/approve` (auth required) → подтверждает request и выбирает deviceId для A

2) Реализована безопасность:
   - request одноразовый
   - TTL (например 2 минуты)
   - rate limiting (минимальный, без Redis) на start и poll
   - approve доступен только по access JWT
   - approve может сделать только пользователь, который реально залогинен

3) Реализована запись в БД:
   - создаётся таблица `device_login_requests`
   - статус: pending → approved/denied/expired/consumed
   - хранится hash кода, а не raw код

4) При успешном approve:
   - создаётся session для device A (с policy “один deviceId = одна активная сессия”)
   - выдаются access+refresh как в обычном login
   - request становится consumed (одноразовый)

5) Добавлены unit-тесты (gtest + gMock) на все ключевые случаи:
   - happy path
   - expired
   - wrong code
   - reuse/consumed
   - approve чужого request (нельзя)
   - poll до approve (pending)

6) Обновлён `docs/api.md` с curl примерами для 3 эндпоинтов и описанием потока.

---

## 1) Дизайн: как именно работает протокол

### Участники
- **Device A**: новое устройство, не залогинено (хочет войти)
- **Device B**: уже залогиненное устройство пользователя (подтверждает)

### Высокоуровневый flow
1) A → start → получает `requestId` + `code` (код в QR)
2) B сканирует QR: содержит `requestId` + `code`
3) B → approve (с access JWT) → сервер связывает request с userId и создаёт session для device A
4) A → poll → получает готовые токены (1 раз) → request consumed

---

## 2) БД: новая таблица `device_login_requests`

Добавить миграцию:
- `migrations/004_device_login_requests.sql`

### 2.1 Схема (рекомендовано)
```sql
CREATE TABLE IF NOT EXISTS device_login_requests (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  code_hash TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending','approved','denied','expired','consumed')),
  user_id UUID NULL,
  device_id TEXT NULL,              -- deviceId, которое будет назначено для Device A
  ip TEXT NULL,
  user_agent TEXT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL,
  approved_at TIMESTAMPTZ NULL,
  consumed_at TIMESTAMPTZ NULL
);

CREATE INDEX IF NOT EXISTS idx_dlr_pending_expires ON device_login_requests(status, expires_at);
CREATE INDEX IF NOT EXISTS idx_dlr_code_hash ON device_login_requests(code_hash);
2.2 Почему code_hash
QR код видит кто угодно. Храним только sha256(code).

2.3 TTL
expires_at = now() + interval '2 minutes' (конфиг)

expired считается, если now() > expires_at

3) API: Endpoints
3.1 POST /auth/device-login/start (Device A)
Auth
НЕ требуется (публичный).

Request
Опционально можно принять device hints, но для MVP проще:

json
Копировать код
{
  "deviceId": "devA-1"
}
Если не хочешь передавать deviceId заранее — можно не принимать и задавать на approve.
Но у тебя policy “1 deviceId = 1 session”, так что лучше передавать deviceId сразу.

Минимальная валидация:

deviceId не пустой

длина <= 128

Response (201)
json
Копировать код
{
  "ok": true,
  "requestId": "<uuid>",
  "code": "<opaque_code>",
  "expiresIn": 120
}
Серверная логика
сгенерировать raw code: 32 bytes → base64url

code_hash = sha256Hex(raw code)

создать запись device_login_requests:

status=pending

device_id = request.deviceId

expires_at = now + TTL

ip/user_agent из запроса A (если доступно)

вернуть requestId + raw code

Rate limiting (минимальный, без Redis)
лимит по IP: например 10 start в минуту

реализация: in-memory token bucket (на 1 инстанс это ок)

если превышено: 429 { "error":"rate_limited" }

3.2 POST /auth/device-login/approve (Device B)
Auth
Требуется access JWT (через AccessGuard).

Request
json
Копировать код
{
  "requestId": "<uuid>",
  "code": "<opaque_code>"
}
Response
200:

json
Копировать код
{ "ok": true }
Ошибки:

400 invalid_request

401 invalid_access (нет/битый JWT)

400 invalid_or_expired_request (если request не pending или expired или код не совпал)

Серверная логика
hash = sha256(code)

найти request по id

проверки:

status == pending

expires_at > now

code_hash совпал

set:

user_id = userId из JWT

status = approved

approved_at = now

вернуть ok:true

Deny endpoint можно добавить позже. Для MVP достаточно approve и expiry.

3.3 GET /auth/device-login/poll (Device A)
Auth
НЕ требуется.

Query params
requestId

code

Пример:
GET /auth/device-login/poll?requestId=...&code=...

Response варианты
pending
HTTP 200:

json
Копировать код
{ "status": "pending" }
approved (и выдача токенов)
HTTP 200:

json
Копировать код
{
  "status": "approved",
  "accessToken": "<jwt>",
  "refreshToken": "<opaque>",
  "expiresIn": 900
}
expired/invalid
HTTP 400:

json
Копировать код
{ "error": "invalid_or_expired_request" }
Серверная логика poll
hash = sha256(code)

найти request по id

проверить code_hash совпал

если expires_at <= now:

(опционально) статус=expired

вернуть 400 invalid_or_expired_request

если status == pending:

вернуть pending

если status == approved:

выдать токены для user_id:

применить policy deviceId:

revoke all sessions for (user_id, device_id from request)

create new session with refresh hash

access JWT: sub=user_id, sid=session_id, tv=current token_version

пометить request consumed:

status=consumed, consumed_at=now

вернуть access+refresh

если status == consumed:

вернуть 400 invalid_or_expired_request (одноразово)

Rate limiting poll
по IP: например 60 poll/min

если превышено: 429 rate_limited

В будущем можно сделать long-poll или websocket. Сейчас short poll норм.

4) Repo layer
4.1 Новый репозиторий
DeviceLoginRequestRepository + интерфейс:

CreatePending(deviceId, codeHash, expiresAt, ip, userAgent) -> Request {id, expiresAt}

FindById(id) -> optional<Request>

Approve(id, userId) -> bool (true если обновил pending->approved)

Consume(id) -> bool (approved->consumed)

MarkExpiredIfNeeded(id) -> void (опционально)

GetStatusForPoll(id, codeHash) -> Request (можно одним методом)

Все update операции делать идемпотентно через условия:

approve: WHERE id=? AND status='pending' AND expires_at > now()

consume: WHERE id=? AND status='approved'

5) Business layer
5.1 DeviceLoginService (новый)
Методы:

Start(deviceId, ip, userAgent) -> {requestId, codeRaw, expiresIn}

Approve(userId, requestId, codeRaw) -> Result

Poll(requestId, codeRaw, ip, userAgent) -> PollResult

PollResult:

Pending

Approved(tokens)

Invalid/Expired

5.2 Зависимости (через интерфейсы для тестов)
IDeviceLoginRequestRepository

IUserRepository (для token_version)

ISessionRepository (revoke for device + create session)

IAccessTokenIssuer

IRefreshTokenGenerator

IClock (рекомендовано для тестов TTL/exp)

(опционально) IRateLimiter (в тестах можно stub)

6) Контроллеры
Добавить в AuthController:

POST /auth/device-login/start

POST /auth/device-login/approve

GET /auth/device-login/poll

Использовать:

AccessGuard для approve

единые ошибки:

invalid_request

invalid_access

invalid_or_expired_request

rate_limited

7) Unit-тесты (GoogleTest + gMock)
Новый файл:

tests/DeviceLoginServiceTest.cpp

Сценарии:

Start:

CreatePending вызван

возвращается code + requestId

Approve happy path:

pending->approved

Approve wrong code:

invalid_or_expired_request

Poll pending:

status pending

Poll approved:

revoke sessions for (user, deviceId)

create new session

issue tokens

consume request

Poll reuse after consumed:

invalid_or_expired_request

Poll expired:

invalid_or_expired_request

8) docs/api.md
Добавить раздел “Device login (QR)”:

описание потока

curl для start/approve/poll

примеры ответов pending/approved/error

9) Ручные проверки (curl)
9.1 Start (A)
bash
Копировать код
curl -sS -X POST http://localhost:8081/auth/device-login/start \
  -H "Content-Type: application/json" \
  --data-binary '{"deviceId":"devA"}'
9.2 Approve (B)
bash
Копировать код
curl -sS -X POST http://localhost:8081/auth/device-login/approve \
  -H "Authorization: Bearer <ACCESS_B>" \
  -H "Content-Type: application/json" \
  --data-binary '{"requestId":"<ID>","code":"<CODE>"}'
9.3 Poll (A)
bash
Копировать код
curl -sS "http://localhost:8081/auth/device-login/poll?requestId=<ID>&code=<CODE>"
до approve: {"status":"pending"}

после approve: {"status":"approved", "accessToken":..., "refreshToken":...}

10) Что НЕ делать в итерации 8
websocket/long-poll

подтверждение “deny” (можно позже)

multi-tenant/roles

Redis rate-limit (in-memory достаточно для MVP)

Iter8 сделана по iter8.md (без вопросов)
✅ Реализовано
1) DB / миграция
Добавлена миграция: migrations/004_device_login_requests.sql
таблица device_login_requests
поля/статусы как в задании (pending/approved/denied/expired/consumed)
хранится code_hash (sha256), а не raw code
индексы: (status, expires_at) и code_hash
2) Repo layer
Модель: include/auth/models/DeviceLoginRequest.h
Интерфейс: include/auth/repositories/IDeviceLoginRequestRepository.h
Реализация: include/auth/repositories/DeviceLoginRequestRepository.h + src/repositories/DeviceLoginRequestRepository.cpp
createPending
findById
approveIfPendingValid (идемпотентно через условия status=pending AND expires_at>now AND code_hash=...)
consumeIfApprovedValid (approved→consumed, одноразово)
markExpiredIfNeeded
3) Business layer
Сервис: include/auth/services/DeviceLoginService.h + src/services/DeviceLoginService.cpp
start(deviceId, ip, ua):
генерирует code (32 bytes → base64url через IRawTokenGenerator)
пишет sha256Hex(code) в БД
TTL по env: DEVICE_LOGIN_TTL_SECONDS (default 120)
approve(userId, requestId, code):
делает pending -> approved (если код/TTL/status валидны)
poll(requestId, code, ip, ua):
pending → {status:"pending"}
approved → consume + выдача токенов:
revokeAllForDevice(userId, deviceId)
createSession + refresh hash
выдача access JWT с текущим token_version
4) Controller layer (3 endpoint’а)
В AuthController добавлены маршруты и реализации:

POST /auth/device-login/start (public)
rate limit 10/min по IP
201 {ok,true, requestId, code, expiresIn}
ошибки: 400 invalid_request, 429 rate_limited, 500 internal_error
POST /auth/device-login/approve (auth required через AccessGuard)
200 {ok:true}
ошибки: 400 invalid_request, 400 invalid_or_expired_request, 401 invalid_access, 500 internal_error
GET /auth/device-login/poll (public)
rate limit 60/min по IP
200 pending либо 200 approved + tokens
ошибки: 400 invalid_request, 400 invalid_or_expired_request, 429 rate_limited, 500 internal_error
Rate limit сделан in-memory token bucket внутри AuthController.cpp (как требовалось: без Redis).

5) Unit-тесты
Mock repo: tests/mocks/MockDeviceLoginRequestRepository.h
Тесты: tests/DeviceLoginServiceTest.cpp
Start happy
Approve happy
Approve wrong code
Poll pending
Poll approved (issue tokens + consume + revoke for device)
Poll consumed
Poll expired
6) docs
docs/api.md обновлён: добавлен раздел Device login (QR) с описанием flow и curl для start/approve/poll + expected responses.
7) Сборка/тесты
cmake --build build_tests и ctest проходят.
Статус
Iter8 выполнена, все пункты TODO отмечены completed.