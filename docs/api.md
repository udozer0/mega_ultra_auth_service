# AuthService API

Base URL (docker-compose default): `http://localhost:8081`

## Health

### `GET /health`

```bash
curl -sS http://localhost:8081/health | jq
```

## DB

### `GET /db/ping`

```bash
curl -sS http://localhost:8081/db/ping | jq
```

## Auth

### `POST /auth/register`

Register with email:

```bash
curl -sS -X POST http://localhost:8081/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"u@e.com","password":"123"}' | jq
```

Register with masterKey:

```bash
curl -sS -X POST http://localhost:8081/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"masterKey":"SOME_MASTER_KEY","password":"123"}' | jq
```

Register with both:

```bash
curl -sS -X POST http://localhost:8081/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"u@e.com","masterKey":"SOME_MASTER_KEY","password":"123"}' | jq
```

Expected responses:
- `201` with `status=registered` (masterKey-only)
- `201` with `status=pending_email_verification` (email present)
- `400 {"error":"invalid_request"}`
- `409 {"error":"email_already_registered"}`
- `409 {"error":"masterkey_already_registered"}`

### `POST /auth/email/send-verification`

Always returns `200 {"ok":true}`.

```bash
curl -sS -X POST http://localhost:8081/auth/email/send-verification \
  -H 'Content-Type: application/json' \
  -d '{"email":"u@e.com"}' | jq
```

### `POST /auth/email/verify`

```bash
curl -sS -X POST http://localhost:8081/auth/email/verify \
  -H 'Content-Type: application/json' \
  -d '{"token":"<TOKEN_FROM_OUTBOX>"}' | jq
```

Expected responses:
- `200 {"ok":true}`
- `400 {"error":"invalid_or_expired_token"}`

### `POST /auth/login`

Login with email:

```bash
curl -sS -X POST http://localhost:8081/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"u@e.com","password":"123","deviceId":"dev-1"}' | jq
```

Login with masterKey:

```bash
curl -sS -X POST http://localhost:8081/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"masterKey":"SOME_MASTER_KEY","password":"123","deviceId":"dev-1"}' | jq
```

Expected responses:
- `200 {"ok":true,"userId":"...","accessToken":"...","refreshToken":"...","expiresIn":900}`
- `400 {"error":"invalid_request"}`
- `401 {"error":"invalid_credentials"}`
- `403 {"error":"email_not_verified"}`
- `423 {"error":"locked","lockedUntil":"2026-01-01T00:00:00Z"}`
- `500 {"error":"internal_error"}`

### `POST /auth/refresh`

Rotate refresh token and return new access+refresh:

```bash
curl -sS -X POST http://localhost:8081/auth/refresh \
  -H 'Content-Type: application/json' \
  -d '{"refreshToken":"<REFRESH_TOKEN>"}' | jq
```

Expected responses:
- `200 {"ok":true,"accessToken":"...","refreshToken":"...","expiresIn":900}`
- `400 {"error":"invalid_request"}`
- `401 {"error":"invalid_refresh"}`
- `500 {"error":"internal_error"}`

### `POST /auth/logout`

Logout by refresh token (idempotent):

```bash
curl -sS -X POST http://localhost:8081/auth/logout \
  -H 'Content-Type: application/json' \
  -d '{"refreshToken":"<REFRESH_TOKEN>"}' | jq
```

Expected responses:
- `200 {"ok":true}`
- `400 {"error":"invalid_request"}`
- `500 {"error":"internal_error"}`

### `POST /auth/logout-all`

Logout everywhere (bump user token_version + revoke all sessions).

Auth: `Authorization: Bearer <ACCESS_TOKEN>`

```bash
curl -sS -X POST http://localhost:8081/auth/logout-all \
  -H 'Authorization: Bearer <ACCESS_TOKEN>' \
  -H 'Content-Type: application/json' \
  -d '{}' | jq
```

Expected responses:
- `200 {"ok":true}`
- `401 {"error":"invalid_access"}`
- `500 {"error":"internal_error"}`

### `POST /auth/password/forgot`

Request password reset token.

Always returns `200 {"ok":true}` (does not leak email existence).

```bash
curl -sS -X POST http://localhost:8081/auth/password/forgot \
  -H 'Content-Type: application/json' \
  -d '{"email":"user@example.com"}' | jq
```

Expected responses:
- `200 {"ok":true}`

### `POST /auth/password/reset`

Reset password by token.

```bash
curl -sS -X POST http://localhost:8081/auth/password/reset \
  -H 'Content-Type: application/json' \
  -d '{"token":"<RESET_TOKEN>","newPassword":"newpass"}' | jq
```

Expected responses:
- `200 {"ok":true}`
- `400 {"error":"invalid_request"}`
- `400 {"error":"invalid_or_expired_token"}`
- `500 {"error":"internal_error"}`

### `POST /auth/password/change`

Change password for authorized user.

Auth: `Authorization: Bearer <ACCESS_TOKEN>`

```bash
curl -sS -X POST http://localhost:8081/auth/password/change \
  -H 'Authorization: Bearer <ACCESS_TOKEN>' \
  -H 'Content-Type: application/json' \
  -d '{"currentPassword":"123","newPassword":"12345678"}' | jq
```

Expected responses:
- `200 {"ok":true,"accessToken":"...","refreshToken":"...","expiresIn":900}`
- `400 {"error":"invalid_request"}`
- `400 {"error":"weak_password"}`
- `401 {"error":"invalid_access"}`
- `403 {"error":"invalid_current_password"}`
- `500 {"error":"internal_error"}`

## Device login (QR)

Flow:

1) Device A (not authorized) calls `POST /auth/device-login/start` and shows QR with `requestId` + `code`.

2) Device B (authorized) scans QR and calls `POST /auth/device-login/approve`.

3) Device A polls `GET /auth/device-login/poll?...` until it receives tokens (one-time).

### `POST /auth/device-login/start`

Public endpoint.

```bash
curl -sS -i -X POST http://localhost:8081/auth/device-login/start \
  -H 'Content-Type: application/json' \
  -d '{"deviceId":"devA"}'
```

Expected responses:
- `201 {"ok":true,"requestId":"...","code":"...","expiresIn":120}`
- `400 {"error":"invalid_request"}`
- `429 {"error":"rate_limited"}`
- `500 {"error":"internal_error"}`

### `POST /auth/device-login/approve`

Auth: `Authorization: Bearer <ACCESS_TOKEN>`

```bash
curl -sS -i -X POST http://localhost:8081/auth/device-login/approve \
  -H 'Authorization: Bearer <ACCESS_TOKEN>' \
  -H 'Content-Type: application/json' \
  -d '{"requestId":"<ID>","code":"<CODE>"}'
```

Expected responses:
- `200 {"ok":true}`
- `400 {"error":"invalid_request"}`
- `400 {"error":"invalid_or_expired_request"}`
- `401 {"error":"invalid_access"}`
- `500 {"error":"internal_error"}`

### `GET /auth/device-login/poll`

Public endpoint.

```bash
curl -sS -i "http://localhost:8081/auth/device-login/poll?requestId=<ID>&code=<CODE>"
```

Expected responses:
- `200 {"status":"pending"}`
- `200 {"status":"approved","accessToken":"...","refreshToken":"...","expiresIn":900}`
- `400 {"error":"invalid_request"}`
- `400 {"error":"invalid_or_expired_request"}`
- `429 {"error":"rate_limited"}`
- `500 {"error":"internal_error"}`

### `POST /auth/email/bind/start`

Start email bind (only for authorized user).

Auth: `Authorization: Bearer <ACCESS_TOKEN>`

```bash
curl -sS -X POST http://localhost:8081/auth/email/bind/start \
  -H 'Authorization: Bearer <ACCESS_TOKEN>' \
  -H 'Content-Type: application/json' \
  -d '{"email":"new@example.com"}' | jq
```

Expected responses:
- `200 {"ok":true}`
- `400 {"error":"invalid_request"}`
- `401 {"error":"invalid_access"}`
- `409 {"error":"email_already_registered"}`
- `500 {"error":"internal_error"}`

### `POST /auth/email/bind/confirm`

Confirm email bind by token.

```bash
curl -sS -X POST http://localhost:8081/auth/email/bind/confirm \
  -H 'Content-Type: application/json' \
  -d '{"token":"<TOKEN_FROM_OUTBOX>"}' | jq
```

Expected responses:
- `200 {"ok":true}`
- `400 {"error":"invalid_request"}`
- `400 {"error":"invalid_or_expired_token"}`
- `409 {"error":"email_already_registered"}`
- `500 {"error":"internal_error"}`

### `GET /auth/sessions`

List active sessions for current user.

Auth: `Authorization: Bearer <ACCESS_TOKEN>`

```bash
curl -sS http://localhost:8081/auth/sessions \
  -H 'Authorization: Bearer <ACCESS_TOKEN>' | jq
```

Expected responses:
- `200 {"ok":true,"currentSessionId":"...","sessions":[...]}`
- `401 {"error":"invalid_access"}`
- `500 {"error":"internal_error"}`

### `POST /auth/logout-others`

Logout all sessions except current.

Auth: `Authorization: Bearer <ACCESS_TOKEN>`

```bash
curl -sS -X POST http://localhost:8081/auth/logout-others \
  -H 'Authorization: Bearer <ACCESS_TOKEN>' \
  -H 'Content-Type: application/json' \
  -d '{}' | jq
```

Expected responses:
- `200 {"ok":true,"revokedCount":3}`
- `401 {"error":"invalid_access"}`
- `500 {"error":"internal_error"}`

### `POST /auth/sessions/revoke`

Revoke a specific session by sessionId. Idempotent: unknown/ чужая сессия тоже возвращает `{ok:true}`.

Auth: `Authorization: Bearer <ACCESS_TOKEN>`

```bash
curl -sS -X POST http://localhost:8081/auth/sessions/revoke \
  -H 'Authorization: Bearer <ACCESS_TOKEN>' \
  -H 'Content-Type: application/json' \
  -d '{"sessionId":"<SESSION_ID>"}' | jq
```

Expected responses:
- `200 {"ok":true}`
- `400 {"error":"invalid_request"}`
- `401 {"error":"invalid_access"}`
- `500 {"error":"internal_error"}`

## JWKS

### `GET /.well-known/jwks.json`

Get public keys for JWT verification:

```bash
curl -sS http://localhost:8081/.well-known/jwks.json | jq
```

## Postgres helpers (dev)

Get latest verification token for email:

```bash
docker compose exec -T postgres psql -U auth -d auth -Atc \
  "select payload->>'token' from outbox_messages where type='email_verification' and destination='u@e.com' order by created_at desc limit 1;"
```
