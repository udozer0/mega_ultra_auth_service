# Iter9 load tests (k6)

## Prerequisites

- `k6` installed locally
- AuthService started (e.g. via `docker compose -f docker-compose.integration.yml up -d --build`)

Base URL can be overridden:

- `BASE_URL` (default: `http://localhost:8081`)

## Run

```bash
k6 run tests/load/k6/login_lock.js
k6 run tests/load/k6/refresh_rotation.js
k6 run tests/load/k6/device_login_poll.js
```
