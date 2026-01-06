# Quality Report (Iter9)

Этот документ фиксирует воспроизводимые результаты качества AuthService после Iter8.

---

## 1) Окружение

Заполнить после прогона:

- CPU:
- RAM:
- OS:
- Docker:
- Postgres image:
- AuthService build:

---

## 2) Как запускать

### 2.1 Integration (docker compose + pytest)

```bash
bash scripts/it9_integration.sh
```

Что делает:

- поднимает `docker-compose.integration.yml` (Postgres + AuthService)
- ждёт `GET /health`
- запускает `pytest -q tests/integration -s`
- при фейле печатает `docker compose logs auth --tail=200`
- останавливает окружение и удаляет volume (`down -v`)

### 2.2 Load (k6)

Требуется установленный `k6`.

```bash
k6 run tests/load/k6/login_lock.js
k6 run tests/load/k6/refresh_rotation.js
k6 run tests/load/k6/device_login_poll.js
```

---

## 3) Integration results

Сценарии:

- S1: register → verify → login → refresh rotation → logout
- S2: forgot → reset → old refresh invalid + old access invalid (tv mismatch)
- S4: device-login start → approve → poll → consumed

Результат: (заполнить)

- ✅ all green / ❌ failures

---

## 4) Load results

Заполнить результаты после реального прогона.

| Scenario | VUs | Duration/Iterations | RPS | p95 latency | 5xx | Notes |
|---|---:|---:|---:|---:|---:|---|
| login_lock |  |  |  |  |  | |
| refresh_rotation |  |  |  |  |  | |
| device_login_poll |  |  |  |  |  | |

Минимальные требования:

- unexpected 5xx = 0
- нет успешного reuse старого refresh
- device-login poll не выдаёт approved более 1 раза на request

---

## 5) Выводы / ограничения

- Узкие места (заполнить после прогона)
- Что улучшить:
  - Redis limiter (если появится multi-instance)
  - индексы / query plans
  - DB pool / connection reuse
