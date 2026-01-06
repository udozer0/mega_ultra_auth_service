# Итерация 9 (Quality Stage): Интеграционные тесты + стресс/нагрузка + отчёт с результатами

После Iter8 у нас **функционально всё готово**. Iter9 нужна, чтобы это выглядело не как “оно у меня на компе работает”, а как сервис, который можно показывать людям без стыда:
- интеграционные тесты (HTTP + реальный Postgres)
- нагрузочные тесты (k6/wrk)
- отчёт с цифрами (docs/quality-report.md)

---

## 0) Definition of Done (DoD)

Итерация 9 закрыта, если:

1) **Integration tests** запускаются одной командой и проходят:
   - поднимают AuthService + Postgres через docker compose
   - гоняют реальные HTTP сценарии (end-to-end)
   - при фейле печатают понятный лог

2) **Load tests** запускаются одной командой и выдают метрики:
   - RPS, p95 latency, error rate
   - минимум 3 сценария (login lock / refresh rotation / device-login poll)
   - нет неожиданных 5xx

3) Есть файл **`docs/quality-report.md`**:
   - как запускать
   - какое окружение
   - результаты (таблица)
   - выводы/ограничения

---

## 1) Интеграционные тесты: общий подход

### 1.1 Принцип
Интеграционные тесты:
- **не мокают** репозитории
- **не лезут** в сервисы напрямую
- работают через **HTTP API**, как настоящий клиент
- Postgres настоящий, миграции прогоняются как обычно

### 1.2 Инструмент
Рекомендуемый стек:
- **pytest** + `requests` + `psycopg` (или `psycopg2`)
- JSON парсинг стандартный

Почему так:
- легко дебажить
- быстро писать
- нормальные ассерты

---

## 2) Структура репозитория (добавить)

tests/
integration/
conftest.py
helpers/
http.py
db.py
tokens.py
wait.py
test_e2e_auth_flow.py
test_e2e_password_reset.py
test_e2e_device_login.py

load/
k6/
login_lock.js
refresh_rotation.js
device_login_poll.js
README.md

docker-compose.integration.yml
docs/quality-report.md

yaml
Копировать код

---

## 3) docker-compose.integration.yml (обязательно отдельный)

Создай `docker-compose.integration.yml` рядом с обычным compose.

### Требования
- отдельные volume (чтобы не убить dev данные)
- явные порты (например 8081 наружу)
- healthcheck на Postgres
- AuthService стартует, применяет миграции, поднимает HTTP

Пример (адаптируй под свои имена образов/сервисов):

```yaml
services:
  postgres:
    image: postgres:16
    environment:
      POSTGRES_DB: auth
      POSTGRES_USER: auth
      POSTGRES_PASSWORD: auth
    ports:
      - "54329:5432"
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U auth -d auth"]
      interval: 2s
      timeout: 2s
      retries: 30
    volumes:
      - pgdata_it9:/var/lib/postgresql/data

  auth:
    build:
      context: .
    environment:
      PORT: "8080"
      DB_DSN: "host=postgres port=5432 dbname=auth user=auth password=auth"
      DEVICE_LOGIN_TTL_SECONDS: "120"
      # если у тебя есть ISS/AUD
      JWT_ISSUER: "auth"
      JWT_AUDIENCE: "api"
    depends_on:
      postgres:
        condition: service_healthy
    ports:
      - "8081:8080"

volumes:
  pgdata_it9:
4) Интеграционные сценарии (E2E) — обязательные
Важное правило про “почту”
Мы не отправляем письма реально. Мы достаём токены из outbox в Postgres (она у тебя уже есть).
Это нормально. Это даже правильно, потому что outbox — источник истины.

5) Helpers для integration tests
5.1 helpers/wait.py
Функция ожидания доступности /health:

пинговать GET /health или /db/ping

таймаут 30–60 сек

если не поднялось — падать тестом

5.2 helpers/http.py
Обёртки:

post_json(url, payload, headers=None) -> (status, json)

get(url, headers=None) -> (status, json/text)

5.3 helpers/db.py
Подключение к Postgres интеграционного compose:

host=localhost

port=54329

user/password/db=auth

Сделать:

fetch_one(sql, params)

fetch_all(sql, params)

5.4 helpers/tokens.py (главное)
Функции вытаскивания токенов из outbox_messages:

Email verification token

outbox type например email_verification или email_bind_verification

вытаскиваем payload->>'token' и/или payload->>'email'

Password reset token

outbox type password_reset

вытаскиваем payload->>'token'

Пример SQL (адаптируй под свои поля outbox):

sql
Копировать код
SELECT payload->>'token'
FROM outbox_messages
WHERE type = $1
ORDER BY created_at DESC
LIMIT 1;
Если created_at нет, сортируй по id/времени вставки как доступно.

6) Integration tests: конкретные файлы и сценарии
6.1 test_e2e_auth_flow.py (S1)
register → verify → login → refresh → logout

Шаги:

POST /auth/register (email+password)

вытащить verification token из outbox (email_verification)

POST /auth/email/verify (token)

POST /auth/login → получить access+refresh

POST /auth/refresh по refresh → получить new refresh, новый access

повторить refresh со старым refresh → 401 invalid_refresh

POST /auth/logout (по текущему refresh) → ok:true

refresh после logout → 401 invalid_refresh

Ассерты:

коды ответов

наличие accessToken/refreshToken

что reuse refresh реально ломается

6.2 test_e2e_password_reset.py (S2)
forgot → reset → old refresh invalid + tv mismatch

Шаги:

зарегистрировать+верифицировать email

login → refresh1 + access1

POST /auth/password/forgot

достать reset token из outbox (password_reset)

POST /auth/password/reset с token + newPassword

POST /auth/refresh со старым refresh1 → 401 invalid_refresh

любой auth-required endpoint с access1 (например /auth/sessions) → 401 invalid_access (tv mismatch)

Ассерты:

reset ок

old refresh умер

old access умер через tv mismatch

6.3 test_e2e_device_login.py (S4)
device-login start → approve → poll → consumed

Шаги:

Device B: создать и залогинить пользователя → accessB

Device A: POST /auth/device-login/start → requestId+code

Device B: POST /auth/device-login/approve (Bearer accessB, requestId+code) → ok

Device A: GET /auth/device-login/poll → approved + access/refresh

Device A: повторный poll → 400 invalid_or_expired_request (consumed)

Device A: GET /auth/sessions с accessA → 200 (проверка токена)

7) Команды запуска integration
Добавь скрипт (не обязательно, но удобно):

scripts/it9_integration.sh

Команды:

bash
Копировать код
docker compose -f docker-compose.integration.yml up -d --build
pytest -q tests/integration -s
docker compose -f docker-compose.integration.yml down -v
Требование:

если pytest упал, всё равно выводим логи auth контейнера:

docker compose logs auth --tail=200

8) Нагрузочное тестирование (stress/load)
8.1 Инструмент
Выбираем k6 (чтобы было “красиво” и воспроизводимо).

Папка:

tests/load/k6/

Запуск:

bash
Копировать код
k6 run tests/load/k6/login_lock.js
k6 run tests/load/k6/refresh_rotation.js
k6 run tests/load/k6/device_login_poll.js
9) Сценарии нагрузки (обязательные)
L1: login lock policy (login_lock.js)
Цель: проверить, что при нагрузке lock логика не разваливается и нет 500.

Идея:

заранее создать пользователя MK_LOAD_TEST или email user

1 VU или несколько VU пытаются логиниться с wrong password

ожидаем 401→423 после 3 попыток

Метрики:

error rate (5xx должен быть 0)

p95 latency

пропорция 423 после порога

L2: refresh rotation (refresh_rotation.js)
Цель: проверить refresh под нагрузкой + отсутствие двойной валидности.

Идея:

подготовка: один раз login → refresh token

сценарий:

отправить refresh

сохранить новый refresh

попытаться повторно старый refresh (должен fail)

продолжать цепочку на новом refresh

Требование:

ни одного случая “reuse старого refresh дал успех”

L3: device-login poll (device_login_poll.js)
Цель: проверить, что poll:

не выдаёт токены дважды

rate limit работает

нет 500

Идея:

start

approve

параллельно много poll запросов

ровно один должен получить approved + tokens

остальные либо pending до approve, либо invalid после consumed

10) Пороги (не делаем вид, что это NASA, но цифры должны быть)
В docs/quality-report.md зафиксировать:

железо/VM параметры

параметры нагрузки (VU, duration)

результаты (p50/p95, RPS, errors)

Минимальные требования:

unexpected 5xx = 0

p95 для /auth/refresh и /auth/login в пределах разумного (например < 300ms на твоей машине)

нет “двойной выдачи” токенов в poll/refresh

11) Отчёт: docs/quality-report.md
Структура отчёта:

Окружение

CPU/RAM

OS/Docker версии

параметры контейнеров (лимиты если есть)

Как запускать

integration: команды

load: команды

Результаты integration

какие сценарии прогнаны

все зелёные

Результаты load
Таблица:

Scenario	VUs	Duration	RPS	p95 latency	5xx	Notes

Выводы

где узко

что улучшить (опционально: Redis limiter, индексы, pool)

12) Что НЕ делать в Iter9
новые фичи auth

Redis/кластеры/внешние системы (если не нужно)

key rotation (если не договорились)

огромные бенчмарки “на 2 часа”

Iter9 — про воспроизводимость и доказательства, а не про героизм.

