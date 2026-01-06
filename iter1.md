````md
# Итерация 1 (AuthService C++/Drogon): Postgres + миграции + репозитории

Цель: добавить PostgreSQL, прогон миграций при старте и слой репозиториев.  
Итерация 1 **не** включает регистрацию/логин/токены. Только инфраструктура данных.

---

## 0) Что должно получиться в конце итерации

Сервис должен уметь:

1) Подключаться к PostgreSQL (через Drogon; у тебя уже стоит `find_package(Drogon CONFIG REQUIRED)`).
2) При старте **автоматически** применять SQL-миграции (один раз, без повторного выполнения).
3) Иметь репозитории:
   - `UserRepository`
   - `SessionRepository`
   - `EmailVerificationRepository`
   - `PasswordResetRepository`
4) Иметь минимум один “проверочный” endpoint:
   - `GET /db/ping` → `{"db":"ok"}` (выполняет `SELECT 1`)

Если DB недоступна или миграции упали: сервис должен **завалиться при старте** (fail-fast). Для контейнера это нормально: перезапустится, пока Postgres не готов.

---

## 1) Миграции: простой и надёжный алгоритм

### 1.1 Таблица учёта миграций

Нужна таблица, чтобы миграции применялись ровно один раз:

```sql
CREATE TABLE IF NOT EXISTS schema_migrations (
  version TEXT PRIMARY KEY,
  applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
````

### 1.2 Правило именования файлов

Миграции лежат в каталоге `migrations/` и именуются так, чтобы сортировка по имени совпадала с порядком применения:

* `001_init.sql`
* `002_indexes.sql`
* `003_...sql`

### 1.3 Алгоритм MigrationRunner

При старте приложения:

1. Подключиться к БД.
2. Выполнить `CREATE TABLE IF NOT EXISTS schema_migrations ...`
3. Прочитать список файлов `*.sql` из папки миграций
4. Отсортировать по имени
5. Для каждого файла `X.sql`:

   * Проверить наличие записи:

     ```sql
     SELECT 1 FROM schema_migrations WHERE version = $1;
     ```

   * Если записи нет:

     * Открыть транзакцию

     * Выполнить **весь SQL-файл целиком**

     * Добавить запись о применении:

       ```sql
       INSERT INTO schema_migrations(version) VALUES ($1);
       ```

     * Commit

   * Если запись есть: пропустить

### 1.4 Поведение при ошибках

* Любая ошибка в SQL или БД → rollback → лог → **выход из приложения**.
* Миграции пишем идемпотентно (везде `IF NOT EXISTS`), чтобы повторный прогон не ломал схему.

---

## 2) SQL схема (миграция `001_init.sql`)

### 2.1 UUID генерация

Используем UUID на стороне БД:

```sql
CREATE EXTENSION IF NOT EXISTS pgcrypto;
```

### 2.2 users

```sql
CREATE TABLE IF NOT EXISTS users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

  email TEXT UNIQUE,
  master_key TEXT UNIQUE,

  password_hash TEXT NOT NULL,

  email_verified BOOLEAN NOT NULL DEFAULT FALSE,

  token_version INTEGER NOT NULL DEFAULT 0,

  failed_attempts INTEGER NOT NULL DEFAULT 0,
  locked_until TIMESTAMPTZ NULL,

  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),

  CONSTRAINT users_identity_chk CHECK (
    email IS NOT NULL OR master_key IS NOT NULL
  )
);
```

### 2.3 sessions

```sql
CREATE TABLE IF NOT EXISTS sessions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,

  device_id TEXT NOT NULL,
  refresh_token_hash TEXT NOT NULL,

  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),

  revoked_at TIMESTAMPTZ NULL,
  replaced_by UUID NULL REFERENCES sessions(id),

  ip TEXT NULL,
  user_agent TEXT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_refresh_hash ON sessions(refresh_token_hash);
```

### 2.4 email_verifications

```sql
CREATE TABLE IF NOT EXISTS email_verifications (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,

  token_hash TEXT NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  used_at TIMESTAMPTZ NULL,

  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_email_ver_user_id ON email_verifications(user_id);
CREATE INDEX IF NOT EXISTS idx_email_ver_token_hash ON email_verifications(token_hash);
```

### 2.5 password_resets

```sql
CREATE TABLE IF NOT EXISTS password_resets (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,

  reset_token_hash TEXT NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  used_at TIMESTAMPTZ NULL,

  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_pwd_reset_user_id ON password_resets(user_id);
CREATE INDEX IF NOT EXISTS idx_pwd_reset_token_hash ON password_resets(reset_token_hash);
```

---

## 3) Репозитории: контракты и минимум методов

Репозитории работают поверх DB клиента Drogon.
Политика ошибок для итерации 1:

* “не найдено” → `optional<T>`
* ошибки БД/SQL → исключение вверх (контроллер ловит и отвечает 500), либо сервис падает при старте (для миграций)

### 3.1 UserRepository

Минимальные методы:

* `CreateUser(email?, masterKey?, passwordHash) -> User`
* `FindById(userId) -> optional<User>`
* `FindByEmail(email) -> optional<User>`
* `FindByMasterKey(masterKey) -> optional<User>`

Методы, которые понадобятся чуть позже (можно объявить, но не реализовывать в итерации 1):

* `SetEmailVerified(userId, bool)`
* `UpdateFailedLogin(userId, failedAttempts, lockedUntil)`
* `UpdatePasswordHashAndBumpTokenVersion(userId, newHash)`

### 3.2 SessionRepository

Минимальные методы:

* `CreateSession(userId, deviceId, refreshHash, ip?, userAgent?) -> Session`
* `FindByRefreshHash(refreshHash) -> optional<Session>`
* `RevokeSession(sessionId)`
* `RevokeAllExcept(userId, sessionId)`
* `UpdateLastSeen(sessionId)`

### 3.3 EmailVerificationRepository

* `Create(userId, tokenHash, expiresAt) -> EmailVerification`
* `FindByTokenHash(tokenHash) -> optional<EmailVerification>`
* `MarkUsed(id)`

### 3.4 PasswordResetRepository

* `Create(userId, tokenHash, expiresAt) -> PasswordReset`
* `FindByTokenHash(tokenHash) -> optional<PasswordReset>`
* `MarkUsed(id)`

---

## 4) Проверочные HTTP endpoint-ы

### 4.1 `GET /db/ping` (обязателен)

Должен:

* выполнить `SELECT 1`
* вернуть:

  * 200 + `{"db":"ok"}` если получилось
  * 500 + `{"db":"error"}` если нет

---

## 5) Критерии готовности (Definition of Done) Итерации 1

Итерация 1 завершена, если:

1. Сервис стартует с подключением к DB.
2. При старте выполняются миграции:

   * в первый раз применяются
   * при повторном старте пропускаются (учёт через `schema_migrations`)
3. `GET /db/ping` возвращает 200 и `{"db":"ok"}`.
4. В БД присутствуют таблицы:

   * `schema_migrations`
   * `users`
   * `sessions`
   * `email_verifications`
   * `password_resets`
5. Репозитории существуют и имеют минимум объявленных методов (хотя бы часть реализована).

---

## 6) Типовые грабли (и как не умереть)

* Postgres ещё не готов, а сервис уже стартует → коннект падает
  Решение: ретраи подключения (несколько попыток с задержкой) и/или зависимость контейнеров. Но поведение сервиса всё равно fail-fast.

* SQL файл содержит несколько команд
  Решение: выполнять **весь** файл как raw SQL (одной строкой), либо split на команды аккуратно. Для итерации 1 лучше raw, если драйвер позволяет.

* UUID на C++ стороне
  Решение: в итерации 1 хранить UUID как `std::string`, без усложнений.

---
ВЫПОЛНЕНО
Что теперь есть в проекте
1) PostgreSQL через Drogon DbClient (fail-fast)
Добавлен модуль auth::db::Db:
include/auth/db/Db.h
src/db/Db.cpp
Берёт строку подключения из DB_DSN.
На старте делает ретраи SELECT 1 (10 попыток) и падает, если БД не поднялась.
Важно: для Drogon мы перешли на формат DSN, совместимый с libpq:

DB_DSN=host=postgres port=5432 dbname=auth user=auth password=auth и убрали лишние кавычки, которые реально ломали коннект.
2) Миграции (автопрогон при старте)
Папка migrations/
migrations/001_init.sql создаёт users/sessions/email_verifications/password_resets + индексы + pgcrypto.
MigrationRunner:
include/auth/db/MigrationRunner.h
src/db/MigrationRunner.cpp
Есть таблица schema_migrations, повторный запуск миграции не выполняет повторно.
Технический момент: Drogon не принимает “много SQL-команд одним prepared statement”, поэтому миграции выполняются постейтментно (разделение по ; с учётом кавычек/комментариев).

3) Repo layer (каркас + минимальные методы)
Модели:
include/auth/models/User.h
include/auth/models/Session.h
include/auth/models/EmailVerification.h
include/auth/models/PasswordReset.h
Репозитории:
UserRepository
SessionRepository
EmailVerificationRepository
PasswordResetRepository
Сейчас это “рабочий слой доступа”, который уже умеет делать базовые операции синхронно через execSqlSync.

4) Endpoint проверки DB
Контроллер:
include/auth/controllers/DbController.h
src/controllers/DbController.cpp
GET /db/ping делает SELECT 1 и возвращает:
200 {"db":"ok"} при успехе
500 {"db":"error"} при ошибке
Проверка прошла: GET http://localhost:8081/db/ping возвращает {"db":"ok"}.

5) Docker/compose
Миграции копируются в runtime-образ (COPY migrations ./migrations), чтобы автопрогон работал внутри контейнера.
