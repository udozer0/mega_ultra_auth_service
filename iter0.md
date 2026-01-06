Что мы сейчас имеем (состояние репозитория)
Итерация 0: “скелет” готов
Drogon сервис на C++20.
Единственный endpoint: GET /health (контроллер HealthController) возвращает {"ok": true}.
Чистая структура проекта:
include/auth/... — заголовки
src/... — исходники
расширения .h/.cpp
Сборка:
CMakeLists.txt минимальный, + warning flags (-Wall -Wextra -Wpedantic).
Форматирование:
есть .clang-format.
Docker:
Dockerfile multi-stage, собирает бинарь auth_service
docker-compose.yml поднимает auth-service + postgres
порт наружу: HOST_PORT (по умолчанию 8081) → контейнер слушает PORT (по умолчанию 8080)
.dockerignore есть (не тащим build/ и т.п.)
Проверка: docker compose up --build -d и /health отвечает.
Итого: это хорошая “нулевая точка”, дальше можно наращивать функционал не ломая основу.

