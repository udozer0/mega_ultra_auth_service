#pragma once

#include <drogon/orm/DbClient.h>

#include <memory>
#include <string>

namespace auth::db
{

/**
 * @brief Глобальная точка доступа к БД (в стиле singleton).
 *
 * Сервис инициализирует один экземпляр Drogon `DbClient` из переменных окружения
 * (см. `DB_DSN`) и переиспользует его в репозиториях/сервисах.
 *
 * Поведение при старте:
 * - `initFromEnv()` создаёт клиент и делает несколько попыток подключения.
 * - При ошибке выбрасывает исключение (fail-fast).
 */
class Db final
{
public:
    /**
     * @brief Инициализация клиента БД из переменных окружения.
     *
     * Требуемые переменные окружения:
     * - `DB_DSN` (строка подключения в формате libpq).
     *
     * @throws std::runtime_error если переменная отсутствует или подключение не удалось.
     */
    static void initFromEnv();

    /**
     * @brief Получить инициализированный клиент БД.
     * @return Ссылка на внутренний `DbClientPtr`.
     * @throws std::runtime_error если клиент ещё не инициализирован.
     */
    static const drogon::orm::DbClientPtr &client();

private:
    static drogon::orm::DbClientPtr client_;
};

}  // namespace auth::db
