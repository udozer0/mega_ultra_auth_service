#pragma once

#include <drogon/orm/DbClient.h>

#include <filesystem>

namespace auth::db
{

/**
 * @brief Исполнитель SQL-миграций.
 *
 * Применяет файлы `*.sql` из директории в лексикографическом порядке.
 * Применённые версии фиксируются в таблице `schema_migrations`.
 */
class MigrationRunner final
{
public:
    /**
     * @brief Запустить применение миграций из `migrationsDir`.
     *
     * Реализация поддерживает многострочные/мульти-командные SQL-файлы:
     * миграции предварительно разбиваются на отдельные SQL-стейтменты.
     *
     * @param client Инициализированный клиент БД (Drogon).
     * @param migrationsDir Директория с `*.sql` файлами.
     * @throws std::runtime_error / исключения Drogon DB при ошибках.
     */
    static void run(const drogon::orm::DbClientPtr &client,
                    const std::filesystem::path &migrationsDir);
};

}  // namespace auth::db
