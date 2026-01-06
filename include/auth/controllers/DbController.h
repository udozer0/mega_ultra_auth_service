#pragma once

#include <drogon/HttpController.h>

namespace auth
{

/**
 * @brief Контроллер для проверки доступности БД.
 *
 * Endpoint делает простой `SELECT 1` через глобальный `auth::db::Db::client()`.
 */
class DbController final : public drogon::HttpController<DbController>
{
public:
    METHOD_LIST_BEGIN
    ADD_METHOD_TO(DbController::ping, "/db/ping", drogon::Get);
    METHOD_LIST_END

    /**
     * @brief Проверка, что PostgreSQL доступен.
     *
     * Успех: `200 {"db":"ok"}`
     * Ошибка: `500 {"db":"error"}`
     */
    void ping(const drogon::HttpRequestPtr &req,
              std::function<void(const drogon::HttpResponsePtr &)> &&callback);
};

}  // namespace auth
