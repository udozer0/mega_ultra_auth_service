#pragma once

#include <drogon/HttpController.h>

namespace auth
{

/**
 * @brief Контроллер для простого health-check.
 *
 * Используется для проверки, что HTTP-сервер поднялся и отвечает.
 * Не проверяет доступность БД.
 */
class HealthController final : public drogon::HttpController<HealthController>
{
public:
    METHOD_LIST_BEGIN
    ADD_METHOD_TO(HealthController::health, "/health", drogon::Get);
    METHOD_LIST_END

    /**
     * @brief Возвращает JSON `{ "ok": true }`.
     * @param req HTTP-запрос.
     * @param callback Коллбек для ответа.
     */
    void health(const drogon::HttpRequestPtr &req,
                std::function<void(const drogon::HttpResponsePtr &)> &&callback);
};

}  // namespace auth
