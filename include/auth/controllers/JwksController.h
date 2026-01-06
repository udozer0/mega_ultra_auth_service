#pragma once

#include <drogon/HttpController.h>

namespace auth
{

/**
 * @brief Публикация JWKS для проверки JWT access token.
 *
 * Endpoint:
 * - `GET /.well-known/jwks.json`
 */
class JwksController final : public drogon::HttpController<JwksController>
{
public:
    METHOD_LIST_BEGIN
    ADD_METHOD_TO(JwksController::jwks, "/.well-known/jwks.json", drogon::Get);
    METHOD_LIST_END

    /**
     * @brief Вернуть JSON с публичными ключами (JWKS).
     */
    void jwks(const drogon::HttpRequestPtr &req,
              std::function<void(const drogon::HttpResponsePtr &)> &&callback);
};

}  // namespace auth
