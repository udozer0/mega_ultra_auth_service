#include <auth/controllers/JwksController.h>

#include <auth/jwt/JwtService.h>

#include <drogon/HttpResponse.h>

namespace auth
{

void JwksController::jwks(const drogon::HttpRequestPtr &,
                          std::function<void(const drogon::HttpResponsePtr &)> &&callback)
{
    auto resp = drogon::HttpResponse::newHttpJsonResponse(auth::jwt::JwtService::jwks());
    resp->setStatusCode(drogon::k200OK);
    callback(resp);
}

}  // namespace auth
