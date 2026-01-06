#include <auth/controllers/HealthController.h>

#include <drogon/HttpResponse.h>
#include <json/value.h>

namespace auth
{

void HealthController::health(
    const drogon::HttpRequestPtr & /*req*/,
    std::function<void(const drogon::HttpResponsePtr &)> &&callback)
{
    Json::Value body;
    body["ok"] = true;

    auto resp = drogon::HttpResponse::newHttpJsonResponse(body);
    resp->setStatusCode(drogon::k200OK);
    callback(resp);
}

}  // namespace auth
