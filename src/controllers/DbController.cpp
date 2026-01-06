#include <auth/controllers/DbController.h>

#include <auth/db/Db.h>

#include <drogon/HttpResponse.h>

#include <json/value.h>

#include <memory>

namespace auth
{

void DbController::ping(const drogon::HttpRequestPtr & /*req*/,
                        std::function<void(const drogon::HttpResponsePtr &)> &&callback)
{
    auto client = auth::db::Db::client();

    auto cb = std::make_shared<std::function<void(const drogon::HttpResponsePtr &)>>(
        std::move(callback));

    client->execSqlAsync(
        "SELECT 1",
        [cb](const drogon::orm::Result &) mutable {
            Json::Value body;
            body["db"] = "ok";
            (*cb)(drogon::HttpResponse::newHttpJsonResponse(body));
        },
        [cb](const drogon::orm::DrogonDbException &ex) mutable {
            Json::Value body;
            body["db"] = "error";
            auto resp = drogon::HttpResponse::newHttpJsonResponse(body);
            resp->setStatusCode(drogon::k500InternalServerError);
            resp->addHeader("x-db-error", ex.base().what());
            (*cb)(resp);
        });
}

}  // namespace auth
