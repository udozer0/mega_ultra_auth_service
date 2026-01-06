#include <auth/db/Db.h>

#include <drogon/drogon.h>

#include <chrono>
#include <cstdlib>
#include <stdexcept>
#include <string>
#include <thread>

namespace auth::db
{

drogon::orm::DbClientPtr Db::client_;

static std::string readEnvOrThrow(const char *name)
{
    const char *v = std::getenv(name);
    if (v == nullptr || *v == '\0')
    {
        throw std::runtime_error(std::string("Missing required env var: ") + name);
    }
    return std::string(v);
}

void Db::initFromEnv()
{
    if (client_)
    {
        return;
    }

    const auto dsn = readEnvOrThrow("DB_DSN");

    client_ = drogon::orm::DbClient::newPgClient(dsn, 1);

    // fail-fast, but with a few retries to tolerate container startup ordering
    constexpr int maxAttempts = 10;
    for (int attempt = 1; attempt <= maxAttempts; ++attempt)
    {
        try
        {
            (void)client_->execSqlSync("SELECT 1");
            return;
        }
        catch (const std::exception &ex)
        {
            LOG_ERROR << "DB ping failed (attempt " << attempt << "/" << maxAttempts
                      << "): " << ex.what();
            if (attempt == maxAttempts)
            {
                throw;
            }
            std::this_thread::sleep_for(std::chrono::seconds(1));
        }
    }
}

const drogon::orm::DbClientPtr &Db::client()
{
    if (!client_)
    {
        throw std::runtime_error("DB client is not initialized");
    }
    return client_;
}

}  // namespace auth::db
