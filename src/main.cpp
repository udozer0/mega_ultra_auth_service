#include <charconv>
#include <cstdlib>
#include <filesystem>
#include <string_view>
#include <system_error>

#include <auth/db/Db.h>
#include <auth/db/MigrationRunner.h>
#include <auth/jwt/JwtService.h>

#include <drogon/drogon.h>

static int readPortFromEnvOrDefault(int defaultPort)
{
    const char *portStr = std::getenv("PORT");
    if (portStr == nullptr || *portStr == '\0')
    {
        return defaultPort;
    }

    int port = 0;
    const auto sv = std::string_view{portStr};
    const auto *begin = sv.data();
    const auto *end = sv.data() + sv.size();

    const auto [ptr, ec] = std::from_chars(begin, end, port);
    if (ec != std::errc{} || ptr != end)
    {
        return defaultPort;
    }

    if (port <= 0 || port > 65535)
    {
        return defaultPort;
    }

    return port;
}

int main()
{
    try
    {
        auth::db::Db::initFromEnv();

        const char *migrationsDirEnv = std::getenv("MIGRATIONS_DIR");
        const auto migrationsDir = std::filesystem::path{
            (migrationsDirEnv && *migrationsDirEnv != '\0') ? migrationsDirEnv : "/app/migrations"};

        auth::db::MigrationRunner::run(auth::db::Db::client(), migrationsDir);

        auth::jwt::JwtService::initFromEnv();
    }
    catch (const std::exception &ex)
    {
        LOG_ERROR << "Startup failed: " << ex.what();
        return 1;
    }

    const int port = readPortFromEnvOrDefault(8080);
    drogon::app().addListener("0.0.0.0", port);

    drogon::app().run();
    return 0;
}
