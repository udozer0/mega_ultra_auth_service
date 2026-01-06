#include <auth/services/RefreshService.h>

#include <auth/crypto/Crypto.h>
#include <auth/crypto/CryptoRefreshTokenGenerator.h>
#include <auth/jwt/JwtAccessTokenIssuer.h>

#include <chrono>
#include <cstdlib>
#include <ctime>
#include <iomanip>
#include <optional>
#include <sstream>
#include <string>

namespace auth::services
{

namespace
{

int envIntOrDefault(const char *name, int def)
{
    const char *v = std::getenv(name);
    if (!v || *v == '\0')
    {
        return def;
    }
    try
    {
        return std::stoi(v);
    }
    catch (...)
    {
        return def;
    }
}

std::optional<std::chrono::system_clock::time_point> parseTimestampUtc(const std::string &s)
{
    if (s.size() < 19)
    {
        return std::nullopt;
    }

    auto core = s.substr(0, 19);
    if (core.size() >= 11 && core[10] == 'T')
    {
        core[10] = ' ';
    }

    std::tm tm{};
    std::istringstream iss(core);
    iss >> std::get_time(&tm, "%Y-%m-%d %H:%M:%S");
    if (iss.fail())
    {
        return std::nullopt;
    }

    const auto t = timegm(&tm);
    if (t < 0)
    {
        return std::nullopt;
    }

    return std::chrono::system_clock::from_time_t(t);
}

bool isSessionExpiredByCreatedAt(const std::string &createdAt, int refreshTtlSeconds)
{
    const auto createdTp = parseTimestampUtc(createdAt);
    if (!createdTp)
    {
        return false;
    }

    const auto nowTp = std::chrono::system_clock::now();
    const auto expTp = *createdTp + std::chrono::seconds(refreshTtlSeconds);
    return nowTp >= expTp;
}

}  // namespace

RefreshService::RefreshService(auth::repositories::UserRepository userRepo,
                              auth::repositories::SessionRepository sessionRepo)
    : ownedUserRepo_(std::move(userRepo)), ownedSessionRepo_(std::move(sessionRepo))
{
    userRepo_ = &*ownedUserRepo_;
    sessionRepo_ = &*ownedSessionRepo_;

    ownedRefreshTokenGenerator_ = std::make_unique<auth::crypto::CryptoRefreshTokenGenerator>();
    refreshTokenGenerator_ = ownedRefreshTokenGenerator_.get();

    ownedAccessTokenIssuer_ = std::make_unique<auth::jwt::JwtAccessTokenIssuer>();
    accessTokenIssuer_ = ownedAccessTokenIssuer_.get();
}

RefreshService::RefreshService(auth::repositories::IUserRepository &userRepo,
                               auth::repositories::ISessionRepository &sessionRepo,
                               auth::crypto::IRefreshTokenGenerator &refreshTokenGenerator,
                               auth::jwt::IAccessTokenIssuer &accessTokenIssuer)
    : userRepo_(&userRepo),
      sessionRepo_(&sessionRepo),
      refreshTokenGenerator_(&refreshTokenGenerator),
      accessTokenIssuer_(&accessTokenIssuer)
{
}

std::optional<RefreshError> RefreshService::refresh(const std::string &refreshTokenRaw,
                                                   RefreshResult &out)
{
    if (refreshTokenRaw.empty())
    {
        return RefreshError::InvalidRequest;
    }

    try
    {
        // hash = sha256(raw)
        const auto refreshHash = auth::crypto::sha256Hex(refreshTokenRaw);

        const auto sessionOpt = sessionRepo_->findActiveByRefreshHash(refreshHash);
        if (!sessionOpt)
        {
            return RefreshError::InvalidRefresh;
        }

        const int refreshTtlSeconds = envIntOrDefault("REFRESH_TTL_SECONDS", 2592000);
        if (refreshTtlSeconds > 0 && isSessionExpiredByCreatedAt(sessionOpt->createdAt, refreshTtlSeconds))
        {
            return RefreshError::InvalidRefresh;
        }

        const auto userOpt = userRepo_->findById(sessionOpt->userId);
        if (!userOpt)
        {
            return RefreshError::InvalidRefresh;
        }

        const auto newRefresh = refreshTokenGenerator_->generate();

        const auto newSession = sessionRepo_->createSession(sessionOpt->userId,
                                                            sessionOpt->deviceId,
                                                            newRefresh.hash,
                                                            sessionOpt->ip,
                                                            sessionOpt->userAgent);

        sessionRepo_->revokeSession(sessionOpt->id, newSession.id);

        out.accessToken =
            accessTokenIssuer_->createAccessToken(userOpt->id, newSession.id, userOpt->tokenVersion);
        out.refreshToken = newRefresh.raw;
        out.expiresIn = accessTokenIssuer_->accessTtlSeconds();

        return std::nullopt;
    }
    catch (...)
    {
        return RefreshError::InternalError;
    }
}

}  // namespace auth::services
