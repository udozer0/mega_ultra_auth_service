#include <auth/services/DeviceLoginService.h>

#include <auth/crypto/Crypto.h>
#include <auth/utils/Time.h>

#include <chrono>
#include <cstdlib>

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

int deviceLoginTtlSeconds()
{
    return envIntOrDefault("DEVICE_LOGIN_TTL_SECONDS", 120);
}

bool isValidDeviceId(const std::string &deviceId)
{
    return !deviceId.empty() && deviceId.size() <= 128;
}

}  // namespace

DeviceLoginService::DeviceLoginService(auth::repositories::IDeviceLoginRequestRepository &requestRepo,
                                       auth::repositories::IUserRepository &userRepo,
                                       auth::repositories::ISessionRepository &sessionRepo,
                                       auth::crypto::IRawTokenGenerator &rawTokenGenerator,
                                       auth::crypto::IRefreshTokenGenerator &refreshTokenGenerator,
                                       auth::jwt::IAccessTokenIssuer &accessTokenIssuer)
    : requestRepo_(&requestRepo),
      userRepo_(&userRepo),
      sessionRepo_(&sessionRepo),
      rawTokenGenerator_(&rawTokenGenerator),
      refreshTokenGenerator_(&refreshTokenGenerator),
      accessTokenIssuer_(&accessTokenIssuer)
{
}

std::optional<DeviceLoginError> DeviceLoginService::start(const std::string &deviceId,
                                                         const std::optional<std::string> &ip,
                                                         const std::optional<std::string> &userAgent,
                                                         DeviceLoginStartResult &out)
{
    if (!isValidDeviceId(deviceId))
    {
        return DeviceLoginError::InvalidRequest;
    }

    try
    {
        const auto codeRaw = rawTokenGenerator_->generate(32);
        const auto codeHash = auth::crypto::sha256Hex(codeRaw);

        const int ttl = deviceLoginTtlSeconds();
        const auto expiresAt = auth::utils::formatUtcTimestamp(
            std::chrono::system_clock::now() + std::chrono::seconds(ttl));

        const auto r = requestRepo_->createPending(deviceId, codeHash, expiresAt, ip, userAgent);

        out.requestId = r.id;
        out.code = codeRaw;
        out.expiresIn = ttl;
        return std::nullopt;
    }
    catch (...)
    {
        return DeviceLoginError::InternalError;
    }
}

std::optional<DeviceLoginError> DeviceLoginService::approve(const std::string &userId,
                                                           const std::string &requestId,
                                                           const std::string &codeRaw)
{
    if (userId.empty() || requestId.empty() || codeRaw.empty())
    {
        return DeviceLoginError::InvalidRequest;
    }

    try
    {
        const auto codeHash = auth::crypto::sha256Hex(codeRaw);
        const bool ok = requestRepo_->approveIfPendingValid(requestId, codeHash, userId);
        if (!ok)
        {
            return DeviceLoginError::InvalidOrExpiredRequest;
        }
        return std::nullopt;
    }
    catch (...)
    {
        return DeviceLoginError::InternalError;
    }
}

std::optional<DeviceLoginError> DeviceLoginService::poll(const std::string &requestId,
                                                         const std::string &codeRaw,
                                                         const std::optional<std::string> &ip,
                                                         const std::optional<std::string> &userAgent,
                                                         DeviceLoginPollResult &out)
{
    if (requestId.empty() || codeRaw.empty())
    {
        return DeviceLoginError::InvalidRequest;
    }

    try
    {
        const auto codeHash = auth::crypto::sha256Hex(codeRaw);

        requestRepo_->markExpiredIfNeeded(requestId);

        const auto reqOpt = requestRepo_->findById(requestId);
        if (!reqOpt)
        {
            return DeviceLoginError::InvalidOrExpiredRequest;
        }

        if (reqOpt->codeHash != codeHash)
        {
            return DeviceLoginError::InvalidOrExpiredRequest;
        }

        if (reqOpt->status == "pending")
        {
            out.status = DeviceLoginPollStatus::Pending;
            return std::nullopt;
        }

        if (reqOpt->status != "approved")
        {
            return DeviceLoginError::InvalidOrExpiredRequest;
        }

        const auto consumedOpt = requestRepo_->consumeIfApprovedValid(requestId, codeHash);
        if (!consumedOpt)
        {
            return DeviceLoginError::InvalidOrExpiredRequest;
        }

        if (!consumedOpt->userId || !consumedOpt->deviceId)
        {
            return DeviceLoginError::InvalidOrExpiredRequest;
        }

        const auto userOpt = userRepo_->findById(*consumedOpt->userId);
        if (!userOpt)
        {
            return DeviceLoginError::InvalidOrExpiredRequest;
        }

        (void)sessionRepo_->revokeAllForDevice(userOpt->id, *consumedOpt->deviceId);

        const auto refresh = refreshTokenGenerator_->generate();
        const auto session = sessionRepo_->createSession(userOpt->id,
                                                         *consumedOpt->deviceId,
                                                         refresh.hash,
                                                         ip,
                                                         userAgent);

        out.status = DeviceLoginPollStatus::Approved;
        out.accessToken = accessTokenIssuer_->createAccessToken(userOpt->id, session.id, userOpt->tokenVersion);
        out.refreshToken = refresh.raw;
        out.expiresIn = accessTokenIssuer_->accessTtlSeconds();

        return std::nullopt;
    }
    catch (...)
    {
        return DeviceLoginError::InternalError;
    }
}

}  // namespace auth::services
