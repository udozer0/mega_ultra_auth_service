#pragma once

#include <auth/crypto/IRawTokenGenerator.h>
#include <auth/crypto/IRefreshTokenGenerator.h>
#include <auth/jwt/IAccessTokenIssuer.h>
#include <auth/repositories/IDeviceLoginRequestRepository.h>
#include <auth/repositories/ISessionRepository.h>
#include <auth/repositories/IUserRepository.h>

#include <optional>
#include <string>

namespace auth::services
{

enum class DeviceLoginError
{
    InvalidRequest,
    InvalidOrExpiredRequest,
    InternalError,
};

struct DeviceLoginStartResult
{
    std::string requestId;
    std::string code;
    int expiresIn{0};
};

enum class DeviceLoginPollStatus
{
    Pending,
    Approved,
};

struct DeviceLoginPollResult
{
    DeviceLoginPollStatus status{DeviceLoginPollStatus::Pending};
    std::string accessToken;
    std::string refreshToken;
    int expiresIn{0};
};

class DeviceLoginService final
{
public:
    DeviceLoginService(auth::repositories::IDeviceLoginRequestRepository &requestRepo,
                       auth::repositories::IUserRepository &userRepo,
                       auth::repositories::ISessionRepository &sessionRepo,
                       auth::crypto::IRawTokenGenerator &rawTokenGenerator,
                       auth::crypto::IRefreshTokenGenerator &refreshTokenGenerator,
                       auth::jwt::IAccessTokenIssuer &accessTokenIssuer);

    std::optional<DeviceLoginError> start(const std::string &deviceId,
                                         const std::optional<std::string> &ip,
                                         const std::optional<std::string> &userAgent,
                                         DeviceLoginStartResult &out);

    std::optional<DeviceLoginError> approve(const std::string &userId,
                                           const std::string &requestId,
                                           const std::string &codeRaw);

    std::optional<DeviceLoginError> poll(const std::string &requestId,
                                         const std::string &codeRaw,
                                         const std::optional<std::string> &ip,
                                         const std::optional<std::string> &userAgent,
                                         DeviceLoginPollResult &out);

private:
    auth::repositories::IDeviceLoginRequestRepository *requestRepo_{nullptr};
    auth::repositories::IUserRepository *userRepo_{nullptr};
    auth::repositories::ISessionRepository *sessionRepo_{nullptr};
    auth::crypto::IRawTokenGenerator *rawTokenGenerator_{nullptr};
    auth::crypto::IRefreshTokenGenerator *refreshTokenGenerator_{nullptr};
    auth::jwt::IAccessTokenIssuer *accessTokenIssuer_{nullptr};
};

}  // namespace auth::services
