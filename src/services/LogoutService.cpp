#include <auth/services/LogoutService.h>

#include <auth/crypto/Crypto.h>

namespace auth::services
{

LogoutService::LogoutService(auth::repositories::SessionRepository sessionRepo)
    : ownedSessionRepo_(std::move(sessionRepo))
{
    sessionRepo_ = &*ownedSessionRepo_;
}

LogoutService::LogoutService(auth::repositories::ISessionRepository &sessionRepo)
    : sessionRepo_(&sessionRepo)
{
}

std::optional<LogoutError> LogoutService::logout(const std::string &refreshTokenRaw)
{
    if (refreshTokenRaw.empty())
    {
        return LogoutError::InvalidRequest;
    }

    try
    {
        const auto refreshHash = auth::crypto::sha256Hex(refreshTokenRaw);
        const auto sessionOpt = sessionRepo_->findActiveByRefreshHash(refreshHash);
        if (sessionOpt)
        {
            sessionRepo_->revokeSession(sessionOpt->id);
        }
        return std::nullopt;
    }
    catch (...)
    {
        return LogoutError::InternalError;
    }
}

}  // namespace auth::services
