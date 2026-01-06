#include <auth/services/PasswordChangeService.h>

#include <auth/security/PasswordHasher.h>

namespace auth::services
{

namespace
{

bool isWeakPassword(const std::string &password)
{
    return password.size() < 8;
}

}  // namespace

PasswordChangeService::PasswordChangeService(auth::repositories::IUserRepository &userRepo,
                                             auth::repositories::ISessionRepository &sessionRepo,
                                             auth::security::IPasswordVerifier &passwordVerifier,
                                             auth::crypto::IRefreshTokenGenerator &refreshTokenGenerator,
                                             auth::jwt::IAccessTokenIssuer &accessTokenIssuer)
    : userRepo_(&userRepo),
      sessionRepo_(&sessionRepo),
      passwordVerifier_(&passwordVerifier),
      refreshTokenGenerator_(&refreshTokenGenerator),
      accessTokenIssuer_(&accessTokenIssuer)
{
}

std::optional<PasswordChangeError> PasswordChangeService::changePassword(
    const std::string &userId,
    const std::string &currentSessionId,
    const std::string &currentPassword,
    const std::string &newPassword,
    PasswordChangeResult &out)
{
    if (userId.empty() || currentSessionId.empty() || currentPassword.empty() || newPassword.empty())
    {
        return PasswordChangeError::InvalidRequest;
    }

    if (isWeakPassword(newPassword))
    {
        return PasswordChangeError::WeakPassword;
    }

    try
    {
        const auto userOpt = userRepo_->findById(userId);
        if (!userOpt)
        {
            return PasswordChangeError::InvalidAccess;
        }

        const auto sessionOpt = sessionRepo_->findById(currentSessionId);
        if (!sessionOpt || sessionOpt->userId != userId)
        {
            return PasswordChangeError::InvalidAccess;
        }

        const bool ok = passwordVerifier_->verify(currentPassword, userOpt->passwordHash);
        if (!ok)
        {
            return PasswordChangeError::InvalidCurrentPassword;
        }

        const auto newHash = auth::security::PasswordHasher::hash(newPassword);
        userRepo_->updatePasswordHash(userId, newHash);

        const int newTokenVersion = userRepo_->incrementTokenVersion(userId);

        const std::size_t revokedCount = sessionRepo_->revokeAllExcept(userId, currentSessionId);

        const auto newRefresh = refreshTokenGenerator_->generate();
        const auto newSession = sessionRepo_->createSession(sessionOpt->userId,
                                                            sessionOpt->deviceId,
                                                            newRefresh.hash,
                                                            sessionOpt->ip,
                                                            sessionOpt->userAgent);

        sessionRepo_->revokeSession(currentSessionId, newSession.id);

        out.accessToken = accessTokenIssuer_->createAccessToken(userId, newSession.id, newTokenVersion);
        out.refreshToken = newRefresh.raw;
        out.expiresIn = accessTokenIssuer_->accessTtlSeconds();
        out.revokedCount = revokedCount;

        return std::nullopt;
    }
    catch (...)
    {
        return PasswordChangeError::InternalError;
    }
}

}  // namespace auth::services
