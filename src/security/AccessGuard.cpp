#include <auth/security/AccessGuard.h>

namespace auth::security
{

AccessGuard::AccessGuard(auth::jwt::IAccessTokenVerifier &verifier,
                         auth::repositories::IUserRepository &userRepo)
    : verifier_(&verifier),
      userRepo_(&userRepo)
{
}

std::optional<AuthorizedUser> AccessGuard::authorize(const std::string &token,
                                                    AccessGuardError &errorOut)
{
    errorOut = AccessGuardError::InternalError;

    try
    {
        const auto claims = verifier_->verify(token);
        if (!claims)
        {
            errorOut = AccessGuardError::InvalidToken;
            return std::nullopt;
        }

        const auto user = userRepo_->findById(claims->userId);
        if (!user)
        {
            errorOut = AccessGuardError::UserNotFound;
            return std::nullopt;
        }

        if (user->tokenVersion != claims->tokenVersion)
        {
            errorOut = AccessGuardError::TokenVersionMismatch;
            return std::nullopt;
        }

        errorOut = AccessGuardError::Ok;
        AuthorizedUser out;
        out.userId = claims->userId;
        out.sessionId = claims->sessionId;
        return out;
    }
    catch (...)
    {
        errorOut = AccessGuardError::InternalError;
        return std::nullopt;
    }
}

}  // namespace auth::security
