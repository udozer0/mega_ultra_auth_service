#include <auth/services/RegistrationService.h>

#include <auth/security/PasswordHasher.h>
#include <auth/utils/Strings.h>

#include <auth/db/Db.h>
#include <auth/repositories/UserRepository.h>

namespace auth::services
{

RegistrationService::RegistrationService(auth::services::EmailVerificationService emailVerificationService)
    : emailVerificationService_(std::move(emailVerificationService))
{
}

static bool looksLikeEmail(const std::string &email)
{
    const auto at = email.find('@');
    if (at == std::string::npos)
    {
        return false;
    }
    const auto dot = email.find('.', at);
    return dot != std::string::npos && dot + 1 < email.size();
}

std::optional<RegisterError> RegistrationService::registerUser(
    const std::optional<std::string> &email,
    const std::optional<std::string> &masterKey,
    const std::string &password,
    RegisterResult &out)
{
    if (password.empty())
    {
        return RegisterError::InvalidRequest;
    }

    std::optional<std::string> normEmail;
    std::optional<std::string> normMasterKey;

    if (email)
    {
        auto e = auth::utils::toLowerCopy(auth::utils::trimCopy(*email));
        if (e.empty() || !looksLikeEmail(e))
        {
            return RegisterError::InvalidRequest;
        }
        normEmail = std::move(e);
    }

    if (masterKey)
    {
        auto mk = auth::utils::trimCopy(*masterKey);
        if (mk.empty())
        {
            return RegisterError::InvalidRequest;
        }
        normMasterKey = std::move(mk);
    }

    if (!normEmail && !normMasterKey)
    {
        return RegisterError::InvalidRequest;
    }

    auth::repositories::UserRepository userRepo(auth::db::Db::client());

    if (normEmail)
    {
        if (userRepo.findByEmail(*normEmail))
        {
            return RegisterError::EmailAlreadyRegistered;
        }
    }

    if (normMasterKey)
    {
        if (userRepo.findByMasterKey(*normMasterKey))
        {
            return RegisterError::MasterKeyAlreadyRegistered;
        }
    }

    const auto passwordHash = auth::security::PasswordHasher::hash(password);

    const auto user = userRepo.createUser(normEmail, normMasterKey, passwordHash);

    if (user.email)
    {
        (void)emailVerificationService_.createAndEnqueue(user.id, *user.email);

        out.status = "pending_email_verification";
        out.userId = user.id;
        out.email = user.email;
        return std::nullopt;
    }

    out.status = "registered";
    out.userId = user.id;
    out.email = std::nullopt;
    return std::nullopt;
}

}  // namespace auth::services
