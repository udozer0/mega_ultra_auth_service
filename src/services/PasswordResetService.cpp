#include <auth/services/PasswordResetService.h>

#include <auth/crypto/Crypto.h>
#include <auth/security/PasswordHasher.h>
#include <auth/utils/Strings.h>
#include <auth/utils/Time.h>

#include <drogon/drogon.h>
#include <json/writer.h>

#include <chrono>

namespace auth::services
{

namespace
{

std::string normalizeEmail(const std::string &email)
{
    return auth::utils::toLowerCopy(auth::utils::trimCopy(email));
}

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

int passwordResetTtlMinutes()
{
    return envIntOrDefault("PASSWORD_RESET_TTL_MINUTES", 30);
}

}  // namespace

PasswordResetService::PasswordResetService(auth::repositories::IUserRepository &userRepo,
                                           auth::repositories::IPasswordResetRepository &pwdResetRepo,
                                           auth::repositories::ISessionRepository &sessionRepo,
                                           auth::repositories::IOutboxRepository &outboxRepo,
                                           auth::crypto::IRawTokenGenerator &tokenGen)
    : userRepo_(&userRepo),
      pwdResetRepo_(&pwdResetRepo),
      sessionRepo_(&sessionRepo),
      outboxRepo_(&outboxRepo),
      tokenGen_(&tokenGen)
{
}

void PasswordResetService::forgot(const std::string &email)
{
    try
    {
        const auto normalized = normalizeEmail(email);
        if (normalized.empty())
        {
            return;
        }

        const auto user = userRepo_->findByEmail(normalized);
        if (!user)
        {
            return;
        }

        pwdResetRepo_->invalidateAllActiveForUser(user->id);

        const auto rawToken = tokenGen_->generate(32);
        const auto tokenHash = auth::crypto::sha256Hex(rawToken);

        const auto expiresAt = auth::utils::formatUtcTimestamp(
            std::chrono::system_clock::now() + std::chrono::minutes(passwordResetTtlMinutes()));

        (void)pwdResetRepo_->create(user->id, tokenHash, expiresAt);

        Json::Value payload;
        payload["email"] = normalized;
        payload["token"] = rawToken;

        Json::StreamWriterBuilder builder;
        builder["indentation"] = "";
        const auto payloadStr = Json::writeString(builder, payload);

        outboxRepo_->enqueue("password_reset", normalized, payloadStr);

        LOG_INFO << "Password reset token for " << normalized << ": " << rawToken;
    }
    catch (...)
    {
        return;
    }
}

std::optional<PasswordResetError> PasswordResetService::reset(const std::string &rawToken,
                                                             const std::string &newPassword)
{
    try
    {
        if (rawToken.empty() || newPassword.empty())
        {
            return PasswordResetError::InvalidRequest;
        }

        const auto tokenHash = auth::crypto::sha256Hex(rawToken);
        const auto resetRow = pwdResetRepo_->findActiveValidByTokenHash(tokenHash);
        if (!resetRow)
        {
            return PasswordResetError::InvalidOrExpiredToken;
        }

        const auto newHash = auth::security::PasswordHasher::hash(newPassword);

        userRepo_->updatePasswordHashAndBumpTokenVersion(resetRow->userId, newHash);
        pwdResetRepo_->markUsed(resetRow->id);
        (void)sessionRepo_->revokeAllForUser(resetRow->userId);

        return std::nullopt;
    }
    catch (...)
    {
        return PasswordResetError::InternalError;
    }
}

}  // namespace auth::services
