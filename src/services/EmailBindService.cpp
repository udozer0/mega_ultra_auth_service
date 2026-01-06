#include <auth/services/EmailBindService.h>

#include <auth/crypto/Crypto.h>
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

}  // namespace

EmailBindService::EmailBindService(auth::repositories::IUserRepository &userRepo,
                                   auth::repositories::IEmailVerificationRepository &emailVerRepo,
                                   auth::repositories::IOutboxRepository &outboxRepo,
                                   auth::crypto::IRawTokenGenerator &tokenGen)
    : userRepo_(&userRepo),
      emailVerRepo_(&emailVerRepo),
      outboxRepo_(&outboxRepo),
      tokenGen_(&tokenGen)
{
}

std::optional<EmailBindError> EmailBindService::startBind(const std::string &userId,
                                                         const std::string &email)
{
    try
    {
        const auto normalized = normalizeEmail(email);
        if (normalized.empty())
        {
            return EmailBindError::InvalidRequest;
        }

        const auto user = userRepo_->findById(userId);
        if (!user)
        {
            return EmailBindError::InvalidRequest;
        }

        if (user->email && !user->email->empty())
        {
            return EmailBindError::InvalidRequest;
        }

        const auto existing = userRepo_->findByEmail(normalized);
        if (existing)
        {
            return EmailBindError::EmailAlreadyRegistered;
        }

        emailVerRepo_->invalidateAllActiveForUser(userId);

        const auto rawToken = tokenGen_->generate(32);
        const auto tokenHash = auth::crypto::sha256Hex(rawToken);
        const auto expiresAt = auth::utils::formatUtcTimestamp(std::chrono::system_clock::now() +
                                                               std::chrono::hours(24));

        (void)emailVerRepo_->createForBind(userId, tokenHash, normalized, expiresAt);

        Json::Value payload;
        payload["email"] = normalized;
        payload["token"] = rawToken;

        Json::StreamWriterBuilder builder;
        builder["indentation"] = "";
        const auto payloadStr = Json::writeString(builder, payload);

        outboxRepo_->enqueue("email_bind_verification", normalized, payloadStr);

        LOG_INFO << "Email bind token for " << normalized << ": " << rawToken;
        return std::nullopt;
    }
    catch (...)
    {
        return EmailBindError::InternalError;
    }
}

std::optional<EmailBindError> EmailBindService::confirmBind(const std::string &rawToken)
{
    try
    {
        if (rawToken.empty())
        {
            return EmailBindError::InvalidOrExpiredToken;
        }

        const auto tokenHash = auth::crypto::sha256Hex(rawToken);
        const auto ver = emailVerRepo_->findActiveValidByTokenHash(tokenHash);
        if (!ver)
        {
            return EmailBindError::InvalidOrExpiredToken;
        }

        if (!ver->pendingEmail || ver->pendingEmail->empty())
        {
            return EmailBindError::InvalidOrExpiredToken;
        }

        const auto email = *ver->pendingEmail;
        const auto existing = userRepo_->findByEmail(email);
        if (existing)
        {
            return EmailBindError::EmailAlreadyRegistered;
        }

        userRepo_->setEmailAndVerified(ver->userId, email);
        emailVerRepo_->markUsed(ver->id);
        return std::nullopt;
    }
    catch (...)
    {
        return EmailBindError::InternalError;
    }
}

}  // namespace auth::services
