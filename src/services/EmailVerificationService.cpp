#include <auth/services/EmailVerificationService.h>

#include <auth/crypto/Crypto.h>
#include <auth/utils/Time.h>

#include <drogon/drogon.h>
#include <json/writer.h>

#include <chrono>

namespace auth::services
{

EmailVerificationService::EmailVerificationService(
    auth::repositories::UserRepository userRepo,
    auth::repositories::EmailVerificationRepository emailVerRepo,
    auth::repositories::OutboxRepository outboxRepo)
    : userRepo_(std::move(userRepo)),
      emailVerRepo_(std::move(emailVerRepo)),
      outboxRepo_(std::move(outboxRepo))
{
}

std::string EmailVerificationService::createAndEnqueue(const std::string &userId,
                                                      const std::string &email)
{
    emailVerRepo_.invalidateAllActiveForUser(userId);

    const auto rawToken = auth::crypto::randomTokenBase64UrlNoPadding(32);
    const auto tokenHash = auth::crypto::sha256Hex(rawToken);

    const auto expiresAt = auth::utils::formatUtcTimestamp(std::chrono::system_clock::now() +
                                                           std::chrono::hours(24));

    (void)emailVerRepo_.create(userId, tokenHash, expiresAt);

    Json::Value payload;
    payload["email"] = email;
    payload["token"] = rawToken;

    Json::StreamWriterBuilder builder;
    builder["indentation"] = "";
    const auto payloadStr = Json::writeString(builder, payload);

    outboxRepo_.enqueue("email_verification", email, payloadStr);

    LOG_INFO << "Email verification token for " << email << ": " << rawToken;

    return rawToken;
}

bool EmailVerificationService::verify(const std::string &rawToken)
{
    const auto tokenHash = auth::crypto::sha256Hex(rawToken);
    const auto ver = emailVerRepo_.findActiveValidByTokenHash(tokenHash);
    if (!ver)
    {
        return false;
    }

    userRepo_.setEmailVerified(ver->userId, true);
    emailVerRepo_.markUsed(ver->id);
    return true;
}

}  // namespace auth::services
