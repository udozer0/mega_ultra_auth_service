#include <auth/crypto/Crypto.h>
#include <auth/crypto/IRefreshTokenGenerator.h>
#include <auth/jwt/IAccessTokenIssuer.h>
#include <auth/repositories/AuthStateUpdate.h>
#include <auth/repositories/IUserRepository.h>
#include <auth/services/RefreshService.h>
#include <auth/services/SessionManagementService.h>

#include "mocks/MockSessionRepository.h"

#include <gmock/gmock.h>
#include <gtest/gtest.h>

using ::testing::_;
using ::testing::Return;

namespace
{

class DummyUserRepository final : public auth::repositories::IUserRepository
{
public:
    std::optional<auth::models::User> user;

    std::optional<auth::models::User> findById(const std::string &userId) override
    {
        if (user && user->id == userId)
        {
            return user;
        }
        return std::nullopt;
    }

    std::optional<auth::models::User> findByEmail(const std::string & /*email*/) override
    {
        return std::nullopt;
    }

    std::optional<auth::models::User> findByMasterKey(const std::string & /*masterKey*/) override
    {
        return std::nullopt;
    }

    auth::repositories::AuthStateUpdate incrementFailedAttemptsAndMaybeLock(const std::string & /*userId*/) override
    {
        return {};
    }

    void resetAuthState(const std::string & /*userId*/) override
    {
    }

    void updatePasswordHashAndBumpTokenVersion(const std::string & /*userId*/,
                                               const std::string & /*newHash*/) override
    {
    }

    void updatePasswordHash(const std::string & /*userId*/, const std::string & /*newHash*/) override
    {
    }

    int incrementTokenVersion(const std::string & /*userId*/) override
    {
        return 0;
    }

    void setEmailAndVerified(const std::string & /*userId*/, const std::string & /*email*/) override
    {
    }
};

class DummyRefreshTokenGenerator final : public auth::crypto::IRefreshTokenGenerator
{
public:
    auth::crypto::RefreshTokenPair generate() override
    {
        return {"raw", "hash"};
    }
};

class DummyAccessTokenIssuer final : public auth::jwt::IAccessTokenIssuer
{
public:
    std::string createAccessToken(const std::string & /*userId*/, const std::string & /*sessionId*/, int /*tokenVersion*/) override
    {
        return "jwt";
    }

    int accessTtlSeconds() override
    {
        return 900;
    }
};

class FakeSessionRepository final : public auth::repositories::ISessionRepository
{
public:
    std::vector<auth::models::Session> sessions;

    auth::models::Session createSession(const std::string &userId,
                                        const std::string &deviceId,
                                        const std::string &refreshHash,
                                        const std::optional<std::string> & /*ip*/,
                                        const std::optional<std::string> & /*userAgent*/) override
    {
        auth::models::Session s;
        s.id = "sid_new";
        s.userId = userId;
        s.deviceId = deviceId;
        s.refreshTokenHash = refreshHash;
        s.createdAt = "2099-01-01T00:00:00Z";
        s.lastSeenAt = "2099-01-01T00:00:00Z";
        sessions.push_back(s);
        return s;
    }

    std::optional<auth::models::Session> findActiveByRefreshHash(const std::string &refreshHash) override
    {
        for (const auto &s : sessions)
        {
            if (s.refreshTokenHash == refreshHash && !s.revokedAt)
            {
                return s;
            }
        }
        return std::nullopt;
    }

    std::optional<auth::models::Session> findById(const std::string &sessionId) override
    {
        for (const auto &s : sessions)
        {
            if (s.id == sessionId)
            {
                return s;
            }
        }
        return std::nullopt;
    }

    void revokeSession(const std::string &sessionId) override
    {
        for (auto &s : sessions)
        {
            if (s.id == sessionId)
            {
                s.revokedAt = std::make_optional<std::string>("2099-01-01T00:00:01Z");
            }
        }
    }

    void revokeSession(const std::string &sessionId, const std::string &replacedBySessionId) override
    {
        for (auto &s : sessions)
        {
            if (s.id == sessionId)
            {
                s.revokedAt = std::make_optional<std::string>("2099-01-01T00:00:01Z");
                s.replacedBy = replacedBySessionId;
            }
        }
    }

    std::size_t revokeAllForDevice(const std::string &userId, const std::string &deviceId) override
    {
        std::size_t count = 0;
        for (auto &s : sessions)
        {
            if (s.userId == userId && s.deviceId == deviceId && !s.revokedAt)
            {
                s.revokedAt = std::make_optional<std::string>("2099-01-01T00:00:01Z");
                ++count;
            }
        }
        return count;
    }

    std::vector<auth::models::Session> listActiveSessions(const std::string &userId) override
    {
        std::vector<auth::models::Session> out;
        for (const auto &s : sessions)
        {
            if (s.userId == userId && !s.revokedAt)
            {
                out.push_back(s);
            }
        }
        return out;
    }

    std::size_t revokeAllExcept(const std::string &userId, const std::string &currentSessionId) override
    {
        std::size_t count = 0;
        for (auto &s : sessions)
        {
            if (s.userId == userId && s.id != currentSessionId && !s.revokedAt)
            {
                s.revokedAt = std::make_optional<std::string>("2099-01-01T00:00:01Z");
                ++count;
            }
        }
        return count;
    }

    bool revokeById(const std::string &userId, const std::string &sessionId) override
    {
        for (auto &s : sessions)
        {
            if (s.userId == userId && s.id == sessionId && !s.revokedAt)
            {
                s.revokedAt = std::make_optional<std::string>("2099-01-01T00:00:01Z");
                return true;
            }
        }
        return false;
    }

    std::size_t revokeAllForUser(const std::string &userId) override
    {
        std::size_t count = 0;
        for (auto &s : sessions)
        {
            if (s.userId == userId && !s.revokedAt)
            {
                s.revokedAt = std::make_optional<std::string>("2099-01-01T00:00:01Z");
                ++count;
            }
        }
        return count;
    }

    void updateLastSeen(const std::string & /*sessionId*/) override
    {
    }
};

TEST(SessionManagementServiceTest, ListSessions_ReturnsActiveSessions)
{
    auth::repositories::MockSessionRepository sessionRepo;
    auth::services::SessionManagementService svc(sessionRepo);

    std::vector<auth::models::Session> list;
    auth::models::Session s;
    s.id = "sid1";
    s.userId = "u1";
    s.deviceId = "dev-1";
    s.createdAt = "t1";
    s.lastSeenAt = "t2";
    list.push_back(s);

    EXPECT_CALL(sessionRepo, listActiveSessions("u1"))
        .WillOnce(Return(list));

    const auto out = svc.listSessions("u1", "sid_current");

    EXPECT_EQ(out.currentSessionId, "sid_current");
    ASSERT_EQ(out.sessions.size(), 1u);
    EXPECT_EQ(out.sessions[0].id, "sid1");
}

TEST(SessionManagementServiceTest, LogoutOthers_CallsRevokeAllExcept)
{
    auth::repositories::MockSessionRepository sessionRepo;
    auth::services::SessionManagementService svc(sessionRepo);

    EXPECT_CALL(sessionRepo, revokeAllExcept("u1", "sid_current"))
        .WillOnce(Return(3));

    const auto out = svc.logoutOthers("u1", "sid_current");
    EXPECT_EQ(out.revokedCount, 3u);
}

TEST(SessionManagementServiceTest, RevokeSession_CallsRevokeById)
{
    auth::repositories::MockSessionRepository sessionRepo;
    auth::services::SessionManagementService svc(sessionRepo);

    EXPECT_CALL(sessionRepo, revokeById("u1", "sid_to_revoke"))
        .WillOnce(Return(true));

    svc.revokeSession("u1", "sid_to_revoke", "sid_current");
}

TEST(SessionManagementServiceTest, RefreshOfRevokedSession_ReturnsInvalidRefresh)
{
    DummyUserRepository userRepo;
    auth::models::User u;
    u.id = "u1";
    u.tokenVersion = 1;
    userRepo.user = u;

    FakeSessionRepository sessionRepo;

    const std::string refreshRaw = "refresh1";
    const std::string refreshHash = auth::crypto::sha256Hex(refreshRaw);

    auth::models::Session s;
    s.id = "sid1";
    s.userId = "u1";
    s.deviceId = "dev-1";
    s.refreshTokenHash = refreshHash;
    s.createdAt = "2099-01-01T00:00:00Z";
    s.lastSeenAt = "2099-01-01T00:00:00Z";
    sessionRepo.sessions.push_back(s);

    auth::services::SessionManagementService sm(sessionRepo);
    sm.revokeSession("u1", "sid1", "sid1");

    DummyRefreshTokenGenerator refreshGen;
    DummyAccessTokenIssuer issuer;

    auth::services::RefreshService refreshSvc(userRepo, sessionRepo, refreshGen, issuer);

    auth::services::RefreshResult out;
    const auto err = refreshSvc.refresh(refreshRaw, out);

    ASSERT_TRUE(err.has_value());
    EXPECT_EQ(*err, auth::services::RefreshError::InvalidRefresh);
}

}  // namespace
