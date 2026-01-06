#pragma once

#include <auth/repositories/ISessionRepository.h>

#include <gmock/gmock.h>

namespace auth::repositories
{

class MockSessionRepository : public ISessionRepository
{
public:
    MOCK_METHOD(auth::models::Session,
                createSession,
                (const std::string &userId,
                 const std::string &deviceId,
                 const std::string &refreshHash,
                 const std::optional<std::string> &ip,
                 const std::optional<std::string> &userAgent),
                (override));

    MOCK_METHOD(std::optional<auth::models::Session>,
                findActiveByRefreshHash,
                (const std::string &refreshHash),
                (override));

    MOCK_METHOD(std::optional<auth::models::Session>,
                findById,
                (const std::string &sessionId),
                (override));

    MOCK_METHOD(void, revokeSession, (const std::string &sessionId), (override));

    MOCK_METHOD(void,
                revokeSession,
                (const std::string &sessionId, const std::string &replacedBySessionId),
                (override));

    MOCK_METHOD(std::size_t, revokeAllForDevice, (const std::string &userId, const std::string &deviceId), (override));

    MOCK_METHOD(std::vector<auth::models::Session>,
                listActiveSessions,
                (const std::string &userId),
                (override));

    MOCK_METHOD(std::size_t,
                revokeAllExcept,
                (const std::string &userId, const std::string &currentSessionId),
                (override));

    MOCK_METHOD(bool, revokeById, (const std::string &userId, const std::string &sessionId), (override));

    MOCK_METHOD(std::size_t, revokeAllForUser, (const std::string &userId), (override));

    MOCK_METHOD(void, updateLastSeen, (const std::string &sessionId), (override));
};

}  // namespace auth::repositories
