#include <auth/services/SessionManagementService.h>

namespace auth::services
{

SessionManagementService::SessionManagementService(auth::repositories::ISessionRepository &sessionRepo)
    : sessionRepo_(&sessionRepo)
{
}

ListSessionsResult SessionManagementService::listSessions(const std::string &userId,
                                                         const std::string &currentSessionId)
{
    ListSessionsResult out;
    out.currentSessionId = currentSessionId;
    out.sessions = sessionRepo_->listActiveSessions(userId);
    return out;
}

LogoutOthersResult SessionManagementService::logoutOthers(const std::string &userId,
                                                         const std::string &currentSessionId)
{
    LogoutOthersResult out;
    out.revokedCount = sessionRepo_->revokeAllExcept(userId, currentSessionId);
    return out;
}

void SessionManagementService::revokeSession(const std::string &userId,
                                            const std::string &sessionId,
                                            const std::string &currentSessionId)
{
    (void)currentSessionId;
    (void)sessionRepo_->revokeById(userId, sessionId);
}

}  // namespace auth::services
