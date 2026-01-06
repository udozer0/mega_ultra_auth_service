#pragma once

#include <auth/repositories/ISessionRepository.h>

#include <string>
#include <vector>

namespace auth::services
{

/**
 * @brief Результат получения активных сессий пользователя.
 */
struct ListSessionsResult
{
    /** @brief UUID текущей сессии (sid из access JWT). */
    std::string currentSessionId;
    /** @brief Активные сессии пользователя (revoked_at IS NULL). */
    std::vector<auth::models::Session> sessions;
};

/**
 * @brief Результат logout-others.
 */
struct LogoutOthersResult
{
    /** @brief Количество реально отозванных сессий. */
    std::size_t revokedCount{0};
};

/**
 * @brief Сервис управления сессиями пользователя (итерация 5).
 *
 * Не содержит HTTP-логики.
 *
 * @note Side effects (DB writes):
 * - `logoutOthers()` и `revokeSession()` меняют `sessions.revoked_at`.
 * - `listSessions()` не меняет БД.
 *
 * @security:
 * - операции выполняются только в рамках `userId`, переданного из access JWT;
 * - сервис не раскрывает существование/детали чужих сессий.
 */
class SessionManagementService final
{
public:
    /**
     * @brief Создать сервис.
     * @param sessionRepo Репозиторий сессий.
     */
    explicit SessionManagementService(auth::repositories::ISessionRepository &sessionRepo);

    /**
     * @brief Получить список активных сессий пользователя.
     *
     * @param userId UUID пользователя.
     * @param currentSessionId UUID текущей сессии (sid из access JWT).
     * @return ListSessionsResult:
     * - `currentSessionId` копируется из аргумента;
     * - `sessions` — активные сессии пользователя.
     *
     * @note Side effects (DB writes): отсутствуют.
     * @param userId UUID пользователя.
     * @param currentSessionId UUID текущей сессии.
     * @return Список активных сессий.
     */
    ListSessionsResult listSessions(const std::string &userId, const std::string &currentSessionId);

    /**
     * @brief Выйти со всех устройств, кроме текущего.
     *
     * @param userId UUID пользователя.
     * @param currentSessionId UUID текущей сессии (sid из access JWT).
     * @return LogoutOthersResult:
     * - `revokedCount` — число реально отозванных сессий.
     *
     * @note Side effects (DB writes): выставляет `sessions.revoked_at` для всех
     * активных сессий пользователя кроме `currentSessionId`.
     * @param userId UUID пользователя.
     * @param currentSessionId UUID текущей сессии.
     * @return Количество отозванных сессий.
     */
    LogoutOthersResult logoutOthers(const std::string &userId, const std::string &currentSessionId);

    /**
     * @brief Отозвать конкретную сессию (только свою).
     *
     * Важно: сервис не раскрывает информацию о чужих сессиях.
     *
     * @param userId UUID пользователя.
     * @param sessionId UUID сессии для отзыва.
     * @param currentSessionId UUID текущей сессии.
     *
     * @note Side effects (DB writes): выставляет `sessions.revoked_at` для сессии
     * `sessionId`, если она принадлежит `userId` и ещё не отозвана.
     *
     * @security: если `sessionId` принадлежит другому пользователю или не существует,
     * метод не должен раскрывать это наружу (операция идемпотентна на уровне API).
     *
     * @param userId UUID пользователя.
     * @param sessionId UUID сессии для отзыва.
     * @param currentSessionId UUID текущей сессии.
     */
    void revokeSession(const std::string &userId,
                       const std::string &sessionId,
                       const std::string &currentSessionId);

private:
    auth::repositories::ISessionRepository *sessionRepo_{nullptr};
};

}  // namespace auth::services
