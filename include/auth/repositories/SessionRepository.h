#pragma once

#include <auth/models/Session.h>
#include <auth/repositories/ISessionRepository.h>

#include <drogon/orm/DbClient.h>

#include <optional>
#include <string>
#include <vector>

namespace auth::repositories
{

/**
 * @brief Репозиторий для работы с таблицей `sessions`.
 *
 * В итерациях 1-2 используется как каркас. В следующих итерациях будет
 * активно использоваться для refresh-сессий, ротации, отзывов и т.д.
 */
class SessionRepository final : public ISessionRepository
{
public:
    /**
     * @brief Создать репозиторий на базе DbClient.
     * @param client Инициализированный клиент БД.
     */
    explicit SessionRepository(drogon::orm::DbClientPtr client);

    /**
     * @brief Создать новую сессию.
     *
     * @param userId UUID пользователя.
     * @param deviceId Идентификатор устройства.
     * @param refreshHash Хеш refresh-токена.
     * @param ip IP адрес (может отсутствовать).
     * @param userAgent User-Agent (может отсутствовать).
     */
    auth::models::Session createSession(const std::string &userId,
                                        const std::string &deviceId,
                                        const std::string &refreshHash,
                                        const std::optional<std::string> &ip,
                                        const std::optional<std::string> &userAgent) override;

    /**
     * @brief Найти сессию по хешу refresh-токена.
     * @param refreshHash Хеш refresh token (sha256 hex).
     * @return Сессия или std::nullopt, если не найдена.
     */
    std::optional<auth::models::Session> findByRefreshHash(const std::string &refreshHash);

    /**
     * @brief Найти сессию по UUID.
     * @param sessionId UUID сессии.
     * @return Сессия или std::nullopt, если не найдена.
     */
    std::optional<auth::models::Session> findById(const std::string &sessionId) override;

    /**
     * @brief Найти активную (не revoked) сессию по хешу refresh-токена.
     * @param refreshHash Хеш refresh token (sha256 hex).
     * @return Сессия или std::nullopt, если не найдена.
     */
    std::optional<auth::models::Session> findActiveByRefreshHash(
        const std::string &refreshHash) override;

    /**
     * @brief Отозвать (revoked) сессию.
     *
     * Идемпотентно: если сессия уже отозвана, UPDATE ничего не меняет.
     *
     * @param sessionId UUID сессии.
     */
    void revokeSession(const std::string &sessionId) override;

    /**
     * @brief Отозвать (revoked) сессию и указать, какой сессией она заменена.
     *
     * Используется при refresh rotation.
     * Идемпотентно: если сессия уже отозвана, UPDATE ничего не меняет.
     *
     * @param sessionId UUID старой сессии.
     * @param replacedBySessionId UUID новой сессии.
     */
    void revokeSession(const std::string &sessionId,
                       const std::string &replacedBySessionId) override;

    /**
     * @brief Отозвать все активные сессии пользователя по конкретному устройству.
     * @return Количество затронутых строк.
     */
    std::size_t revokeAllForDevice(const std::string &userId,
                                   const std::string &deviceId) override;

    /**
     * @brief Отозвать все сессии пользователя, кроме указанной.
     *
     * Используется в `POST /auth/logout-others`.
     *
     * @param userId UUID пользователя.
     * @param currentSessionId UUID текущей сессии, которую не нужно отзывать.
     * @return Количество затронутых строк.
     */
    std::size_t revokeAllExcept(const std::string &userId,
                                const std::string &currentSessionId) override;

    /**
     * @brief Получить список активных (не revoked) сессий пользователя.
     *
     * Возвращает только `revoked_at IS NULL`.
     * Сортировка: `last_seen_at DESC`.
     *
     * @param userId UUID пользователя.
     * @return Список активных сессий.
     */
    std::vector<auth::models::Session> listActiveSessions(const std::string &userId) override;

    /**
     * @brief Отозвать одну сессию пользователя по UUID (только свою).
     *
     * Если сессия не существует или принадлежит другому пользователю, метод ничего не меняет.
     *
     * @param userId UUID пользователя.
     * @param sessionId UUID сессии.
     * @return true если была отозвана хотя бы 1 строка.
     */
    bool revokeById(const std::string &userId, const std::string &sessionId) override;

    /**
     * @brief Отозвать все активные сессии пользователя.
     *
     * @param userId UUID пользователя.
     * @return Количество затронутых строк.
     */
    std::size_t revokeAllForUser(const std::string &userId) override;

    /**
     * @brief Обновить `last_seen_at`.
     * @param sessionId UUID сессии.
     */
    void updateLastSeen(const std::string &sessionId) override;

private:
    drogon::orm::DbClientPtr client_;
};

}  // namespace auth::repositories
