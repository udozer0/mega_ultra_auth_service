#pragma once

#include <auth/models/Session.h>

#include <cstddef>
#include <optional>
#include <string>
#include <vector>

namespace auth::repositories
{

/**
 * @brief Интерфейс репозитория сессий для unit-тестирования бизнес-логики.
 *
 * @note Side effects (DB writes): большинство методов изменяют состояние таблицы `sessions`.
 */
class ISessionRepository
{
public:
    virtual ~ISessionRepository() = default;

    /**
     * @brief Создать новую сессию.
     * @param userId UUID пользователя.
     * @param deviceId Идентификатор устройства.
     * @param refreshHash Хеш refresh token (sha256 hex).
     * @param ip IP клиента (опционально).
     * @param userAgent User-Agent (опционально).
     * @return Созданная сессия.
     */
    virtual auth::models::Session createSession(const std::string &userId,
                                                const std::string &deviceId,
                                                const std::string &refreshHash,
                                                const std::optional<std::string> &ip,
                                                const std::optional<std::string> &userAgent) = 0;

    /**
     * @brief Найти активную (не revoked) сессию по хешу refresh-токена.
     * @param refreshHash Хеш refresh token.
     * @return Сессия или std::nullopt, если не найдена.
     */
    virtual std::optional<auth::models::Session> findActiveByRefreshHash(
        const std::string &refreshHash) = 0;

    /**
     * @brief Найти сессию по UUID.
     *
     * Используется для операций, которым нужен контекст текущей сессии
     * (например, ротация refresh при смене пароля).
     *
     * @param sessionId UUID сессии.
     * @return Сессия или std::nullopt, если не найдена.
     */
    virtual std::optional<auth::models::Session> findById(const std::string &sessionId) = 0;

    /**
     * @brief Отозвать (revoked) сессию.
     *
     * @note Side effects (DB writes): выставляет `sessions.revoked_at`.
     * @security: метод используется внутренними сервисами; корректность ограничения по владельцу
     * обеспечивается вызывающим кодом или SQL-условиями.
     * @param sessionId UUID сессии.
     */
    virtual void revokeSession(const std::string &sessionId) = 0;

    /**
     * @brief Отозвать (revoked) сессию и указать, какой сессией она заменена.
     *
     * @note Side effects (DB writes): выставляет `sessions.revoked_at` и `sessions.replaced_by`.
     * @param sessionId UUID сессии.
     * @param replacedBySessionId UUID новой сессии.
     */
    virtual void revokeSession(const std::string &sessionId, const std::string &replacedBySessionId) = 0;

    /**
     * @brief Отозвать все активные сессии пользователя по конкретному устройству.
     *
     * @return Количество реально изменённых строк (т.е. сколько активных сессий стало revoked).
     * @note Side effects (DB writes): выставляет `sessions.revoked_at` для подходящих строк.
     * @param userId UUID пользователя.
     * @param deviceId Идентификатор устройства.
     * @return Количество затронутых строк.
     */
    virtual std::size_t revokeAllForDevice(const std::string &userId, const std::string &deviceId) = 0;

    /**
     * @brief Получить список активных (не revoked) сессий пользователя.
     *
     * @note Side effects (DB writes): отсутствуют.
     * @param userId UUID пользователя.
     * @return Список активных сессий, отсортированный по last_seen_at DESC.
     */
    virtual std::vector<auth::models::Session> listActiveSessions(const std::string &userId) = 0;

    /**
     * @brief Отозвать все активные сессии пользователя, кроме указанной.
     *
     * @return Количество реально изменённых строк (т.е. сколько активных сессий стало revoked).
     * @note Side effects (DB writes): выставляет `sessions.revoked_at`.
     * @param userId UUID пользователя.
     * @param currentSessionId UUID сессии, которую не нужно отзывать.
     * @return Количество затронутых строк.
     */
    virtual std::size_t revokeAllExcept(const std::string &userId,
                                        const std::string &currentSessionId) = 0;

    /**
     * @brief Отозвать одну сессию пользователя по UUID (только свою).
     *
     * @return true если была отозвана хотя бы одна строка.
     * @note Side effects (DB writes): выставляет `sessions.revoked_at`.
     * @security: не должен изменять сессии других пользователей.
     * @param userId UUID пользователя.
     * @param sessionId UUID сессии.
     * @return true если сессия была отозвана (затронута хотя бы 1 строка).
     */
    virtual bool revokeById(const std::string &userId, const std::string &sessionId) = 0;

    /**
     * @brief Отозвать все активные сессии пользователя.
     *
     * @return Количество реально изменённых строк (т.е. сколько активных сессий стало revoked).
     * @note Side effects (DB writes): выставляет `sessions.revoked_at`.
     * @param userId UUID пользователя.
     * @return Количество затронутых строк.
     */
    virtual std::size_t revokeAllForUser(const std::string &userId) = 0;

    /**
     * @brief Обновить `last_seen_at` для сессии.
     *
     * @note Side effects (DB writes): выставляет `sessions.last_seen_at = now()`.
     * @param sessionId UUID сессии.
     */
    virtual void updateLastSeen(const std::string &sessionId) = 0;
};

}  // namespace auth::repositories
