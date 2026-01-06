#pragma once

#include <auth/repositories/ISessionRepository.h>
#include <auth/repositories/SessionRepository.h>

#include <optional>
#include <string>
#include <memory>

namespace auth::services
{

/**
 * @brief Коды ошибок logout.
 */
enum class LogoutError
{
    InvalidRequest,
    InternalError,
};

/**
 * @brief Сервис выхода (logout) по refresh token.
 */
class LogoutService final
{
public:
    /**
     * @brief Создать сервис на интерфейсе (для unit-тестов).
     * @param sessionRepo Репозиторий сессий.
     */
    explicit LogoutService(auth::repositories::ISessionRepository &sessionRepo);

    /**
     * @brief Создать сервис.
     * @param sessionRepo Репозиторий сессий.
     */
    explicit LogoutService(auth::repositories::SessionRepository sessionRepo);

    /**
     * @brief Выполнить logout текущей сессии.
     *
     * Поведение:
     * - если refresh найден и активен -> сессия ревокается
     * - если refresh не найден -> считаем успехом (идемпотентность)
     *
     * @param refreshTokenRaw Raw refresh token.
     * @return Код ошибки или `std::nullopt` при успехе.
     */
    std::optional<LogoutError> logout(const std::string &refreshTokenRaw);

private:
    auth::repositories::ISessionRepository *sessionRepo_{nullptr};
    std::optional<auth::repositories::SessionRepository> ownedSessionRepo_;
};

}  // namespace auth::services
