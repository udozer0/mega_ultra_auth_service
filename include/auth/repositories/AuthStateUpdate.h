#pragma once

#include <optional>
#include <string>

namespace auth::repositories
{

/**
 * @brief Результат обновления auth-состояния пользователя (lock policy).
 */
struct AuthStateUpdate
{
    /**
     * @brief Текущее значение `failed_attempts` после обновления.
     */
    int failedAttempts{0};
    /**
     * @brief Время блокировки `locked_until` (может отсутствовать).
     */
    std::optional<std::string> lockedUntil;
};

}  // namespace auth::repositories
