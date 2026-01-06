#pragma once

#include <auth/services/EmailVerificationService.h>

#include <optional>
#include <string>

namespace auth::services
{

/**
 * @brief Коды ошибок регистрации.
 */
enum class RegisterError
{
    InvalidRequest,
    EmailAlreadyRegistered,
    MasterKeyAlreadyRegistered,
};

/**
 * @brief Результат регистрации пользователя.
 *
 * Поле `status` используется API слоем и соответствует договорённости из iter2.md
 * (например, `registered` или `pending_email_verification`).
 */
struct RegisterResult
{
    std::string status;
    std::string userId;
    std::optional<std::string> email;
};

/**
 * @brief Сервис регистрации пользователя.
 *
 * Инкапсулирует бизнес-логику регистрации:
 * - нормализация входа (email/masterKey)
 * - проверка конфликтов
 * - хеширование пароля
 * - создание пользователя в БД
 * - при наличии email — создание токена верификации и запись в outbox
 */
class RegistrationService final
{
public:
    /**
     * @brief Создать сервис.
     * @param emailVerificationService Сервис верификации email.
     */
    explicit RegistrationService(auth::services::EmailVerificationService emailVerificationService);

    /**
     * @brief Зарегистрировать пользователя.
     *
     * @param email Email (может отсутствовать).
     * @param masterKey MasterKey (может отсутствовать).
     * @param password Пароль (обязателен и не пустой).
     * @param out Заполняемый результат при успехе.
     * @return Код ошибки, либо `std::nullopt` при успехе.
     */
    std::optional<RegisterError> registerUser(const std::optional<std::string> &email,
                                              const std::optional<std::string> &masterKey,
                                              const std::string &password,
                                              RegisterResult &out);

private:
    auth::services::EmailVerificationService emailVerificationService_;
};

}  // namespace auth::services
