#pragma once

#include <auth/repositories/EmailVerificationRepository.h>
#include <auth/repositories/OutboxRepository.h>
#include <auth/repositories/UserRepository.h>

#include <string>

namespace auth::services
{

/**
 * @brief Сервис управления email-верификацией.
 *
 * Основные операции:
 * - создание токена верификации, инвалидирование старых токенов,
 *   запись задания на отправку в outbox;
 * - подтверждение email по «сырому» токену.
 */
class EmailVerificationService final
{
public:
    /**
     * @brief Создать сервис.
     * @param userRepo Репозиторий пользователей.
     * @param emailVerRepo Репозиторий email_verifications.
     * @param outboxRepo Репозиторий outbox.
     */
    EmailVerificationService(auth::repositories::UserRepository userRepo,
                             auth::repositories::EmailVerificationRepository emailVerRepo,
                             auth::repositories::OutboxRepository outboxRepo);

    /**
     * @brief Создать новый verification token и положить outbox-сообщение.
     *
     * Строгая политика: перед созданием нового токена старые активные токены
     * пользователя инвалидируются.
     *
     * @param userId UUID пользователя.
     * @param email Email назначения.
     * @return Сырой токен (raw token), который можно вложить в письмо.
     */
    std::string createAndEnqueue(const std::string &userId, const std::string &email);

    /**
     * @brief Подтвердить email по «сырому» токену.
     *
     * Метод хеширует raw token и ищет активную/валидную запись в БД.
     * При успехе выставляет `users.email_verified=true` и помечает токен использованным.
     *
     * @param rawToken Сырой токен из письма.
     * @return true при успехе.
     */
    bool verify(const std::string &rawToken);

private:
    auth::repositories::UserRepository userRepo_;
    auth::repositories::EmailVerificationRepository emailVerRepo_;
    auth::repositories::OutboxRepository outboxRepo_;
};

}  // namespace auth::services
