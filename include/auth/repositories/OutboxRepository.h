#pragma once

#include <auth/repositories/IOutboxRepository.h>

#include <drogon/orm/DbClient.h>

#include <string>

namespace auth::repositories
{

/**
 * @brief Репозиторий для таблицы `outbox_messages` (паттерн Outbox).
 *
 * Назначение: отделить формирование события (например, «отправить письмо»)
 * от фактической доставки (SMTP/внешний сервис будет позже).
 */
class OutboxRepository final
    : public IOutboxRepository
{
public:
    /**
     * @brief Создать репозиторий на базе DbClient.
     * @param client Инициализированный клиент БД.
     */
    explicit OutboxRepository(drogon::orm::DbClientPtr client);

    /**
     * @brief Положить сообщение в outbox.
     *
     * Payload передаётся строкой с JSON, в БД вставляется как `jsonb`.
     *
     * @param type Тип сообщения (например, `email_verification`).
     * @param destination Назначение (например, email).
     * @param payloadJson JSON-строка.
     */
    void enqueue(const std::string &type,
                 const std::string &destination,
                 const std::string &payloadJson) override;

private:
    drogon::orm::DbClientPtr client_;
};

}  // namespace auth::repositories
