#pragma once

#include <string>

namespace auth::repositories
{

/**
 * @brief Интерфейс outbox-репозитория для unit-тестирования сервисов.
 */
class IOutboxRepository
{
public:
    virtual ~IOutboxRepository() = default;

    /**
     * @brief Положить сообщение в outbox.
     * @param type Тип сообщения.
     * @param destination Назначение (например, email).
     * @param payloadJson JSON-строка.
     */
    virtual void enqueue(const std::string &type,
                         const std::string &destination,
                         const std::string &payloadJson) = 0;
};

}  // namespace auth::repositories
