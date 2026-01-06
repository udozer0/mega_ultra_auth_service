#include <auth/repositories/OutboxRepository.h>

namespace auth::repositories
{

OutboxRepository::OutboxRepository(drogon::orm::DbClientPtr client) : client_(std::move(client))
{
}

void OutboxRepository::enqueue(const std::string &type,
                              const std::string &destination,
                              const std::string &payloadJson)
{
    (void)client_->execSqlSync(
        "INSERT INTO outbox_messages(type, destination, payload) VALUES($1, $2, $3::jsonb)",
        type,
        destination,
        payloadJson);
}

}  // namespace auth::repositories
