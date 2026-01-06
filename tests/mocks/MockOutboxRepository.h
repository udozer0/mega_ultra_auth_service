#pragma once

#include <auth/repositories/IOutboxRepository.h>

#include <gmock/gmock.h>

namespace auth::repositories
{

class MockOutboxRepository final : public IOutboxRepository
{
public:
    MOCK_METHOD(void,
                enqueue,
                (const std::string &type, const std::string &destination, const std::string &payloadJson),
                (override));
};

}  // namespace auth::repositories
