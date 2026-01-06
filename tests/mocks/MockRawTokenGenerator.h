#pragma once

#include <auth/crypto/IRawTokenGenerator.h>

#include <gmock/gmock.h>

namespace auth::crypto
{

class MockRawTokenGenerator final : public IRawTokenGenerator
{
public:
    MOCK_METHOD(std::string, generate, (std::size_t bytes), (override));
};

}  // namespace auth::crypto
