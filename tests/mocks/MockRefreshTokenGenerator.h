#pragma once

#include <auth/crypto/IRefreshTokenGenerator.h>

#include <gmock/gmock.h>

namespace auth::crypto
{

class MockRefreshTokenGenerator : public IRefreshTokenGenerator
{
public:
    MOCK_METHOD(RefreshTokenPair, generate, (), (override));
};

}  // namespace auth::crypto
