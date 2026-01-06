#include <auth/security/PasswordHasher.h>

#include <sodium.h>

#include <array>
#include <stdexcept>

namespace auth::security
{

static void ensureSodiumInit()
{
    static const bool inited = (sodium_init() >= 0);
    if (!inited)
    {
        throw std::runtime_error("sodium_init failed");
    }
}

std::string PasswordHasher::hash(const std::string &password)
{
    ensureSodiumInit();

    std::array<char, crypto_pwhash_STRBYTES> out{};

    const unsigned long long opslimit = crypto_pwhash_OPSLIMIT_INTERACTIVE;
    const std::size_t memlimit = crypto_pwhash_MEMLIMIT_INTERACTIVE;

    if (crypto_pwhash_str_alg(out.data(),
                              password.c_str(),
                              password.size(),
                              opslimit,
                              memlimit,
                              crypto_pwhash_ALG_ARGON2ID13) != 0)
    {
        throw std::runtime_error("Password hashing failed");
    }

    return std::string(out.data());
}

bool PasswordHasher::verify(const std::string &password, const std::string &hash)
{
    ensureSodiumInit();

    return crypto_pwhash_str_verify(hash.c_str(), password.c_str(), password.size()) == 0;
}

}  // namespace auth::security
