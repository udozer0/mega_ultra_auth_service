#include <auth/db/MigrationRunner.h>

#include <drogon/drogon.h>

#include <algorithm>
#include <cctype>
#include <fstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace auth::db
{

static std::string readWholeFile(const std::filesystem::path &p)
{
    std::ifstream in(p);
    if (!in)
    {
        throw std::runtime_error("Failed to open migration file: " + p.string());
    }
    std::string s((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    return s;
}

static std::string trimCopy(const std::string &s)
{
    std::size_t i = 0;
    while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i])))
    {
        ++i;
    }
    std::size_t j = s.size();
    while (j > i && std::isspace(static_cast<unsigned char>(s[j - 1])))
    {
        --j;
    }
    return s.substr(i, j - i);
}

static std::vector<std::string> splitSqlStatements(const std::string &sql)
{
    std::vector<std::string> out;
    std::string current;
    current.reserve(sql.size());

    bool inSingleQuote = false;
    bool inDoubleQuote = false;
    bool inLineComment = false;
    bool inBlockComment = false;

    for (std::size_t i = 0; i < sql.size(); ++i)
    {
        const char c = sql[i];
        const char next = (i + 1 < sql.size()) ? sql[i + 1] : '\0';

        if (inLineComment)
        {
            current.push_back(c);
            if (c == '\n')
            {
                inLineComment = false;
            }
            continue;
        }

        if (inBlockComment)
        {
            current.push_back(c);
            if (c == '*' && next == '/')
            {
                current.push_back(next);
                ++i;
                inBlockComment = false;
            }
            continue;
        }

        if (!inSingleQuote && !inDoubleQuote)
        {
            if (c == '-' && next == '-')
            {
                current.push_back(c);
                current.push_back(next);
                ++i;
                inLineComment = true;
                continue;
            }
            if (c == '/' && next == '*')
            {
                current.push_back(c);
                current.push_back(next);
                ++i;
                inBlockComment = true;
                continue;
            }
        }

        if (!inDoubleQuote && c == '\'' )
        {
            current.push_back(c);
            if (inSingleQuote && next == '\'')
            {
                // escaped single-quote inside string literal
                current.push_back(next);
                ++i;
                continue;
            }
            inSingleQuote = !inSingleQuote;
            continue;
        }

        if (!inSingleQuote && c == '"')
        {
            current.push_back(c);
            inDoubleQuote = !inDoubleQuote;
            continue;
        }

        if (!inSingleQuote && !inDoubleQuote && c == ';')
        {
            auto stmt = trimCopy(current);
            if (!stmt.empty())
            {
                out.push_back(std::move(stmt));
            }
            current.clear();
            continue;
        }

        current.push_back(c);
    }

    auto tail = trimCopy(current);
    if (!tail.empty())
    {
        out.push_back(std::move(tail));
    }
    return out;
}

void MigrationRunner::run(const drogon::orm::DbClientPtr &client,
                          const std::filesystem::path &migrationsDir)
{
    if (!std::filesystem::exists(migrationsDir))
    {
        throw std::runtime_error("Migrations dir does not exist: " + migrationsDir.string());
    }

    client->execSqlSync(
        "CREATE TABLE IF NOT EXISTS schema_migrations ("
        "version TEXT PRIMARY KEY,"
        "applied_at TIMESTAMPTZ NOT NULL DEFAULT now()"
        ")");

    std::vector<std::filesystem::path> files;
    for (const auto &entry : std::filesystem::directory_iterator(migrationsDir))
    {
        if (!entry.is_regular_file())
        {
            continue;
        }
        const auto &p = entry.path();
        if (p.extension() == ".sql")
        {
            files.push_back(p);
        }
    }

    std::sort(files.begin(), files.end());

    for (const auto &file : files)
    {
        const auto version = file.filename().string();
        const auto exists = client->execSqlSync(
            "SELECT 1 FROM schema_migrations WHERE version = $1 LIMIT 1", version);
        if (!exists.empty())
        {
            continue;
        }

        LOG_INFO << "Applying migration: " << version;

        auto txn = client->newTransaction();
        try
        {
            const auto sql = readWholeFile(file);
            const auto statements = splitSqlStatements(sql);
            for (const auto &stmt : statements)
            {
                txn->execSqlSync(stmt);
            }
            txn->execSqlSync("INSERT INTO schema_migrations(version) VALUES($1)", version);
        }
        catch (const std::exception &ex)
        {
            LOG_ERROR << "Migration failed: " << version << ": " << ex.what();
            throw;
        }
    }
}

}  // namespace auth::db
