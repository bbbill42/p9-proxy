#include "db.h"

#include <charconv>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <map>
#include <sqlite3.h>
#include <stdexcept>

namespace p9proxy::db {

const char* name(Backend backend)
{
    switch (backend) {
    case Backend::SQLite: return "sqlite";
    case Backend::MySQL: return "mysql";
    case Backend::Postgres: return "postgres";
    }
    throw std::invalid_argument("unknown cache database");
}

Settings settings(const std::string& backend)
{
    Settings config;
    if (backend == "sqlite") return config;
    if (backend == "mysql") config.backend = Backend::MySQL;
    else if (backend == "postgres" || backend == "postgresql") config.backend = Backend::Postgres;
    else throw std::invalid_argument("--db expects sqlite, mysql or postgres");
    auto env = [](const char* key) -> std::string {
        auto value = std::getenv(key);
        return value ? value : "";
    };
    config.name = env("P9_PROXY_DB_NAME");
    if (config.name.empty()) throw std::invalid_argument("set P9_PROXY_DB_NAME to a dedicated cache database");
    config.host = env("P9_PROXY_DB_HOST");
    config.socket = env("P9_PROXY_DB_SOCKET");
    config.user = env("P9_PROXY_DB_USER");
    config.password = env("P9_PROXY_DB_PASSWORD");
    if (!config.host.empty() && !config.socket.empty())
        throw std::invalid_argument("choose either P9_PROXY_DB_HOST or P9_PROXY_DB_SOCKET");
    auto port = env("P9_PROXY_DB_PORT");
    if (!port.empty()) {
        if (config.backend == Backend::MySQL && !config.socket.empty())
            throw std::invalid_argument("choose either P9_PROXY_DB_PORT or P9_PROXY_DB_SOCKET for MySQL");
        auto end = port.data() + port.size();
        auto parsed = std::from_chars(port.data(), end, config.port);
        if (parsed.ec != std::errc() || parsed.ptr != end || !config.port || config.port > 65535)
            throw std::invalid_argument("invalid P9_PROXY_DB_PORT");
    }
    return config;
}

Connection::Connection(const Settings& config, const std::string& root, bool reader)
    : backend(config.backend)
{
    if (backend == Backend::SQLite) {
        auto meta = std::filesystem::path(root) / ".p9-proxy-meta";
        if (std::filesystem::exists(meta / "index.owner"))
            throw std::runtime_error("cache root already paired with a server database");
        auto index = meta / "index.sqlite";
        int mode = reader ? SQLITE_OPEN_READONLY : SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE;
        if (sqlite3_open_v2(index.c_str(), &local, mode, nullptr) != SQLITE_OK) {
            std::string message = sqlite3_errmsg(local);
            sqlite3_close(local);
            throw std::runtime_error(message);
        }
        sqlite3_busy_timeout(local, 5000);
        return;
    }
#ifdef P9_MYSQL
    if (mysql()) driver = open_mysql(config, reader);
#endif
#ifdef P9_POSTGRES
    if (postgres()) driver = open_postgres(config, reader);
#endif
    if (!driver) throw std::runtime_error(std::string("p9-proxy built without ") + name(backend) + " support");
}

Connection::~Connection()
{
    if (local) sqlite3_close(local);
}

int64_t Connection::changes() const
{
    return local ? sqlite3_changes(local) : affected;
}

const char* Connection::random_id() const
{
    if (postgres()) return "CAST((random()-0.5)*1.8e19 AS bigint)";
    if (mysql()) return "CAST((RAND()-0.5)*1.8e19 AS SIGNED)";
    return "random()";
}

// These helpers generate SQL only from compile-time table/column names.
// All data, including paths, scopes and wire records, stays bound.
std::string Connection::insert_once(const std::string& body, const std::string& key) const
{
    if (local) return "INSERT OR IGNORE INTO " + body;
    if (postgres()) return "INSERT INTO " + body + " ON CONFLICT DO NOTHING";
    // Temporary retirement sets select already-typed IDs from the index.
    // Only duplicates are expected here. Keep strict validation on trees,
    // where scope and export_id come directly from the 9P attachment.
    if (body.rfind("retired_", 0) == 0) return "INSERT IGNORE INTO " + body;
    return "INSERT INTO " + body + " ON DUPLICATE KEY UPDATE " + key + "=" + key;
}

std::string Connection::replace(const std::string& table, const std::string& columns,
                                const std::string& values, const std::string& keys) const
{
    std::string body = table + "(" + columns + ") " + values;
    if (local) return "INSERT OR REPLACE INTO " + body;
    if (mysql()) return "REPLACE INTO " + body;
    std::string query = "INSERT INTO " + body + " ON CONFLICT (" + keys + ") DO UPDATE SET ";
    // Each replacement resets defaulted observation fields as well.
    std::string fields = columns;
    if (table == "metadata") fields += ",observation,checked";
    size_t start = 0;
    for (;;) {
        size_t comma = fields.find(',', start);
        auto field = fields.substr(start, comma - start);
        if (start) query += ",";
        query += field + "=excluded." + field;
        if (comma == std::string::npos) break;
        start = comma + 1;
    }
    return query;
}

void sql(const Database& db, const std::string& query)
{
    if (db->local) {
        if (sqlite3_exec(db->local, query.c_str(), nullptr, nullptr, nullptr) != SQLITE_OK)
            throw std::runtime_error(sqlite3_errmsg(db->local));
        return;
    }
    // Only static, unparameterized command lists use this helper.
    size_t start = 0;
    while (start < query.size()) {
        auto end = query.find(';', start);
        auto command = query.substr(start, end - start);
        if (command.find_first_not_of(" \t\r\n") != std::string::npos)
            db->affected = db->driver->run(command, {}).changes;
        if (end == std::string::npos) break;
        start = end + 1;
    }
}

struct Statement::Remote {
    std::string query;
    std::map<std::string, int> names;
    std::vector<size_t> slots;
    std::vector<Value> values;
    Result result;
    size_t row = 0;
    bool executed = false;

    // Cache SQL uses ?1 and :name, sometimes more than once or out of order.
    // Server drivers receive a positional parameter for each occurrence.
    Remote(const std::string& source, bool postgres)
    {
        for (size_t i = 0; i < source.size();) {
            auto c = source[i++];
            if (c == '\'' || c == '"') {
                query += c;
                while (i < source.size()) {
                    query += source[i];
                    if (source[i++] == c) break;
                }
            } else if (c == '?' || c == ':') {
                size_t begin = i;
                while (i < source.size() && (std::isalnum(static_cast<unsigned char>(source[i])) || source[i] == '_')) ++i;
                int n = c == '?' ? std::stoi(source.substr(begin, i-begin)) :
                    names.emplace(source.substr(begin-1, i-begin+1), int(values.size()+1)).first->second;
                if (n <= 0) throw std::logic_error("bad SQL parameter");
                if (values.size() < size_t(n)) values.resize(n);
                slots.push_back(n-1);
                query += postgres ? "$" + std::to_string(slots.size()) : "?";
            } else query += c;
        }
    }
};

Statement::Statement(const Database& db, const std::string& query) : db_(*db)
{
    if (db_.local) check(sqlite3_prepare_v2(db_.local, query.c_str(), -1, &stmt_, nullptr));
    else remote_ = std::make_unique<Remote>(query, db_.postgres());
}

Statement::~Statement() { if (stmt_) sqlite3_finalize(stmt_); }

void Statement::check(int rc) const
{
    if (rc != SQLITE_OK) throw std::runtime_error(sqlite3_errmsg(db_.local));
}

int Statement::index(const char* name) const
{
    if (stmt_) return sqlite3_bind_parameter_index(stmt_, name);
    auto found = remote_->names.find(name);
    return found == remote_->names.end() ? 0 : found->second;
}

void Statement::bind(int n, int64_t value)
{
    if (stmt_) check(sqlite3_bind_int64(stmt_, n, value));
    else remote_->values.at(n-1) = value;
}

void Statement::bind(int n, const std::string& value)
{
    if (stmt_) check(sqlite3_bind_text(stmt_, n, value.data(), value.size(), SQLITE_TRANSIENT));
    else remote_->values.at(n-1) = value;
}

void Statement::blob(int n, const unsigned char* data, size_t size)
{
    if (!stmt_) remote_->values.at(n-1) = size ? std::string(reinterpret_cast<const char*>(data), size) : std::string();
    else if (size) check(sqlite3_bind_blob64(stmt_, n, data, size, SQLITE_TRANSIENT));
    else check(sqlite3_bind_zeroblob(stmt_, n, 0));
}

void Statement::reset()
{
    if (stmt_) check(sqlite3_reset(stmt_));
    else {
        remote_->executed = false;
        remote_->row = 0;
        remote_->result = {};
    }
}

bool Statement::step()
{
    if (stmt_) {
        int rc = sqlite3_step(stmt_);
        if (rc == SQLITE_ROW) return true;
        if (rc != SQLITE_DONE) check(rc);
        return false;
    }
    auto& r = *remote_;
    if (!r.executed) {
        std::vector<Value> params;
        params.reserve(r.slots.size());
        for (auto slot : r.slots) params.push_back(r.values[slot]);
        r.result = db_.driver->run(r.query, params);
        db_.affected = r.result.changes;
        r.executed = true;
    }
    if (r.row == r.result.rows.size()) return false;
    ++r.row;
    return true;
}

std::optional<int64_t> Statement::optional_number(int i) const
{
    if (stmt_) {
        if (sqlite3_column_type(stmt_, i) == SQLITE_NULL) return {};
        return sqlite3_column_int64(stmt_, i);
    }
    const auto& value = remote_->result.rows.at(remote_->row-1).at(i);
    if (std::holds_alternative<std::monostate>(value)) return {};
    return std::get<int64_t>(value);
}

int64_t Statement::number(int i) const { return optional_number(i).value_or(0); }

std::string Statement::text(int i) const
{
    if (!stmt_) {
        const auto& value = remote_->result.rows.at(remote_->row-1).at(i);
        if (std::holds_alternative<std::monostate>(value)) return {};
        return std::get<std::string>(value);
    }
    auto data = reinterpret_cast<const char*>(sqlite3_column_text(stmt_, i));
    return data ? std::string(data, sqlite3_column_bytes(stmt_, i)) : std::string();
}

std::vector<unsigned char> Statement::bytes(int i) const
{
    if (!stmt_) {
        const auto& s = std::get<std::string>(remote_->result.rows.at(remote_->row-1).at(i));
        return {s.begin(), s.end()};
    }
    auto size = sqlite3_column_bytes(stmt_, i);
    auto data = static_cast<const unsigned char*>(sqlite3_column_blob(stmt_, i));
    return size ? std::vector<unsigned char>(data, data+size) : std::vector<unsigned char>();
}

Transaction::Transaction(const Database& db, bool write) : db_(db)
{
    sql(db, write && db->local ? "BEGIN IMMEDIATE" : "BEGIN");
}

Transaction::~Transaction()
{
    if (!committed_) {
        try { sql(db_, "ROLLBACK"); } catch (...) {}
    }
}

void Transaction::commit()
{
    sql(db_, "COMMIT");
    committed_ = true;
}

} // namespace p9proxy::db
