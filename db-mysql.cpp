#include "db.h"

#include <charconv>
#include <limits>
#include <mysql.h>
#include <stdexcept>
#include <type_traits>

namespace p9proxy::db {
namespace {

// MySQL uses bool and MariaDB uses my_bool for these indicators.
using Flag = std::remove_pointer_t<decltype(MYSQL_BIND::is_null)>;
using Statement = std::unique_ptr<MYSQL_STMT, decltype(&mysql_stmt_close)>;
using Metadata = std::unique_ptr<MYSQL_RES, decltype(&mysql_free_result)>;

void init_thread()
{
    // Cache threads share each handle under the cache's connection mutex.
    // Connector thread state belongs to each caller independently.
    static const int status = mysql_library_init(0, nullptr, nullptr);
    if (status) throw std::runtime_error("MySQL library initialization failed");
    struct Thread {
        Thread()
        {
            if (mysql_thread_init()) throw std::runtime_error("MySQL thread initialization failed");
        }
        ~Thread() { mysql_thread_end(); }
    };
    thread_local Thread thread;
}

[[noreturn]] void fail(const char* operation, unsigned code)
{
    // Server error messages may quote connection settings or bound values.
    throw std::runtime_error(std::string("MySQL ") + operation + " failed (error " +
                             std::to_string(code) + ")");
}

Value value(const MYSQL_FIELD& field, const char* data, unsigned long size)
{
    if (!data) return std::monostate{};
    // SUM over BIGINT produces DECIMAL. Parse it exactly, without a
    // conversion through double that could round offsets or generations.
    if (!IS_NUM(field.type)) return std::string(data, size);
    int64_t number;
    auto parsed = std::from_chars(data, data + size, number);
    if (parsed.ec != std::errc{} || parsed.ptr != data + size)
        throw std::runtime_error("MySQL result is not a signed 64-bit integer");
    return number;
}

struct Column {
    char bytes[64];
    unsigned long size;
    Flag is_null, error;
};

Result read_rows(MYSQL_STMT* stmt)
{
    Result result;
    const unsigned count = mysql_stmt_field_count(stmt);
    if (!count) {
        result.changes = mysql_stmt_affected_rows(stmt);
        return result;
    }
    Metadata meta(mysql_stmt_result_metadata(stmt), mysql_free_result);
    if (!meta) fail("result metadata", mysql_stmt_errno(stmt));
    auto fields = mysql_fetch_fields(meta.get());
    std::vector<Column> columns(count);
    std::vector<MYSQL_BIND> binds(count);
    for (unsigned i = 0; i < count; ++i) {
        auto& b = binds[i];
        auto& c = columns[i];
        b.buffer_type = MYSQL_TYPE_BLOB;
        b.buffer = c.bytes;
        b.buffer_length = sizeof(c.bytes);
        b.length = &c.size;
        b.is_null = &c.is_null;
        b.error = &c.error;
    }
    if (mysql_stmt_bind_result(stmt, binds.data())) fail("result binding", mysql_stmt_errno(stmt));
    for (;;) {
        int status = mysql_stmt_fetch(stmt);
        if (status == MYSQL_NO_DATA) return result;
        if (status && status != MYSQL_DATA_TRUNCATED) fail("fetch", mysql_stmt_errno(stmt));
        auto& row = result.rows.emplace_back();
        row.reserve(count);
        for (unsigned i = 0; i < count; ++i) {
            auto& c = columns[i];
            if (c.is_null) {
                row.emplace_back(std::monostate{});
            } else if (c.size <= sizeof(c.bytes) && !c.error) {
                row.push_back(value(fields[i], c.bytes, c.size));
            } else {
                // Fetch the full binary column directly into its final
                // buffer. A declared LONGBLOB size can be several GiB.
                std::string bytes(c.size, '\0');
                auto b = binds[i];
                b.buffer = bytes.data();
                b.buffer_length = c.size;
                c.error = false;
                if (mysql_stmt_fetch_column(stmt, &b, i, 0) || c.error || c.size != bytes.size())
                    fail("fetch column", mysql_stmt_errno(stmt));
                if (IS_NUM(fields[i].type)) row.push_back(value(fields[i], bytes.data(), c.size));
                else row.emplace_back(std::move(bytes));
            }
        }
    }
}

class MySQL final : public Driver {
public:
    MySQL(const Settings& settings, bool reader) : handle_(mysql_init(nullptr), mysql_close)
    {
        auto* db = handle_.get();
        if (!db) throw std::runtime_error("MySQL connection initialization failed");
        const unsigned connect_timeout = 5, io_timeout = 10, local_infile = 0;
        if (mysql_options(db, MYSQL_OPT_CONNECT_TIMEOUT, &connect_timeout) ||
            mysql_options(db, MYSQL_OPT_READ_TIMEOUT, &io_timeout) ||
            mysql_options(db, MYSQL_OPT_WRITE_TIMEOUT, &io_timeout) ||
            mysql_options(db, MYSQL_OPT_LOCAL_INFILE, &local_infile))
            fail("connection configuration", mysql_errno(db));
        // Never silently lose a transaction or the session's writer lock.
        // Newer libmysqlclient has removed this option and defaults to off.
#if defined(MARIADB_VERSION_ID) || MYSQL_VERSION_ID < 80300
        const Flag reconnect = false;
        if (mysql_options(db, MYSQL_OPT_RECONNECT, &reconnect)) fail("reconnect setting", mysql_errno(db));
#endif
        if (settings.port && settings.socket.empty()) {
            unsigned protocol = MYSQL_PROTOCOL_TCP;
            if (mysql_options(db, MYSQL_OPT_PROTOCOL, &protocol)) fail("protocol selection", mysql_errno(db));
        }
        const char* socket = settings.socket.empty() ? nullptr : settings.socket.c_str();
        if (!mysql_real_connect(db, socket ? "localhost" : settings.host.c_str(), settings.user.c_str(),
                                settings.password.c_str(), settings.name.c_str(), settings.port, socket,
                                CLIENT_FOUND_ROWS))
            fail("connect", mysql_errno(db));
        direct("SET SESSION autocommit=1, completion_type=0");
        direct("SET NAMES binary");
        direct("SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ");
        direct("SET SESSION innodb_lock_wait_timeout=3, lock_wait_timeout=3, "
               "sql_mode='ANSI_QUOTES,STRICT_ALL_TABLES,NO_ENGINE_SUBSTITUTION'");
        if (reader) {
            direct("SET SESSION TRANSACTION READ ONLY");
        } else {
            // GET_LOCK names are limited to 64 characters and live until
            // the session closes, including across commits and rollbacks.
            auto lock = direct("SELECT GET_LOCK(SHA2(CONCAT('p9-proxy:', DATABASE()), 256), 0)");
            if (lock.rows.size() != 1 || lock.rows[0].at(0) != Value{int64_t{1}})
                throw std::runtime_error("MySQL cache database writer lock unavailable");
        }
    }

    Result run(const std::string& sql, const std::vector<Value>& params) override
    {
        init_thread();
        if (params.empty()) return direct(sql);
        Statement stmt(mysql_stmt_init(handle_.get()), mysql_stmt_close);
        if (!stmt) fail("statement initialization", mysql_errno(handle_.get()));
        if (mysql_stmt_prepare(stmt.get(), sql.data(), sql.size())) fail("prepare", mysql_stmt_errno(stmt.get()));
        if (mysql_stmt_param_count(stmt.get()) != params.size())
            throw std::runtime_error("MySQL parameter count mismatch");
        std::vector<MYSQL_BIND> binds(params.size());
        for (size_t i = 0; i < params.size(); ++i) {
            auto& b = binds[i];
            if (auto n = std::get_if<int64_t>(&params[i])) {
                b.buffer_type = MYSQL_TYPE_LONGLONG;
                b.buffer = const_cast<int64_t*>(n);
            } else if (auto s = std::get_if<std::string>(&params[i])) {
                if (s->size() > std::numeric_limits<unsigned long>::max())
                    throw std::runtime_error("MySQL binary parameter too large");
                b.buffer_type = MYSQL_TYPE_BLOB;
                b.buffer = const_cast<char*>(s->data());
                b.buffer_length = s->size();
                b.length = &b.buffer_length;
            } else {
                b.buffer_type = MYSQL_TYPE_NULL;
            }
        }
#if !defined(MARIADB_VERSION_ID) && MYSQL_VERSION_ID >= 80400
        if (mysql_stmt_bind_named_param(stmt.get(), binds.data(), binds.size(), nullptr))
#else
        if (mysql_stmt_bind_param(stmt.get(), binds.data()))
#endif
            fail("parameter binding", mysql_stmt_errno(stmt.get()));
        if (mysql_stmt_execute(stmt.get())) fail("execute", mysql_stmt_errno(stmt.get()));
        return read_rows(stmt.get());
    }

private:
    // No parameters. This also handles transaction and session commands
    // outside the subset of SQL that all servers support in PREPARE.
    Result direct(const std::string& sql)
    {
        auto* db = handle_.get();
        if (mysql_real_query(db, sql.data(), sql.size())) fail("query", mysql_errno(db));
        Result result;
        const unsigned count = mysql_field_count(db);
        if (!count) {
            result.changes = mysql_affected_rows(db);
            return result;
        }
        Metadata rows(mysql_use_result(db), mysql_free_result);
        if (!rows) fail("result", mysql_errno(db));
        auto fields = mysql_fetch_fields(rows.get());
        while (auto data = mysql_fetch_row(rows.get())) {
            auto lengths = mysql_fetch_lengths(rows.get());
            auto& row = result.rows.emplace_back();
            row.reserve(count);
            for (unsigned i = 0; i < count; ++i) row.push_back(value(fields[i], data[i], lengths[i]));
        }
        if (mysql_errno(db)) fail("fetch", mysql_errno(db));
        return result;
    }

    std::unique_ptr<MYSQL, decltype(&mysql_close)> handle_;
};

} // namespace

std::unique_ptr<Driver> open_mysql(const Settings& settings, bool reader)
{
    init_thread();
    return std::make_unique<MySQL>(settings, reader);
}

} // namespace p9proxy::db
