#include "db.h"

#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <climits>
#include <cstring>
#include <libpq-fe.h>
#include <poll.h>
#include <stdexcept>

namespace p9proxy::db {
namespace {

// Built-in type OIDs are part of the PostgreSQL wire protocol. Server
// catalog headers aren't installed with the libpq client library.
constexpr Oid boolean = 16, bytea = 17, int8 = 20, int2 = 21, int4 = 23, numeric = 1700;
using Connection = std::unique_ptr<PGconn, decltype(&PQfinish)>;
using Reply = std::unique_ptr<PGresult, decltype(&PQclear)>;

int64_t integer(const unsigned char* data, int size)
{
    // Network byte order. Extend the sign before consuming the high byte.
    if (size < 1 || size > 8) throw std::runtime_error("invalid PostgreSQL integer");
    int64_t n = (*data & 0x80) ? -1 : 0;
    for (int i = 0; i < size; ++i) n = n * 256 + data[i];
    return n;
}

int64_t integral_numeric(const unsigned char* data, int size)
{
    // SUM(bigint) returns numeric. Its binary form has a four-word header
    // followed by base-10000 digits. Trailing zero groups can be omitted.
    if (size < 8) throw std::runtime_error("short PostgreSQL numeric");
    auto word = [&](int i) { return data[2*i] * 256 + data[2*i+1]; };
    const int count = word(0), weight = int(integer(data + 2, 2)), sign = word(2);
    if (size != 8 + 2 * count || (sign != 0 && sign != 0x4000) ||
        weight >= 5 || count > weight + 1)
        throw std::runtime_error("non-integral or out-of-range PostgreSQL numeric");
    const uint64_t limit = uint64_t(INT64_MAX) + (sign != 0);
    uint64_t value = 0;
    for (int i = 0; i <= weight; ++i) {
        unsigned digit = i < count ? word(4 + i) : 0;
        if (digit >= 10000 || value > (limit - digit) / 10000)
            throw std::runtime_error("PostgreSQL numeric exceeds int64");
        value = value * 10000 + digit;
    }
    if (value > uint64_t(INT64_MAX)) return INT64_MIN;
    return sign ? -int64_t(value) : int64_t(value);
}

Value field(PGresult* reply, int row, int col)
{
    if (PQgetisnull(reply, row, col)) return {};
    const char* value = PQgetvalue(reply, row, col);
    const auto* data = reinterpret_cast<const unsigned char*>(value);
    int size = PQgetlength(reply, row, col);
    switch (PQftype(reply, col)) {
    case boolean: return int64_t(*data != 0);
    case int2: case int4: case int8: return integer(data, size);
    case numeric: return integral_numeric(data, size);
    default: return std::string(value, size);
    }
}

class Postgres final : public Driver {
public:
    Postgres(const Settings& settings, bool reader)
    {
        const auto& host = settings.socket.empty() ? settings.host : settings.socket;
        auto port = settings.port ? std::to_string(settings.port) : std::string();
        const char* keys[] = {"host", "port", "dbname", "user", "password",
                              "application_name", "connect_timeout", nullptr};
        const char* values[] = {host.c_str(), port.c_str(), settings.name.c_str(), settings.user.c_str(),
                                settings.password.c_str(), "p9-proxy", "5", nullptr};
        // Leave empty fields to libpq. Never parse a database name as a
        // connection string or put credentials in SQL or diagnostics.
        conn_.reset(PQconnectdbParams(keys, values, 0));
        if (!conn_ || PQstatus(conn_.get()) != CONNECTION_OK)
            throw std::runtime_error("PostgreSQL cache connection failed");
        if (PQsetnonblocking(conn_.get(), 1))
            throw std::runtime_error("cannot configure PostgreSQL cache connection");
        PQsetNoticeProcessor(conn_.get(), [](void*, const char*) {}, nullptr);
        run("SET search_path = public", {});
        run("SET lock_timeout = '5s'", {});
        run("SET statement_timeout = '30s'", {});
        run("SET default_transaction_isolation = 'repeatable read'", {});
        if (reader) {
            run("SET default_transaction_read_only = on", {});
        } else {
            // Session locks are database-local. Losing this connection also
            // loses ownership, so never reset or reconnect it automatically.
            constexpr int64_t cache_lock = 0x70392d70726f7879LL; // p9-proxy
            auto lock = run("SELECT pg_catalog.pg_try_advisory_lock($1)", {cache_lock});
            if (!std::get<int64_t>(lock.rows.at(0).at(0)))
                throw std::runtime_error("PostgreSQL cache database is already in use");
        }
    }

    Result run(const std::string& sql, const std::vector<Value>& params) override
    {
        if (params.size() > 65535) throw std::runtime_error("too many PostgreSQL parameters");
        std::vector<Oid> types(params.size());
        std::vector<const char*> values(params.size());
        std::vector<int> lengths(params.size()), formats(params.size(), 1);
        std::vector<std::array<char, 8>> numbers(params.size());
        for (size_t i = 0; i < params.size(); ++i) {
            if (auto n = std::get_if<int64_t>(&params[i])) {
                types[i] = int8;
                auto& bytes = numbers[i];
                for (unsigned j = 0; j < 8; ++j) bytes[7-j] = char(uint64_t(*n) >> (8*j));
                values[i] = bytes.data();
                lengths[i] = 8;
            } else if (auto s = std::get_if<std::string>(&params[i])) {
                if (s->size() > INT_MAX) throw std::runtime_error("PostgreSQL cache value too large");
                types[i] = bytea;
                values[i] = s->data();
                lengths[i] = int(s->size());
            } // A null pointer binds SQL NULL, with type inferred from context.
        }
        if (!conn_ || !PQsendQueryParams(conn_.get(), sql.c_str(), int(params.size()), types.data(),
                                         values.data(), lengths.data(), formats.data(), 1))
            disconnect();
        auto reply = receive();
        auto status = PQresultStatus(reply.get());
        if (status != PGRES_TUPLES_OK && status != PGRES_COMMAND_OK) {
            // Server errors can include the failed row, including raw paths.
            auto code = PQresultErrorField(reply.get(), PG_DIAG_SQLSTATE);
            throw std::runtime_error(std::string("PostgreSQL cache query failed, SQLSTATE ") +
                                     (code ? code : "unknown"));
        }
        Result result;
        const char* changed = PQcmdTuples(reply.get());
        if (*changed && std::from_chars(changed, changed + std::strlen(changed), result.changes).ec != std::errc{})
            throw std::runtime_error("invalid PostgreSQL row count");
        int rows = PQntuples(reply.get()), cols = PQnfields(reply.get());
        result.rows.reserve(rows);
        for (int i = 0; i < rows; ++i) {
            auto& row = result.rows.emplace_back();
            row.reserve(cols);
            for (int j = 0; j < cols; ++j) row.push_back(field(reply.get(), i, j));
        }
        return result;
    }

private:
    [[noreturn]] void disconnect(const char* error = "PostgreSQL cache connection lost")
    {
        conn_.reset();
        throw std::runtime_error(error);
    }

    Reply receive()
    {
        // The server's statement_timeout cannot fire on a stalled transport.
        // Bound the entire exchange, including output backpressure. Abandon
        // an incomplete exchange rather than reusing an uncertain session.
        using namespace std::chrono;
        auto deadline = steady_clock::now() + seconds(35);
        auto* db = conn_.get();
        Reply reply(nullptr, PQclear);
        for (;;) {
            int pending = PQflush(db);
            if (pending < 0 || PQstatus(db) != CONNECTION_OK) disconnect();
            if (!pending && !PQisBusy(db)) {
                // One extended-query statement. Drain through ReadyForQuery
                // even on SQL failure so the caller can issue ROLLBACK.
                Reply next(PQgetResult(db), PQclear);
                if (!next && reply) return reply;
                if (!next || reply) disconnect();
                reply = std::move(next);
                continue;
            }
            auto wait = ceil<milliseconds>(deadline - steady_clock::now()).count();
            pollfd fd{PQsocket(db), short(POLLIN | (pending ? POLLOUT : 0)), 0};
            if (fd.fd < 0) disconnect();
            int ready = wait > 0 ? poll(&fd, 1, int(wait)) : 0;
            if (ready < 0 && errno == EINTR) continue;
            if (!ready) disconnect("PostgreSQL cache request timed out");
            if (ready < 0 || (fd.revents & (POLLERR | POLLHUP | POLLNVAL)) ||
                ((fd.revents & POLLIN) && !PQconsumeInput(db))) disconnect();
        }
    }

    Connection conn_{nullptr, PQfinish};
};

} // namespace

std::unique_ptr<Driver> open_postgres(const Settings& settings, bool reader)
{
    return std::make_unique<Postgres>(settings, reader);
}

} // namespace p9proxy::db
