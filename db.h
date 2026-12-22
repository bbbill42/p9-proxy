#ifndef P9_PROXY_DB_H
#define P9_PROXY_DB_H

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <variant>
#include <vector>

struct sqlite3;
struct sqlite3_stmt;

namespace p9proxy::db {

enum class Backend { SQLite, MySQL, Postgres };

struct Settings {
    Backend backend = Backend::SQLite;
    std::string host, name, user, password, socket;
    unsigned port = 0;
};

using Value = std::variant<std::monostate, int64_t, std::string>;
struct Result {
    std::vector<std::vector<Value>> rows;
    int64_t changes = 0;
};

// Server drivers buffer results so a cache operation may issue another
// statement while traversing an earlier result on the same connection.
class Driver {
public:
    virtual ~Driver() = default;
    virtual Result run(const std::string& sql, const std::vector<Value>& params) = 0;
};

std::unique_ptr<Driver> open_mysql(const Settings& settings, bool reader);
std::unique_ptr<Driver> open_postgres(const Settings& settings, bool reader);

const char* name(Backend backend);
Settings settings(const std::string& backend);

struct Connection {
    Backend backend;
    sqlite3* local = nullptr;
    std::unique_ptr<Driver> driver;
    int64_t affected = 0;

    Connection(const Settings& config, const std::string& root, bool reader);
    ~Connection();
    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;
    bool mysql() const { return backend == Backend::MySQL; }
    bool postgres() const { return backend == Backend::Postgres; }
    const char* random_id() const;
    const char* greatest() const { return local ? "max" : "greatest"; }
    std::string insert_once(const std::string& body, const std::string& key) const;
    std::string replace(const std::string& table, const std::string& columns,
                        const std::string& values, const std::string& keys) const;
    int64_t changes() const;
};

using Database = std::unique_ptr<Connection>;
void sql(const Database& db, const std::string& query);
void initialize(const Database& db, const std::string& root);
void verify_reader(const Database& writer, const Database& reader);

class Statement {
public:
    Statement(const Database& db, const std::string& query);
    ~Statement();
    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;
    void bind(int n, int64_t value);
    void bind(int n, const std::string& value);
    void blob(int n, const unsigned char* data, size_t size);
    template<typename T> void bind_if_present(const char* name, const T& value)
    {
        int n = index(name);
        if (n) bind(n, value);
    }
    void reset();
    bool step();
    int64_t number(int i) const;
    std::optional<int64_t> optional_number(int i) const;
    std::string text(int i) const;
    std::vector<unsigned char> bytes(int i) const;
private:
    int index(const char* name) const;
    void check(int rc) const;
    struct Remote;
    Connection& db_;
    sqlite3_stmt* stmt_ = nullptr;
    std::unique_ptr<Remote> remote_;
};

class Transaction {
public:
    explicit Transaction(const Database& db, bool write = true);
    Transaction(const Transaction&) = delete;
    ~Transaction();
    void commit();
private:
    const Database& db_;
    bool committed_ = false;
};

} // namespace p9proxy::db
#endif
