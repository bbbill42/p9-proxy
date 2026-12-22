#include "db.h"
#include "fd.h"

#include <array>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <openssl/rand.h>
#include <stdexcept>
#include <unistd.h>

namespace p9proxy::db {
namespace {

void initialize_sqlite(const Database& db)
{
    sql(db, "PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;"
        "CREATE TABLE IF NOT EXISTS state(epoch INTEGER NOT NULL);"
        "INSERT INTO state SELECT 1 WHERE NOT EXISTS(SELECT 1 FROM state);"
        "CREATE TABLE IF NOT EXISTS last_invalidation(epoch INTEGER NOT NULL);"
        "INSERT INTO last_invalidation SELECT epoch FROM state "
        "WHERE NOT EXISTS(SELECT 1 FROM last_invalidation);"
        "CREATE TABLE IF NOT EXISTS trees(id INTEGER PRIMARY KEY, scope TEXT UNIQUE,export_id TEXT NOT NULL);"
        "CREATE INDEX IF NOT EXISTS tree_exports ON trees(export_id);"
        "CREATE TABLE IF NOT EXISTS files(id INTEGER PRIMARY KEY,tree INTEGER,path TEXT,"
        "qpath INTEGER,version INTEGER,type INTEGER,mode INTEGER,mtime INTEGER,size INTEGER,"
        "validated INTEGER,changed INTEGER,dev INTEGER DEFAULT 0,ino INTEGER DEFAULT 0,"
        "ctime INTEGER DEFAULT 0,ns INTEGER DEFAULT 0,generation INTEGER,UNIQUE(tree,path));"
        "CREATE INDEX IF NOT EXISTS objects ON files(qpath);"
        "CREATE TABLE IF NOT EXISTS ranges(file INTEGER REFERENCES files(id) ON DELETE CASCADE,"
        "start INTEGER,end INTEGER,PRIMARY KEY(file,start));"
        "CREATE TABLE IF NOT EXISTS block_hashes(file INTEGER REFERENCES files(id) ON DELETE CASCADE,"
        "start INTEGER,end INTEGER,sha256 BLOB NOT NULL,PRIMARY KEY(file,start)) WITHOUT ROWID;");
    Transaction tx(db);
    sql(db, "CREATE TABLE IF NOT EXISTS metadata("
            "scope TEXT,export_id TEXT,path TEXT,parent TEXT,kind INTEGER,qpath INTEGER,"
            "version INTEGER,type INTEGER,observed INTEGER,modified INTEGER,writer INTEGER,"
            "eof_count INTEGER,listed INTEGER,wire BLOB NOT NULL,mode INTEGER,mtime INTEGER,size INTEGER,"
            "observation INTEGER DEFAULT (random()),opened INTEGER NOT NULL DEFAULT 0,"
            "checked INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(scope,path,kind));"
            "CREATE INDEX IF NOT EXISTS metadata_children ON metadata(scope,parent,kind);"
            "CREATE INDEX IF NOT EXISTS metadata_aliases ON metadata(export_id,qpath);"
            "CREATE INDEX IF NOT EXISTS metadata_paths ON metadata(path,export_id);"
            "CREATE TABLE IF NOT EXISTS walk_proofs(scope TEXT,export_id TEXT,path TEXT,"
            "parent_qpath INTEGER,parent_version INTEGER,qpath INTEGER,version INTEGER,"
            "type INTEGER,observed INTEGER,PRIMARY KEY(scope,path));"
            "CREATE INDEX IF NOT EXISTS walk_aliases ON walk_proofs(export_id,qpath);"
            "CREATE INDEX IF NOT EXISTS walk_proofs_paths ON walk_proofs(path,export_id);"
            "CREATE INDEX IF NOT EXISTS walk_parents ON walk_proofs(export_id,parent_qpath);"
            "CREATE TABLE IF NOT EXISTS pending_writes(id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "export_id TEXT NOT NULL,qpath INTEGER NOT NULL,path TEXT NOT NULL);"
            "CREATE TEMP TABLE retired_files(id INTEGER PRIMARY KEY);"
            "CREATE TEMP TABLE retired_qids(export_id TEXT,qpath INTEGER,PRIMARY KEY(export_id,qpath));");
    {
        Statement column(db, "SELECT 1 FROM pragma_table_info('files') WHERE name='staged'");
        if (!column.step()) sql(db, "ALTER TABLE files ADD COLUMN staged INTEGER NOT NULL DEFAULT 0");
    }
    {
        Statement column(db, "SELECT 1 FROM pragma_table_info('files') WHERE name='part_writer'");
        if (!column.step()) sql(db, "ALTER TABLE files ADD COLUMN part_writer INTEGER");
    }
    {
        Statement column(db, "SELECT 1 FROM pragma_table_info('files') WHERE name='check_blocks'");
        if (!column.step()) sql(db, "ALTER TABLE files ADD COLUMN check_blocks INTEGER NOT NULL DEFAULT 0");
    }
    {
        Statement column(db, "SELECT 1 FROM pragma_table_info('files') WHERE name='imported'");
        if (!column.step()) sql(db, "ALTER TABLE files ADD COLUMN imported INTEGER NOT NULL DEFAULT 0");
    }
    {
        Statement column(db, "SELECT 1 FROM pragma_table_info('metadata') WHERE name='opened'");
        if (!column.step()) sql(db, "ALTER TABLE metadata ADD COLUMN opened INTEGER NOT NULL DEFAULT 0");
    }
    {
        Statement column(db, "SELECT 1 FROM pragma_table_info('metadata') WHERE name='checked'");
        if (!column.step()) sql(db, "ALTER TABLE metadata ADD COLUMN checked INTEGER NOT NULL DEFAULT 0");
    }
    tx.commit();
}

// Both servers compare byte strings. A scope contains embedded NULs, and
// neither 9P names nor directory payloads are necessarily valid UTF-8.
void create_server_tables(const Database& db)
{
    const bool mysql = db->mysql();
    const std::string id = mysql ? "BIGINT AUTO_INCREMENT PRIMARY KEY" : "BIGSERIAL PRIMARY KEY";
    const std::string scope = mysql ? "VARBINARY(768)" : "BYTEA";
    const std::string path = mysql ? "VARBINARY(1792)" : "BYTEA";
    const std::string blob = mysql ? "LONGBLOB" : "BYTEA";
    const std::string engine = mysql ? " ENGINE=InnoDB" : "";
    auto table = [&](const std::string& body) { sql(db, "CREATE TABLE " + body + engine); };
    table("state(epoch BIGINT NOT NULL)");
    table("last_invalidation(epoch BIGINT NOT NULL)");
    sql(db, "INSERT INTO state VALUES(1);INSERT INTO last_invalidation VALUES(1)");
    table("trees(id " + id + ",scope " + scope + " UNIQUE NOT NULL,export_id " + scope + " NOT NULL)");
    table("files(id " + id + ",tree BIGINT NOT NULL,path " + path + " NOT NULL,"
          "qpath BIGINT,version BIGINT,type BIGINT,mode BIGINT,mtime BIGINT,size BIGINT,"
          "validated BIGINT,changed BIGINT,dev BIGINT DEFAULT 0,ino BIGINT DEFAULT 0,"
          "ctime BIGINT DEFAULT 0,ns BIGINT DEFAULT 0,generation BIGINT,staged BIGINT NOT NULL DEFAULT 0,"
          "part_writer BIGINT,check_blocks BIGINT NOT NULL DEFAULT 0,imported BIGINT NOT NULL DEFAULT 0,"
          "UNIQUE(tree,path))");
    table("ranges(file BIGINT,start BIGINT,\"end\" BIGINT,PRIMARY KEY(file,start),"
          "FOREIGN KEY(file) REFERENCES files(id) ON DELETE CASCADE)");
    table("block_hashes(file BIGINT,start BIGINT,\"end\" BIGINT,sha256 " + blob + " NOT NULL,"
          "PRIMARY KEY(file,start),FOREIGN KEY(file) REFERENCES files(id) ON DELETE CASCADE)");
    table("metadata(rowid " + id + ",scope " + scope + " NOT NULL,export_id " + scope + " NOT NULL,"
          "path " + path + " NOT NULL,parent " + path + " NOT NULL,kind BIGINT NOT NULL,qpath BIGINT,"
          "version BIGINT,type BIGINT,observed BIGINT,modified BIGINT,writer BIGINT,eof_count BIGINT,"
          "listed BIGINT,wire " + blob + " NOT NULL,mode BIGINT,mtime BIGINT,size BIGINT,"
          "observation BIGINT NOT NULL DEFAULT (" + db->random_id() + "),opened BIGINT NOT NULL DEFAULT 0,"
          "checked BIGINT NOT NULL DEFAULT 0,UNIQUE(scope,path,kind))");
    table("walk_proofs(rowid " + id + ",scope " + scope + " NOT NULL,export_id " + scope + " NOT NULL,"
          "path " + path + " NOT NULL,parent_qpath BIGINT,parent_version BIGINT,qpath BIGINT,version BIGINT,"
          "type BIGINT,observed BIGINT,UNIQUE(scope,path))");
    table("pending_writes(id " + id + ",export_id " + scope + " NOT NULL,qpath BIGINT NOT NULL,path " + path + " NOT NULL)");
    sql(db, "CREATE INDEX tree_exports ON trees(export_id);"
            "CREATE INDEX objects ON files(qpath);"
            "CREATE INDEX metadata_children ON metadata(scope,parent,kind);"
            "CREATE INDEX metadata_aliases ON metadata(export_id,qpath);"
            "CREATE INDEX metadata_paths ON metadata(path,export_id);"
            "CREATE INDEX walk_aliases ON walk_proofs(export_id,qpath);"
            "CREATE INDEX walk_proofs_paths ON walk_proofs(path,export_id);"
            "CREATE INDEX walk_parents ON walk_proofs(export_id,parent_qpath)");
    table("p9_cache_identity(schema_version BIGINT PRIMARY KEY,token " + scope + " NOT NULL)");
}

std::string new_identity(Backend backend)
{
    std::array<unsigned char, 16> bytes{};
    if (RAND_bytes(bytes.data(), bytes.size()) != 1) throw std::runtime_error("cannot create cache identity");
    std::string token = name(backend);
    token += '-';
    constexpr char hex[] = "0123456789abcdef";
    for (auto byte : bytes) {
        token += hex[byte >> 4];
        token += hex[byte & 15];
    }
    return token;
}

void initialize_server(const Database& db, const std::filesystem::path& meta)
{
    // A remote index describes inode identities and unresolved writes for
    // exactly one mirror. Never silently adopt an old root or another DB.
    auto marker = meta / "index.owner";
    if (std::filesystem::exists(meta / "index.sqlite"))
        throw std::runtime_error("cache root already uses SQLite, choose a new root for a server database");
    if (std::filesystem::exists(marker)) {
        std::ifstream input(marker);
        std::string token;
        std::getline(input, token);
        Statement identity(db, "SELECT schema_version,token FROM p9_cache_identity");
        if (token.empty() || !identity.step() || identity.number(0) != 1 || identity.text(1) != token || identity.step())
            throw std::runtime_error("cache root and database identity or schema version do not match");
    } else {
        Statement occupied(db, db->mysql() ?
            "SELECT 1 FROM information_schema.tables WHERE table_schema=database() LIMIT 1" :
            "SELECT 1 FROM information_schema.tables WHERE table_schema=current_schema() LIMIT 1");
        if (occupied.step()) throw std::runtime_error("select an empty dedicated database for this cache root");
        const auto token = new_identity(db->backend);
        // MySQL DDL commits implicitly. If provisioning is interrupted, a
        // nonempty database without its matching marker fails closed.
        create_server_tables(db);
        Statement create(db, "INSERT INTO p9_cache_identity VALUES(1,?1)");
        create.bind(1, token);
        create.step();
        UniqueFd fd(open(marker.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600));
        UniqueFd parent(open(meta.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
        if (fd.get() < 0 || parent.get() < 0 || write(fd.get(), token.data(), token.size()) != ssize_t(token.size()) ||
            fsync(fd.get()) || fsync(parent.get()))
            throw std::runtime_error("cannot persist cache database identity");
    }
    const std::string scope = db->mysql() ? "VARBINARY(768)" : "BYTEA";
    const std::string engine = db->mysql() ? " ENGINE=InnoDB" : "";
    sql(db, "CREATE TEMPORARY TABLE retired_files(id BIGINT PRIMARY KEY)" + engine);
    sql(db, "CREATE TEMPORARY TABLE retired_qids(export_id " + scope + ",qpath BIGINT,PRIMARY KEY(export_id,qpath))" + engine);
    if (db->mysql()) sql(db, "CREATE TEMPORARY TABLE alias_files(id BIGINT PRIMARY KEY) ENGINE=InnoDB");
}

} // namespace

void initialize(const Database& db, const std::string& root)
{
    if (db->local) initialize_sqlite(db);
    else initialize_server(db, std::filesystem::path(root) / ".p9-proxy-meta");
}

// Both sessions must see the same mirror and a writable primary. A replica
// could continue serving a generation which the writer has already retired.
void verify_reader(const Database& writer, const Database& reader)
{
    Statement owner(writer, writer->mysql() ?
        "SELECT token,CONNECTION_ID() FROM p9_cache_identity" :
        "SELECT token,pg_backend_pid() FROM p9_cache_identity");
    if (!owner.step()) throw std::runtime_error("missing cache identity");
    Statement check(reader, reader->mysql() ?
        "SELECT token,IS_USED_LOCK(SHA2(CONCAT('p9-proxy:',DATABASE()),256))=?1 FROM p9_cache_identity" :
        "SELECT token,NOT pg_is_in_recovery() AND EXISTS(SELECT 1 FROM pg_catalog.pg_locks "
        "WHERE pid=?1 AND locktype='advisory' AND granted) FROM p9_cache_identity");
    check.bind(1, owner.number(1));
    if (!check.step() || check.text(0) != owner.text(0) || !check.number(1))
        throw std::runtime_error("cache reader must connect to the same primary as the writer");
}

} // namespace p9proxy::db
