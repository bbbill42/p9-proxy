#include "cache.h"
#include "console.h"
#include "db.h"
#include "dirstamp.h"
#include "fd.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <filesystem>
#include <fcntl.h>
#include <iomanip>
#include <limits>
#include <list>
#include <map>
#include <mutex>
#include <openssl/evp.h>
#include <set>
#include <shared_mutex>
#include <stdexcept>
#include <system_error>
#include <sys/stat.h>
#include <sys/file.h>
#include <thread>

namespace p9proxy {
namespace {

using Bytes = std::vector<unsigned char>;
namespace fs = std::filesystem;
constexpr char partial_directory[] = ".p9-proxy-partials";
constexpr size_t write_queue_limit = 64 * 1024 * 1024;
constexpr size_t write_batch_limit = 4 * 1024 * 1024;
constexpr size_t write_queue_entries = 1024;
constexpr size_t write_workers = 4;

// A short fill or a sparse gap can end a block early. Hash the bytes
// in memory and never read a neighbouring range just to finish a hash.
struct BlockHash {
    uint64_t start, end;
    Bytes digest;
};

Bytes block_digest(const unsigned char* bytes, size_t count)
{
    Bytes digest(32);
    if (!EVP_Digest(bytes, count, digest.data(), nullptr, EVP_sha256(), nullptr))
        throw std::runtime_error("cannot hash cache block");
    return digest;
}

using db::Database;
using db::Statement;
using db::Transaction;
using db::sql;

void system_check(bool ok, const char* operation)
{
    if (!ok) throw std::system_error(errno, std::generic_category(), operation);
}

bool valid_metadata_path(const std::string& path)
{
    if (path.empty() || path.front() == '/' || path.back() == '/' ||
        path.find("//") != std::string::npos || path.find('\0') != std::string::npos)
        return false;
    fs::path p(path);
    for (const auto& part : p)
        if (part == "." || part == "..") return false;
    return true;
}

bool valid_path(const std::string& path)
{
    if (!valid_metadata_path(path)) return false;
    fs::path p(path);
    return *p.begin() != ".p9-proxy-meta" && std::find(p.begin(), p.end(), partial_directory) == p.end();
}

// On NFS a later lookup can report a newer ctime than the one returned
// immediately after writeback. Only this process writes its private parts.
// Every committed fill sets mtime to the source's exact whole-second value.
// Keep checking ctime for published files and parts inherited on restart.
bool cache_time_matches(const struct stat& st, int64_t ctime, int64_t ns, bool active_part, int64_t mtime)
{
    if (active_part) return st.st_mtim.tv_sec == mtime && st.st_mtim.tv_nsec == 0;
    return st.st_ctim.tv_sec == ctime && st.st_ctim.tv_nsec == ns;
}

struct Record {
    int64_t id;
    int64_t tree;
    StatInfo stat;
    uint64_t validated;
    uint64_t changed;
    int64_t device, inode, ctime, ctime_ns;
    uint64_t generation;
    bool staged, active_part, check_blocks, imported;

    bool owns(const struct stat& info) const
    {
        return S_ISREG(info.st_mode) && inode != 0 &&
               device == static_cast<int64_t>(info.st_dev) &&
               inode == static_cast<int64_t>(info.st_ino);
    }
    bool intact(const struct stat& info) const
    {
        return owns(info) && info.st_size >= 0 && uint64_t(info.st_size) == stat.length &&
               cache_time_matches(info, ctime, ctime_ns, active_part, stat.mtime);
    }
};

// The four strings following the fixed 9P2000 stat fields include ownership.
// A permissions or ownership change withdraws the previous subtree evidence.
bool same_directory_access(const MetadataImage& prior, const p9::ListedStat& entry, const unsigned char* wire)
{
    constexpr size_t strings = 2 + 2 + 4 + 13 + 4 + 4 + 4 + 8;
    const auto& qid = entry.stat.qid;
    return prior.stat.qid.type == p9::QTDIR && qid.type == p9::QTDIR && qid.version &&
           prior.stat.qid.path == qid.path && prior.stat.mode == entry.stat.mode &&
           prior.bytes.size() == entry.size && entry.size >= strings &&
           std::equal(prior.bytes.begin() + strings, prior.bytes.end(), wire + strings);
}

UniqueFd open_subdir(int parent_fd, const char* name, bool create, mode_t mode)
{
    constexpr int flags = O_DIRECTORY | O_RDONLY | O_NOFOLLOW | O_CLOEXEC;
    UniqueFd fd(openat(parent_fd, name, flags));
    if (fd.get() < 0 && create && errno == ENOENT) {
        if (mkdirat(parent_fd, name, mode) < 0 && errno != EEXIST)
            throw std::system_error(errno, std::generic_category(), "create cache directory");
        fd.reset(openat(parent_fd, name, flags));
    }
    return fd;
}

UniqueFd partials(int parent_fd, bool create)
{
    return open_subdir(parent_fd, partial_directory, create, 0700);
}

std::string part_name(int64_t id) { return std::to_string(id) + ".part"; }

bool move_without_replacing(int from, const std::string& source, int to, const std::string& destination)
{
#ifdef __linux__
    if (!renameat2(from, source.c_str(), to, destination.c_str(), RENAME_NOREPLACE)) return true;
    if (errno == EEXIST) return false;
    if (errno != EOPNOTSUPP && errno != EINVAL && errno != ENOSYS)
        throw std::system_error(errno, std::generic_category(), "move cache file");
#endif
    if (linkat(from, source.c_str(), to, destination.c_str(), 0)) {
        if (errno == EEXIST) return false;
        throw std::system_error(errno, std::generic_category(), "link cache file");
    }
    system_check(unlinkat(from, source.c_str(), 0) == 0, "retire cache link");
    return true;
}

bool same_inode(const struct stat& a, const struct stat& b)
{
    return S_ISREG(a.st_mode) && S_ISREG(b.st_mode) && a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}

bool same_snapshot(const struct stat& a, const struct stat& b)
{
    return same_inode(a, b) && a.st_size == b.st_size &&
           a.st_ctim.tv_sec == b.st_ctim.tv_sec && a.st_ctim.tv_nsec == b.st_ctim.tv_nsec;
}

bool same_size_mtime(const struct stat& a, const struct stat& b)
{
    return a.st_size == b.st_size && a.st_mtim.tv_sec == b.st_mtim.tv_sec &&
           a.st_mtim.tv_nsec == b.st_mtim.tv_nsec;
}

std::string file_sha256(int fd, off_t length)
{
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!ctx || !EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr))
        throw std::runtime_error("cannot initialize file checksum");
    Bytes block(256 * 1024);
    for (off_t pos = 0; pos < length;) {
        auto n = pread(fd, block.data(), std::min<off_t>(block.size(), length - pos), pos);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) throw std::system_error(errno, std::generic_category(), "read file for checksum");
        if (!n || !EVP_DigestUpdate(ctx.get(), block.data(), n))
            throw std::runtime_error("incomplete file checksum");
        pos += n;
    }
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned len = 0;
    if (!EVP_DigestFinal_ex(ctx.get(), digest, &len) || len != 32)
        throw std::runtime_error("cannot finish file checksum");
    constexpr char hex[] = "0123456789abcdef";
    std::string result;
    for (unsigned i = 0; i < len; ++i) {
        result += hex[digest[i] >> 4];
        result += hex[digest[i] & 15];
    }
    return result;
}

} // namespace

struct ImportFile {
    UniqueFd fd;
    struct stat initial;
    int64_t tree;
    CacheKey key;
    CachedFile file;
    uint64_t epoch;
    uint64_t verified;
    console::Activity activity;
    std::shared_ptr<ImportStatus> status;
    bool matches_mtime;
};

struct LocalFile {
    UniqueFd fd;
    int64_t id;
    uint64_t generation;
    mutable uint64_t start, end;
    std::shared_ptr<std::atomic<bool>> valid;
    bool check_blocks;
    // Only the fid's single local read worker updates range bounds and
    // advances the prefix. Each new open gets its own handle.
    mutable uint64_t checked_prefix = 0;

    bool covers(const CachedFile& file, uint64_t offset, size_t count) const
    {
        return *valid && id == file.id && generation == file.generation &&
               start <= offset && (end == file.stat.length || (offset < end && count <= end - offset));
    }
};

struct CacheManager::WriteTransaction {
    explicit WriteTransaction(const Database& db) : transaction(db) {}

    // The caller holds the pin mutex. Mark only the affected file while its
    // previous range map is still visible in a reader's snapshot.
    void fence_readers(std::mutex& mutex, std::set<int64_t>& retiring, int64_t id, bool revision = false)
    {
        if (retiring.count(id)) return;
        auto& guard = revision ? revision_fence : disk_fence;
        guard.mutex = &mutex;
        guard.retiring = &retiring;
        guard.ids.push_back(id);
        retiring.insert(id);
    }

    void commit()
    {
        transaction.commit();
        revision_fence.clear();
        disk_fence.clear();
    }

private:
    struct ReaderFence {
        std::mutex* mutex = nullptr;
        std::set<int64_t>* retiring = nullptr;
        std::vector<int64_t> ids;

        void clear()
        {
            if (ids.empty()) return;
            std::lock_guard<std::mutex> lock(*mutex);
            for (auto id : ids) retiring->erase(id);
            ids.clear();
        }

        ~ReaderFence() { clear(); }
    } disk_fence, revision_fence;
    // On rollback the transaction is destroyed before releasing the fence.
    Transaction transaction;
};

bool metadata_fresh(uint64_t observed, uint64_t modified, uint64_t cap, uint64_t now)
{
    if (!observed || now < observed) return false;
    uint64_t age = observed - std::min(observed, modified);
    uint64_t ttl = std::min(cap, std::max<uint64_t>(5, age / 10));
    return now - observed < ttl;
}

uint64_t now_seconds()
{
    return std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

std::string parent_path(const std::string& path)
{
    auto slash = path.rfind('/');
    return slash == std::string::npos ? "" : path.substr(0, slash);
}

struct CacheManager::Impl {
    struct WriterLock {
        WriterLock(Impl& cache, const char* operation, const std::string& path = {})
            : lock(cache.writer_mutex)
        {
            auto backend = cache.db->local ? "SQLite" : cache.db->mysql() ? "MySQL" : "PostgreSQL";
            holder.start((std::string(backend) + " " + operation).c_str(), path);
        }

    private:
        // Register the holder only after acquisition. Listing active jobs
        // takes the registry mutex, never the database writer mutex.
        std::lock_guard<std::mutex> lock;
        console::Activity holder;
    };

    // Lease one connection for the entire query or transaction. SQLite
    // readers share no query lock. Keep a small idle pool across clients
    // and close surplus connections after bursts. Server backends retain
    // their single verified reader and serialize access to that session.
    struct Reader {
        explicit Reader(Impl& owner) : cache(owner), lock(cache.pool_mutex)
        {
            if (cache.idle_count) db = std::move(cache.idle_readers[--cache.idle_count]);
            if (cache.config.backend == db::Backend::SQLite) lock.unlock();
            if (!db && cache.db) db = std::make_unique<db::Connection>(cache.config, cache.root, true);
        }

        ~Reader()
        {
            if (!db) return;
            if (!lock.owns_lock()) lock.lock();
            if (cache.idle_count < cache.idle_readers.size())
                cache.idle_readers[cache.idle_count++] = std::move(db);
            lock.unlock();
        }

        Database db;
    private:
        Impl& cache;
        std::unique_lock<std::mutex> lock;
    };

    explicit Impl(std::string dir, bool atime, db::Settings settings)
        : root(std::move(dir)), track_atime(atime), config(std::move(settings))
    {
        if (root.empty()) return;
        fs::create_directories(fs::path(root) / ".p9-proxy-meta");
        root_fd.reset(open(root.c_str(), O_DIRECTORY | O_RDONLY | O_CLOEXEC));
        system_check(root_fd.get() >= 0, "open cache root");
        // Reader pins, queued bytes and in-flight writes are process-local.
        // Keep this file in place so every owner locks the same inode.
        owner_fd.reset(openat(root_fd.get(), ".p9-proxy-meta/owner.lock",
                              O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600));
        system_check(owner_fd.get() >= 0, "open cache owner lock");
        system_check(flock(owner_fd.get(), LOCK_EX | LOCK_NB) == 0, "lock cache root (already in use?)");
        db = std::make_unique<db::Connection>(config, root, false);
        db::initialize(db, root);
        {
            Transaction tx(db);
            Statement session(db, std::string("SELECT ") + db->random_id());
            session.step();
            writer = session.number(0);
            // A crashed connection may have delivered a write which the
            // origin has yet to apply. A new stat alone cannot settle it.
            Statement pending(db, "SELECT id,export_id,qpath,path FROM pending_writes");
            while (pending.step()) {
                CacheKey item;
                item.export_id = pending.text(1);
                item.qid.path = uint64_t(pending.number(2));
                item.path = pending.text(3);
                ++active_writes[item.export_id][item.qid.path];
                unresolved.try_emplace(pending.number(0), std::move(item));
            }
            migrate_partials();
            tx.commit();
        }
        auto& reader = idle_readers[idle_count++];
        reader = std::make_unique<db::Connection>(config, root, true);
        if (!db->local) db::verify_reader(db, reader);
    }

    std::optional<MetadataImage> image(const Database& source, const CacheKey& key, MetadataKind kind, size_t limit)
    {
        Statement row(source, "SELECT qpath,version,type,observed,modified,eof_count,listed,writer,wire,mode,mtime,size,opened,checked,observation "
                          "FROM metadata WHERE scope=?1 AND path=?2 AND kind=?3 AND length(wire)<=?4");
        row.bind(1, key.scope);
        row.bind(2, key.path);
        row.bind(3, int(kind));
        row.bind(4, int64_t(limit));
        if (!row.step()) return {};
        Qid qid{uint8_t(row.number(2)), uint32_t(row.number(1)), uint64_t(row.number(0))};
        StatInfo stat{qid, uint32_t(row.number(9)), uint32_t(row.number(10)), uint64_t(row.number(11))};
        return MetadataImage{stat,
                             uint64_t(row.number(3)), uint64_t(row.number(4)), uint64_t(row.number(12)), uint32_t(row.number(5)),
                             bool(row.number(6)), row.number(7) != writer, bool(row.number(13)), row.bytes(8), row.number(14)};
    }

    bool same_observation(const CacheKey& key, MetadataKind kind, int64_t observation)
    {
        Statement q(db, "SELECT 1 FROM metadata WHERE scope=?1 AND path=?2 AND kind=?3 AND observation=?4");
        q.bind(1, key.scope); q.bind(2, key.path); q.bind(3, int(kind)); q.bind(4, observation);
        return q.step();
    }

    void confirm_ranges(const CacheKey& key, MetadataKind kind)
    {
        // Choose the indexable predicate before preparing the statement. An
        // OR guarded by the bound kind makes SQLite scan the entire scope.
        const std::string target = kind == MetadataKind::Directory ?
            "m.parent=?2 AND m.path!=?2 AND m.listed=1 " : "m.path=?2 ";
        const std::string update = db->mysql() ?
            "UPDATE files f JOIN trees t ON f.tree=t.id JOIN metadata m ON m.scope=t.scope "
            "SET f.validated=greatest(f.validated,m.observed) " :
            std::string("UPDATE files AS f SET validated=") + db->greatest() + "(f.validated,m.observed) "
            "FROM metadata AS m JOIN trees AS t ON m.scope=t.scope ";
        Statement confirm(db, update + "WHERE m.scope=?1 AND m.kind=0 AND " + target +
            "AND f.tree=t.id AND f.path=m.path AND f.validated>0 AND f.version!=0 "
            "AND f.qpath=m.qpath AND f.version=m.version AND f.type=m.type AND f.mode=m.mode "
            "AND f.mtime=m.mtime AND f.size=m.size");
        confirm.bind(1, key.scope); confirm.bind(2, key.path);
        confirm.step();
    }

    // Use the directory revision and child QIDs in the same committed snapshot.
    void confirm_walks(const CacheKey& dir, uint64_t observed)
    {
        Statement put(db, db->replace("walk_proofs",
                      "scope,export_id,path,parent_qpath,parent_version,qpath,version,type,observed",
                      "SELECT m.scope,m.export_id,m.path,d.qpath,d.version,m.qpath,m.version,m.type,?3 "
                      "FROM metadata d JOIN metadata m ON m.scope=d.scope AND m.parent=d.path "
                      "WHERE d.scope=?1 AND d.path=?2 AND d.kind=1 AND d.type=?4 AND d.version!=0 "
                      "AND m.path!=d.path AND m.kind=0 AND m.listed=1 AND m.version!=0 AND m.type IN (0,?4)", "scope,path"));
        put.bind(1, dir.scope); put.bind(2, dir.path); put.bind(3, observed); put.bind(4, p9::QTDIR);
        put.step();
        // Only a complete walk-checked listing can attest to missing names.
        Statement mark(db, "UPDATE metadata SET checked=1 WHERE scope=?1 AND path=?2 AND kind=1");
        mark.bind(1, dir.scope);
        mark.bind(2, dir.path);
        mark.step();
    }

    void renew_metadata(const CacheKey& key, MetadataKind kind, uint64_t observed, uint32_t eof_count, bool opened = false)
    {
        const std::string greatest = db->greatest();
        Statement renew(db, "UPDATE metadata SET observed=" + greatest + "(observed,?4),writer=?5,observation=" +
                         db->random_id() + ",checked=0,eof_count=CASE WHEN kind=1 THEN " + greatest + "(eof_count,?6) ELSE eof_count END,"
                         "opened=CASE WHEN kind=1 AND ?7!=0 THEN " + greatest + "(opened,?4) ELSE opened END "
                         "WHERE scope=?1 AND path=?2 AND kind=?3");
        renew.bind(1, key.scope); renew.bind(2, key.path); renew.bind(3, int(kind));
        renew.bind(4, observed); renew.bind(5, writer); renew.bind(6, eof_count); renew.bind(7, int(opened));
        renew.step();
        if (kind == MetadataKind::Directory) {
            // Use metadata_children for the listed stats in this same transaction.
            Statement children(db, "UPDATE metadata SET observed=" + greatest + "(observed,?3),writer=?4,observation=" +
                               db->random_id() + ",checked=0 "
                               "WHERE scope=?1 AND parent=?2 AND path!=?2 AND kind=0 AND listed=1");
            children.bind(1, key.scope); children.bind(2, key.path);
            children.bind(3, observed); children.bind(4, writer);
            children.step();
        }
        confirm_ranges(key, kind);
    }

    // A cached listing contains the complete attributes of its children. A
    // change to a name or an alias must also retire the listing that contains it.
    void drop_metadata(const std::string* export_id, const std::string& path, const Qid* qid)
    {
        const std::string scope = export_id ? "export_id=:export AND " : "";
        const bool subtree = !qid || (qid->type & p9::QTDIR);
        auto run = [&](const std::string& query) {
            Statement stmt(db, query);
            if (export_id) stmt.bind_if_present(":export", *export_id);
            if (qid) stmt.bind_if_present(":qid", int64_t(qid->path));
            stmt.bind_if_present(":path", path);
            stmt.bind_if_present(":parent", parent_path(path));
            if (subtree) {
                stmt.bind_if_present(":first", path + '/');
                stmt.bind_if_present(":last", path + '0');
            }
            stmt.step();
        };
        // Resolve names before removing any rows. A replacement may have
        // different QIDs in different users' snapshots of the same export.
        sql(db, "DELETE FROM retired_qids");
        if (qid) run("INSERT INTO retired_qids VALUES(:export,:qid)");
        for (const std::string table : {"metadata", "walk_proofs"}) {
            // For a descendant interval SQLite can otherwise prefer scanning
            // every entry with the same export_id through the alias index.
            const auto source = db->local && subtree && !path.empty() ?
                                table + " INDEXED BY " + table + "_paths" : table;
            auto collect = [&](const std::string& condition) {
                run(db->insert_once("retired_qids SELECT export_id,qpath FROM " + source +
                                    " WHERE " + scope + condition, "qpath"));
            };
            if (subtree && path.empty()) collect("1=1");
            else {
                collect("path=:path");
                // '/' and '0' are consecutive in binary path order.
                if (subtree) collect("path>=:first AND path<:last");
            }
        }
        if (db->mysql()) {
            // MySQL disallows selecting a delete target in a nested query.
            run("DELETE FROM metadata WHERE " + scope + "path=:parent AND kind=1");
            run("DELETE d FROM metadata d JOIN metadata m ON d.scope=m.scope AND d.path=m.parent "
                "JOIN retired_qids r ON m.export_id=r.export_id AND m.qpath=r.qpath WHERE d.kind=1");
            for (const std::string table : {"metadata", "walk_proofs"})
                run("DELETE m FROM " + table + " m JOIN retired_qids r ON m.export_id=r.export_id AND m.qpath=r.qpath");
            return;
        }
        // Drive each lookup from the small retired set. Joining in the other
        // direction can scan an entire export for every changed child.
        const std::string join = db->local ? " CROSS JOIN " : " JOIN ";
        run("DELETE FROM metadata WHERE rowid IN ("
            "SELECT rowid FROM metadata WHERE " + scope + "path=:parent AND kind=1 UNION ALL "
            "SELECT d.rowid FROM retired_qids r" + join + "metadata m "
            "ON m.export_id=r.export_id AND m.qpath=r.qpath" + join + "metadata d "
            "ON d.scope=m.scope AND d.path=m.parent AND d.kind=1)");
        for (const std::string table : {"metadata", "walk_proofs"})
            run("DELETE FROM " + table + " WHERE rowid IN (SELECT m.rowid FROM retired_qids r" + join +
                table + " m ON m.export_id=r.export_id AND m.qpath=r.qpath)");
    }

    // A parent's scan updates the attributes of this directory. A simultaneous
    // scan of the directory itself may already have verified all its children.
    void revise_directory(const CacheKey& dir)
    {
        auto run = [&](const std::string& query) {
            Statement stmt(db, query);
            stmt.bind_if_present(":export", dir.export_id);
            stmt.bind_if_present(":qid", int64_t(dir.qid.path));
            stmt.bind_if_present(":version", dir.qid.version);
            stmt.step();
        };
        // Retire containing pages and old stat aliases, including other users'
        // copies. The directory's own listing is a separate observation.
        run(db->mysql() ?
            "DELETE d FROM metadata d JOIN metadata m ON d.scope=m.scope AND d.path=m.parent "
            "WHERE d.kind=1 AND m.export_id=:export AND m.qpath=:qid AND m.kind=0 AND m.path!=m.parent" :
            "DELETE FROM metadata WHERE kind=1 AND (scope,path) IN "
            "(SELECT scope,parent FROM metadata WHERE export_id=:export AND qpath=:qid AND kind=0 AND path!=parent)");
        run("DELETE FROM metadata WHERE export_id=:export AND qpath=:qid AND kind=0");
        run("DELETE FROM walk_proofs WHERE export_id=:export AND qpath=:qid AND version!=:version");
        run("DELETE FROM walk_proofs WHERE export_id=:export AND parent_qpath=:qid AND parent_version!=:version");
        // Fence an older stamp response that could otherwise renew obsolete walks.
        run(std::string("UPDATE metadata SET observation=") + db->random_id() + " WHERE export_id=:export AND qpath=:qid "
            "AND kind=1 AND version!=:version");
    }

    uint64_t epoch(const Database& reader)
    {
        Statement q(reader, "SELECT epoch FROM state");
        q.step();
        return q.number(0);
    }

    std::optional<Record> record(const CacheKey& key, const Database& source = {})
    {
        Statement q(source ? source : db, "SELECT files.id,tree,qpath,version,type,mode,mtime,size,validated,"
                        "changed,dev,ino,ctime,ns,generation,staged,staged!=0 AND part_writer=?3,check_blocks,imported "
                        "FROM files JOIN trees ON tree=trees.id "
                        "WHERE scope=?1 AND path=?2");
        q.bind(1, key.scope);
        q.bind(2, key.path);
        q.bind(3, writer);
        if (!q.step()) return {};
        StatInfo stat{{uint8_t(q.number(4)), uint32_t(q.number(3)), uint64_t(q.number(2))},
                      uint32_t(q.number(5)), uint32_t(q.number(6)), uint64_t(q.number(7))};
        return Record{q.number(0), q.number(1), stat, uint64_t(q.number(8)), uint64_t(q.number(9)),
                      q.number(10), q.number(11), q.number(12), q.number(13), uint64_t(q.number(14)),
                      bool(q.number(15)), bool(q.number(16)), bool(q.number(17)), bool(q.number(18))};
    }

    bool conflicting_alias(const CacheKey& key, const Qid& qid, const Database& snapshot = {})
    {
        Statement q(snapshot ? snapshot : db, "SELECT 1 FROM files JOIN trees ON tree=trees.id WHERE scope=?1 "
                        "AND qpath=?2 AND validated>0 AND (version!=?3 OR type!=?4) LIMIT 1");
        q.bind(1, key.scope);
        q.bind(2, int64_t(qid.path));
        q.bind(3, qid.version);
        q.bind(4, qid.type);
        return q.step();
    }

    // All mirror operations are relative to pinned directories. A remote component
    // cannot select the index directory or redirect a write through a local symlink.
    UniqueFd parent(int64_t tree, const std::string& path, bool create)
    {
        fs::path relative = fs::path(path).parent_path();
        if (tree != 1) {
            auto base = fs::path(".p9-proxy-meta") / "trees" / std::to_string(tree);
            relative = relative.empty() ? base : base / relative;
        }
        UniqueFd fd(dup(root_fd.get()));
        for (const auto& part : relative) {
            fd = open_subdir(fd.get(), part.c_str(), create, 0755);
            if (fd.get() < 0) break;
        }
        return fd;
    }

    void set_location(int64_t id, bool staged, const struct stat& st, bool filled = false, bool check_blocks = false,
                      bool imported = false)
    {
        Statement moved(db, "UPDATE files SET staged=?2,ctime=?3,ns=?4,dev=?5,ino=?6,part_writer=?7,check_blocks=?8,"
                            "imported=CASE WHEN ?2!=0 THEN 0 WHEN ?9!=0 THEN 1 ELSE imported END WHERE id=?1");
        moved.bind(1, id);
        moved.bind(2, staged);
        moved.bind(3, st.st_ctim.tv_sec);
        moved.bind(4, st.st_ctim.tv_nsec);
        moved.bind(5, st.st_dev);
        moved.bind(6, st.st_ino);
        if (filled) moved.bind(7, writer);  // Otherwise the parameter is NULL.
        moved.bind(8, check_blocks);
        moved.bind(9, imported);
        moved.step();
    }

    bool publish_range(int64_t id, uint64_t length, uint64_t offset, int64_t end, const std::vector<BlockHash>& hashes)
    {
        Statement put(db, db->replace("block_hashes", "file,start,\"end\",sha256", "VALUES(?1,?2,?3,?4)", "file,start"));
        for (const auto& block : hashes) {
            put.bind(1, id);
            put.bind(2, block.start);
            put.bind(3, block.end);
            put.blob(4, block.digest.data(), block.digest.size());
            put.step();
            put.reset();
        }
        Statement merge(db, "SELECT min(start),max(\"end\") FROM ranges WHERE file=?1 "
                                   "AND \"end\">=?2 AND start<=?3 HAVING count(*)>0");
        merge.bind(1, id);
        merge.bind(2, offset);
        merge.bind(3, end);
        if (merge.step()) {
            offset = std::min(offset, uint64_t(merge.number(0)));
            end = std::max(end, merge.number(1));
            merge.step();
        }
        Statement remove(db, "DELETE FROM ranges WHERE file=?1 AND \"end\">=?2 AND start<=?3");
        remove.bind(1, id);
        remove.bind(2, offset);
        remove.bind(3, end);
        remove.step();
        Statement add(db, "INSERT INTO ranges VALUES(?1,?2,?3)");
        add.bind(1, id);
        add.bind(2, offset);
        add.bind(3, end);
        add.step();
        return offset == 0 && uint64_t(end) == length;
    }

    void clear_ranges(int64_t id)
    {
        for (const auto* query : {"DELETE FROM ranges WHERE file=?1", "DELETE FROM block_hashes WHERE file=?1"}) {
            Statement clear(db, query);
            clear.bind(1, id);
            clear.step();
        }
    }

    std::vector<CacheGap> gaps(int64_t id, uint64_t offset, uint64_t end,
                               bool first_only = false, const Database& snapshot = {})
    {
        std::vector<CacheGap> result;
        Statement rows(snapshot ? snapshot : db,
                       "SELECT start,\"end\" FROM ranges WHERE file=?1 AND \"end\">?2 AND start<?3 ORDER BY start");
        rows.bind(1, id);
        rows.bind(2, offset);
        rows.bind(3, end);
        while (rows.step()) {
            auto start = uint64_t(rows.number(0));
            if (offset < start) result.push_back({offset, start});
            if (first_only && !result.empty()) return result;
            offset = std::max(offset, uint64_t(rows.number(1)));
        }
        if (offset < end) result.push_back({offset, end});
        return result;
    }

    std::vector<BlockHash> hashes(int64_t id, uint64_t offset, uint64_t end)
    {
        Reader read(*this);
        Statement q(read.db, "SELECT start,\"end\",sha256 FROM block_hashes "
                            "WHERE file=?1 AND start>=?2 AND start<?3 AND \"end\">?4 ORDER BY start");
        q.bind(1, id);
        q.bind(2, offset - std::min(offset, kHashBlock - 1));
        q.bind(3, end);
        q.bind(4, offset);
        std::vector<BlockHash> result;
        while (q.step()) {
            uint64_t start = q.number(0), stop = q.number(1);
            if (stop <= start || stop - start > kHashBlock ||
                (result.empty() ? start > offset : start != result.back().end)) break;
            result.push_back({start, stop, q.bytes(2)});
        }
        return result;
    }

    void migrate_partials()
    {
        // Older versions placed full-length sparse files at their public names.
        // Move only inodes this index owns and whose recorded identity still matches.
        // A complete staged row can also be left by a crash between the
        // durable range commit and publication. Finish that move on startup.
        // A public file without ranges is an import candidate, not evidence
        // of a legacy partial. Never move an externally supplied mirror.
        Statement rows(db, "SELECT id,tree,path,dev,ino,ctime,ns,size,staged,check_blocks,mtime FROM files "
                           "WHERE ino!=0 AND size>0 AND imported=0 AND EXISTS "
                           "(SELECT 1 FROM ranges WHERE file=files.id) AND (staged!=0)=EXISTS "
                           "(SELECT 1 FROM ranges WHERE file=files.id AND start=0 AND \"end\">=files.size)");
        while (rows.step()) {
            auto path = rows.text(2);
            if (!valid_path(path)) continue;
            auto dir = parent(rows.number(1), path, false);
            auto base = fs::path(path).filename();
            bool staged = rows.number(8);
            bool check_blocks = rows.number(9);
            const auto id = rows.number(0);
            const auto name = part_name(id);
            if (dir.get() < 0) continue;
            auto parts = partials(dir.get(), true);
            int from = staged ? parts.get() : dir.get(), to = staged ? dir.get() : parts.get();
            const auto source = staged ? name : base.string(), dest = staged ? base.string() : name;
            struct stat st {};
            bool already_moved = fstatat(from, source.c_str(), &st, AT_SYMLINK_NOFOLLOW) < 0;
            if (already_moved && (errno != ENOENT || fstatat(to, dest.c_str(), &st, AT_SYMLINK_NOFOLLOW))) continue;
            if (!S_ISREG(st.st_mode) || st.st_size != rows.number(7)) continue;
            if (already_moved && staged && st.st_mtim.tv_sec == rows.number(10) && !st.st_mtim.tv_nsec) {
                // The rename may have reached disk before the new inode and
                // ctime reached SQLite. Treat the public name as untrusted.
                Statement hash(db, "SELECT 1 FROM block_hashes WHERE file=?1 LIMIT 1");
                hash.bind(1, id);
                if (hash.step()) {
                    set_location(id, false, st, false, true);
                    continue;
                }
            }
            if (int64_t(st.st_dev) != rows.number(3) || int64_t(st.st_ino) != rows.number(4)) continue;
            if (st.st_ctim.tv_sec != rows.number(5) || st.st_ctim.tv_nsec != rows.number(6)) {
                if (!already_moved) continue; // externally edited file
                // The move and possibly an outside edit happened before restart.
                // Keep the bytes, but require fresh evidence before serving them.
                clear_ranges(id);
                if (staged) {
                    // Preserve a potentially edited public file as unowned.
                    Statement retire(db, "UPDATE files SET ino=0,validated=0 WHERE id=?1");
                    retire.bind(1, id);
                    retire.step();
                    continue;
                }
            }
            if (!already_moved) {
                UniqueFd pinned(openat(from, source.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
                struct stat before {};
                if (fstat(pinned.get(), &before) || !same_snapshot(st, before) ||
                    !move_without_replacing(from, source, to, dest)) continue;
                system_check(fsync(parts.get()) == 0 && fsync(dir.get()) == 0, "sync cache move");
                if (fstatat(to, dest.c_str(), &st, AT_SYMLINK_NOFOLLOW) || !S_ISREG(st.st_mode) ||
                    !same_size_mtime(before, st)) continue;
                check_blocks |= !same_inode(before, st);
            }
            set_location(id, !staged, st, false, check_blocks);
        }
    }

    // Every open fid for one cache entry observes the same revocation.
    std::shared_ptr<std::atomic<bool>> pin_readers(int64_t id, bool queued = false)
    {
        if (readers.size() >= next_reader_sweep) {
            for (auto it = readers.begin(); it != readers.end();) {
                if (it->second.disk.expired() && it->second.queued.expired() && it->second.importing.expired())
                    it = readers.erase(it);
                else ++it;
            }
            next_reader_sweep = 2 * readers.size() + 128;
        }
        auto& pins = readers[id];
        auto& weak = queued ? pins.queued : pins.disk;
        auto valid = weak.lock();
        if (!valid) {
            valid = std::make_shared<std::atomic<bool>>(true);
            weak = valid;
        }
        return valid;
    }

    void retire_readers(WriteTransaction& tx, int64_t id, bool invalidate_revision = false,
                        const std::shared_ptr<ImportStatus>& adopting = {})
    {
        // A reader may see the old committed row until this change commits.
        // Fence new pins before revoking existing ones.
        std::lock_guard<std::mutex> lock(pin_mutex);
        tx.fence_readers(pin_mutex, retiring_readers, id);
        if (invalidate_revision) tx.fence_readers(pin_mutex, retiring_revisions, id, true);
        auto it = readers.find(id);
        if (it == readers.end()) return;
        if (auto valid = it->second.disk.lock()) *valid = false;
        it->second.disk.reset();
        if (auto scan = it->second.importing.lock(); scan && scan != adopting) scan->valid = false;
        if (invalidate_revision) {
            if (auto valid = it->second.queued.lock()) *valid = false;
            readers.erase(it);
        }
    }

    void confirm_blocks(const CacheKey& key, const LocalFile& handle)
    {
        struct stat st {};
        if (fstat(handle.fd.get(), &st)) return;
        WriterLock lock(*this, "writer (confirm blocks)", key.path);
        auto r = record(key);
        if (!*handle.valid || !r || r->id != handle.id || r->generation != handle.generation ||
            r->staged || !r->check_blocks || !r->intact(st)) return;
        Statement trust(db, "UPDATE files SET check_blocks=0 WHERE id=?1");
        trust.bind(1, handle.id);
        trust.step();
    }

    enum class Selection { Qid, PathAndQid, Subtree };

    // Resolve the victims once, using the QID and (tree,path) indexes
    // independently. All four consumers below use the same set of file IDs.
    void expire(WriteTransaction& tx, const CacheKey& key, const Qid& qid,
                Selection selection = Selection::PathAndQid)
    {
        sql(db, "DELETE FROM retired_files");
        const std::string lookup = "SELECT id FROM files WHERE tree IN "
                                   "(SELECT id FROM trees WHERE export_id=:export) AND ";
        std::string query = lookup + "qpath=:qid";
        if (selection != Selection::Qid) query += " UNION ALL " + lookup + "path=:path";
        if (selection == Selection::Subtree)
            query += " UNION ALL " + lookup + (key.path.empty() ? "1=1" : "path>=:first AND path<:last");
        Statement collect(db, db->insert_once("retired_files " + query, "id"));
        collect.bind_if_present(":export", key.export_id);
        collect.bind_if_present(":qid", int64_t(qid.path));
        collect.bind_if_present(":path", key.path);
        if (selection == Selection::Subtree) {
            collect.bind_if_present(":first", key.path + '/');
            collect.bind_if_present(":last", key.path + '0');
        }
        collect.step();
        expire_selected(tx);
    }

    // Console path invalidation has no export or QID. Find the paths in
    // each tree, then include other names for those objects in that export.
    void expire_path(WriteTransaction& tx, const std::string& path)
    {
        sql(db, "DELETE FROM retired_files");
        Statement paths(db, "INSERT INTO retired_files "
                            "SELECT f.id FROM trees t JOIN files f ON f.tree=t.id WHERE f.path=?1 UNION ALL "
                            "SELECT f.id FROM trees t JOIN files f ON f.tree=t.id WHERE f.path>=?2 AND f.path<?3");
        paths.bind(1, path);
        paths.bind(2, path + '/');
        paths.bind(3, path + '0');
        paths.step();
        // MySQL temporary tables can only be opened once per statement.
        if (db->mysql()) sql(db, "DELETE FROM alias_files; INSERT INTO alias_files SELECT id FROM retired_files");
        std::string source = db->mysql() ? "alias_files" : "retired_files";
        sql(db, db->insert_once("retired_files SELECT a.id FROM " + source + " r "
                "JOIN files f ON f.id=r.id JOIN trees t ON t.id=f.tree "
                "JOIN files a ON a.qpath=f.qpath JOIN trees b ON b.id=a.tree AND b.export_id=t.export_id", "id"));
        expire_selected(tx);
    }

    // Clear the evidence for every byte in each selected file in the same transaction.
    // The epoch also fences reads and stats that were already at the target.
    void expire_selected(WriteTransaction& tx, bool all = false)
    {
        const std::string where = all ? "" : " WHERE id IN (SELECT id FROM retired_files)";
        Statement rows(db, "SELECT tree,path,dev,ino,id,staged,ctime,ns,check_blocks,"
                           "imported!=0 OR (staged=0 AND NOT EXISTS (SELECT 1 FROM ranges WHERE file=files.id)) "
                           "FROM files" + where);
        while (rows.step()) {
            retire_readers(tx, rows.number(4), true);
            auto name = rows.text(1);
            // Public candidates without ranges, imports and changed-identity
            // files may belong to someone else. Retire only their index.
            if (!valid_path(name) || !rows.number(3) || rows.number(9) || (rows.number(8) && !rows.number(5))) continue;
            UniqueFd dir = parent(rows.number(0), name, false);
            auto base = fs::path(name).filename();
            // The rename can precede the final location commit by a slow
            // directory sync. In that interval withdraw the public name
            // only if it still identifies the snapshot we just moved.
            auto moved = publishing.find(rows.number(4));
            if (rows.number(5) && moved == publishing.end()) {
                dir = partials(dir.get(), false);
                base = part_name(rows.number(4));
            }
            struct stat st {};
            if (fstatat(dir.get(), base.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0 &&
                int64_t(st.st_dev) == rows.number(2) && int64_t(st.st_ino) == rows.number(3) &&
                (moved != publishing.end() ? same_snapshot(moved->second, st) :
                 rows.number(5) || (st.st_ctim.tv_sec == rows.number(6) && st.st_ctim.tv_nsec == rows.number(7))))
                unlinkat(dir.get(), base.c_str(), 0);
        }
        if (all) sql(db, "DELETE FROM ranges; DELETE FROM block_hashes");
        else sql(db, "DELETE FROM ranges WHERE file IN (SELECT id FROM retired_files); "
                     "DELETE FROM block_hashes WHERE file IN (SELECT id FROM retired_files)");
        sql(db, "UPDATE state SET epoch=epoch+1");
        sql(db, "UPDATE last_invalidation SET epoch=(SELECT epoch FROM state)");
        Statement files(db, "UPDATE files SET generation=(SELECT epoch FROM state),"
                            "validated=0,changed=?1,ino=0,check_blocks=0" + where);
        files.bind(1, now_seconds());
        files.step();
    }

    // active_mutex protects the live and unresolved sets. Never hold it
    // over SQL, filesystem calls, or acquisition of the writer mutex.
    void release_write(const CacheKey& key)
    {
        auto group = active_writes.find(key.export_id);
        auto it = group->second.find(key.qid.path);
        if (!--it->second) group->second.erase(it);
        if (group->second.empty()) active_writes.erase(group);
    }

    void remove_markers(const std::vector<int64_t>& ids)
    {
        if (ids.empty()) return;
        Statement erase(db, "DELETE FROM pending_writes WHERE id=?1");
        for (auto id : ids) {
            erase.reset();
            erase.bind(1, id);
            erase.step();
        }
    }

    // Batch acknowledgment bookkeeping off the reply path. On a crash
    // before cleanup a completed write can be treated as unresolved, never
    // the reverse. A failed batch is retried after a delay.
    void finish_writes()
    {
        std::unique_lock lock(active_mutex);
        for (;;) {
            settled.wait(lock, [&] { return stopping || !completed.empty(); });
            if (completed.empty()) return;
            settled.wait_for(lock, std::chrono::milliseconds(250),
                             [&] { return stopping || completed.size() >= 256; });
            std::vector<int64_t> batch;
            batch.swap(completed);
            lock.unlock();
            try {
                WriterLock writer(*this, "writer (settle writes)");
                Transaction tx(db);
                remove_markers(batch);
                tx.commit();
            } catch (const std::exception& ex) {
                console::log_line(std::string("write marker cleanup failed: ") + ex.what());
                lock.lock();
                if (stopping) return;
                completed.insert(completed.end(), batch.begin(), batch.end());
                settled.wait_for(lock, std::chrono::seconds(1), [&] { return stopping; });
                continue;
            }
            lock.lock();
        }
    }

    // Explicit invalidation releases only unresolved writes, never a live
    // operation. New disconnects during this transaction retain their IDs.
    void resolve(WriteTransaction& tx, const std::string& path = {})
    {
        std::vector<int64_t> ids;
        {
            std::lock_guard lock(active_mutex);
            const auto prefix = path + "/";
            for (const auto& [id, item] : unresolved)
                if (path.empty() || item.key.path == path || item.key.path.compare(0, prefix.size(), prefix) == 0)
                    ids.push_back(id);
        }
        remove_markers(ids);
        tx.commit();
        std::lock_guard lock(active_mutex);
        for (auto id : ids) {
            auto it = unresolved.find(id);
            release_write(it->second.key);
            unresolved.erase(it);
        }
    }

    std::string root;
    const bool track_atime;
    const db::Settings config;
    int64_t writer = 0;
    UniqueFd root_fd, owner_fd;
    std::mutex active_mutex;
    std::map<std::string, std::map<uint64_t, size_t>> active_writes;
    struct Unresolved {
        CacheKey key;
        console::Activity notice;
        explicit Unresolved(CacheKey item) : key(std::move(item)), notice("unresolved write", key.path) {}
    };
    std::map<int64_t, Unresolved> unresolved;
    std::condition_variable settled;
    std::vector<int64_t> completed;
    std::thread cleanup;
    bool stopping = false;
    uint64_t last_write_epoch = 0;
    Database db;
    std::mutex writer_mutex;
    std::map<int64_t, struct stat> publishing; // Protected by writer_mutex.
    std::mutex pool_mutex;
    std::array<Database, 8> idle_readers;
    size_t idle_count = 0;
    std::mutex pin_mutex;
    std::array<std::shared_timed_mutex, 64> file_locks;
    struct ReaderPins {
        std::weak_ptr<std::atomic<bool>> disk, queued;
        std::weak_ptr<ImportStatus> importing;
    };
    std::map<int64_t, ReaderPins> readers;
    std::set<int64_t> retiring_readers;
    std::set<int64_t> retiring_revisions;
    size_t next_reader_sweep = 128;
    std::atomic<bool> healthy{true};

    struct CacheWrite {
        CacheKey key;
        CachedFile file;
        uint64_t offset;
        Bytes bytes;
        std::shared_ptr<const std::atomic<bool>> valid;
        bool writing = false;

        uint64_t end() const { return offset + bytes.size(); }
        bool matches(const CachedFile& candidate) const
        {
            return file.id == candidate.id && file.generation == candidate.generation && *valid;
        }
    };
    // Keep active buffers visible to readers until their disk publication ends.
    std::mutex writes_mutex;
    std::condition_variable writes_ready;
    std::list<CacheWrite> writes;
    std::vector<std::thread> writers;
    std::set<int64_t> writing_files;
    size_t queued_bytes = 0;
    bool stop_writes = false;
};

CacheManager::CacheManager(std::string root, bool track_atime, db::Settings settings)
    : impl_(std::make_unique<Impl>(std::move(root), track_atime, std::move(settings))) {}
const char* CacheManager::backend_name() const { return db::name(impl_->config.backend); }
CacheManager::~CacheManager()
{
    {
        std::lock_guard lock(impl_->writes_mutex);
        impl_->stop_writes = true;
    }
    impl_->writes_ready.notify_all();
    for (auto& writer : impl_->writers) writer.join();
    {
        std::lock_guard lock(impl_->active_mutex);
        impl_->stopping = true;
    }
    impl_->settled.notify_one();
    if (impl_->cleanup.joinable()) impl_->cleanup.join();
}
bool CacheManager::enabled() const { return impl_->db && impl_->healthy; }
bool CacheManager::track_atime() const { return impl_->track_atime; }
bool CacheManager::disable() { return impl_->healthy.exchange(false); }
const std::string& CacheManager::root() const { return impl_->root; }

struct CacheManager::WriteGuard {
    CacheManager& cache;
    CacheKey key;
    int64_t marker = 0;
    bool abandoned = false;

    WriteGuard(CacheManager& cache, const CacheKey& key)
        : cache(cache), key(key)
    {
        std::lock_guard lock(cache.impl_->active_mutex);
        auto& impl = *cache.impl_;
        if (!impl.cleanup.joinable()) impl.cleanup = std::thread([&impl] { impl.finish_writes(); });
        ++impl.active_writes[key.export_id][key.qid.path];
    }

    ~WriteGuard()
    {
        auto& impl = *cache.impl_;
        std::lock_guard lock(impl.active_mutex);
        // Invalidate observations made during the write even if the
        // upstream disconnected without acknowledging it.
        impl.last_write_epoch = cache.advance_metadata_epoch();
        if (abandoned) {
            impl.unresolved.try_emplace(marker, std::move(key));
            return;
        }
        impl.release_write(key);
        if (marker) {
            impl.completed.push_back(marker);
            impl.settled.notify_one();
        }
    }
};

std::shared_ptr<CacheManager::WriteGuard> CacheManager::begin_write(const CacheKey& key)
{
    auto guard = std::make_shared<WriteGuard>(*this, key);
    invalidate(key, {}, guard.get());
    return guard;
}

void CacheManager::abandon_write(const std::shared_ptr<WriteGuard>& guard)
{
    guard->abandoned = true;
}

size_t CacheManager::unresolved_writes() const
{
    std::lock_guard lock(impl_->active_mutex);
    return impl_->unresolved.size();
}

bool CacheManager::writing(const std::string& export_id, uint64_t qpath) const
{
    std::lock_guard lock(impl_->active_mutex);
    auto group = impl_->active_writes.find(export_id);
    return group != impl_->active_writes.end() && group->second.count(qpath);
}

std::vector<std::string> CacheManager::complete_path(const std::string& prefix)
{
    if (!enabled()) return {};
    auto base = prefix.substr(0, prefix.rfind('/') + 1);
    if (!valid_path(base + "_")) return {};
    std::set<std::string> matches;
    auto add = [&](std::string path, bool directory) {
        if (path.compare(0, prefix.size(), prefix) != 0) return;
        auto slash = path.find('/', base.size());
        if (slash != std::string::npos) {
            path.resize(slash);
            directory = true;
        }
        if (path.size() <= base.size() || !valid_path(path) ||
            std::any_of(path.begin(), path.end(), [](unsigned char c) { return c < 32 || c == 127; })) return;
        if (directory) path += '/';
        matches.insert(std::move(path));
    };

    // A console scan must not tie up the reader used for mount lookups.
    // Include partial downloads and entries known only from a listing.
    try {
        auto db = std::make_unique<db::Connection>(impl_->config, root(), true);
        // The directory and file indexes start with the scope and tree,
        // respectively. Search each scope without scanning every stat blob.
        Statement entries(db, "SELECT path,type FROM metadata WHERE scope IN (SELECT DISTINCT scope FROM metadata) "
                              "AND parent=?1 AND path!=?1 UNION ALL SELECT path,type FROM files "
                              "WHERE tree IN (SELECT id FROM trees) AND path>=?2 AND path<?3");
        entries.bind(1, parent_path(prefix));
        entries.bind(2, prefix);
        entries.bind(3, prefix + '\xff');
        while (entries.step()) add(entries.text(0), entries.number(1) & p9::QTDIR);
    } catch (const std::exception&) {
        // Completion remains available from the public mirror.
    }

    // Also offer public files that haven't been imported yet. Walk the
    // directory through the same pinned, no-symlink path as cache reads.
    auto dir = impl_->parent(1, base + "_", false);
    if (auto stream = read_directory_stream(dir.get(), track_atime())) {
        while (auto* entry = readdir(stream.get())) {
            std::string name = entry->d_name;
            if (name == "." || name == "..") continue;
            auto path = base + name;
            if (path.compare(0, prefix.size(), prefix) != 0) continue;
            struct stat status {};
            if (!fstatat(dir.get(), name.c_str(), &status, AT_SYMLINK_NOFOLLOW) &&
                (S_ISDIR(status.st_mode) || S_ISREG(status.st_mode)))
                add(std::move(path), S_ISDIR(status.st_mode));
        }
    }
    return {matches.begin(), matches.end()};
}

uint64_t CacheManager::epoch()
{
    if (!enabled()) return 0;
    Impl::Reader read(*impl_);
    return impl_->epoch(read.db);
}

std::optional<MetadataImage> CacheManager::metadata(const CacheKey& key, MetadataKind kind, size_t limit)
{
    if (!enabled()) return {};
    Impl::Reader read(*impl_);
    return impl_->image(read.db, key, kind, limit);
}

// Validate a replayed page in one indexed query instead of looking up every
// parent, name and stat separately on the client's critical path. A revoked
// proof or newer stat falls back to the ordinary per-name checks.
bool CacheManager::verified_listing(const CacheKey& key, const p9::DirectoryPage& page, uint64_t observed)
{
    if (!enabled()) return false;
    Impl::Reader read(*impl_);
    Statement rows(read.db,
        "SELECT m.path,m.wire FROM metadata m JOIN walk_proofs w ON w.scope=m.scope AND w.path=m.path "
        "AND w.qpath=m.qpath AND w.version=m.version AND w.type=m.type "
        "WHERE m.scope=?1 AND m.parent=?2 AND m.path!=?2 AND m.kind=0 AND m.listed=1 "
        "AND w.parent_qpath=?3 AND w.parent_version=?4 AND w.observed>=?5");
    rows.bind(1, key.scope);
    rows.bind(2, key.path);
    rows.bind(3, int64_t(key.qid.path));
    rows.bind(4, key.qid.version);
    rows.bind(5, observed);
    size_t count = 0;
    while (rows.step()) {
        auto path = rows.text(0);
        auto name = path.substr(key.path.empty() ? 0 : key.path.size() + 1);
        auto entry = page.entries.find(name);
        if (entry == page.entries.end()) return false;
        auto wire = rows.bytes(1);
        if (wire.size() != entry->second.size ||
            !std::equal(wire.begin(), wire.end(), page.bytes.begin() + entry->second.offset)) return false;
        ++count;
    }
    return count == page.entries.size();
}

CachedAbsence CacheManager::cached_absence(const CacheKey& directory, const CacheKey& child,
                                           size_t limit, uint64_t ttl)
{
    if (!enabled() || !ttl) return CachedAbsence::Unproven;
    Impl::Reader read(*impl_);
    // Each complete listing and all its child rows are committed together.
    // Withdrawing an indexed child withdraws the containing listing as well.
    // Also check walk proofs in case a lookup has since found a new name.
    Statement row(read.db,
        "SELECT d.observed,d.modified,d.checked FROM metadata d "
        "WHERE d.scope=?1 AND d.path=?2 AND d.kind=1 AND d.qpath=?3 AND d.version=?4 AND d.type=?5 "
        "AND d.opened>0 AND d.eof_count>=?6 AND length(d.wire)<=?7 "
        "AND NOT EXISTS(SELECT 1 FROM metadata WHERE scope=?1 AND path=?8) "
        "AND NOT EXISTS(SELECT 1 FROM walk_proofs WHERE scope=?1 AND path=?8)");
    row.bind(1, directory.scope);
    row.bind(2, directory.path);
    row.bind(3, int64_t(directory.qid.path));
    row.bind(4, directory.qid.version);
    row.bind(5, directory.qid.type);
    row.bind(6, 2u + UINT16_MAX);
    row.bind(7, limit);
    row.bind(8, child.path);
    if (!row.step()) return CachedAbsence::Unproven;
    return row.number(2) && metadata_fresh(row.number(0), row.number(1), ttl, now_seconds())
        ? CachedAbsence::Confirmed : CachedAbsence::Expired;
}

void CacheManager::record_directory_open(const CacheKey& key, uint64_t opened, uint64_t expected)
{
    Impl::WriterLock lock(*impl_, "writer (record directory open)", key.path);
    if (!enabled() || expected != metadata_epoch()) return;
    Statement update(impl_->db, "UPDATE metadata SET opened=?1 WHERE scope=?2 AND path=?3 AND kind=1 "
                                "AND qpath=?4 AND version=?5 AND type=?6 AND opened<?1");
    update.bind(1, opened); update.bind(2, key.scope); update.bind(3, key.path);
    update.bind(4, int64_t(key.qid.path)); update.bind(5, key.qid.version); update.bind(6, key.qid.type);
    update.step();
}

std::vector<BrowseDirectory> CacheManager::browse_directories(const CacheKey& parent, uint64_t expiry, size_t limit)
{
    std::vector<BrowseDirectory> result;
    if (!enabled() || !expiry || !limit) return result;
    Impl::Reader read(*impl_);
    // Only direct children of one complete listing. A walk must still agree
    // with both ends of the edge and the user's current attachment scope.
    Statement rows(read.db,
        "SELECT m.path,m.qpath,m.version,m.mtime,p.qpath,p.version,w.observed,d.opened,d.modified "
        "FROM metadata p JOIN metadata m ON m.scope=p.scope AND m.parent=p.path AND m.kind=0 "
        "JOIN walk_proofs w ON w.scope=m.scope AND w.path=m.path AND w.qpath=m.qpath AND w.version=m.version "
        "AND w.parent_qpath=p.qpath AND w.parent_version=p.version "
        "LEFT JOIN metadata d ON d.scope=m.scope AND d.path=m.path AND d.kind=1 "
        "WHERE p.scope=?1 AND p.path=?2 AND p.kind=1 AND p.version!=0 AND m.path!=p.path "
        "AND m.listed=1 AND m.type=?3 AND m.version!=0 "
        "AND (d.scope IS NULL OR (d.opened>0 AND d.qpath=m.qpath AND d.version=m.version))");
    rows.bind(1, parent.scope);
    rows.bind(2, parent.path);
    rows.bind(3, p9::QTDIR);
    auto now = now_seconds();
    while (result.size() < limit && rows.step()) {
        bool cached = rows.number(7) != 0;
        if (cached && metadata_fresh(rows.number(7), rows.number(8), expiry, now) &&
            metadata_fresh(rows.number(6), rows.number(3), expiry, now)) continue;
        Qid child{p9::QTDIR, uint32_t(rows.number(2)), uint64_t(rows.number(1))};
        Qid directory{p9::QTDIR, uint32_t(rows.number(5)), uint64_t(rows.number(4))};
        result.push_back({{parent.export_id, parent.scope, rows.text(0), child}, directory, cached});
    }
    return result;
}

bool CacheManager::update_directory_access(const std::vector<BrowseDirectory>& directories, uint64_t observed)
{
    // Access checks never extend attribute freshness. Only update existing
    // proofs, so a concurrent withdrawal cannot be recreated.
    using Result = BrowseDirectory::Result;
    Statement directory(impl_->db, "UPDATE metadata SET opened=?1 WHERE scope=?2 AND path=?3 AND kind=1 "
                                  "AND qpath=?4 AND version=?5 AND opened>0 AND opened<?1");
    Statement walk(impl_->db, "UPDATE walk_proofs SET observed=?1 WHERE scope=?2 AND path=?3 "
                             "AND qpath=?4 AND version=?5 AND parent_qpath=?6 AND parent_version=?7 AND observed<?1");
    Statement deny(impl_->db, std::string("UPDATE metadata SET opened=0,observation=") + impl_->db->random_id() + " WHERE scope=?2 AND path=?3 "
                             "AND kind=1 AND qpath=?4 AND version=?5 AND opened>0 AND opened<=?1");
    Statement remove(impl_->db, "DELETE FROM walk_proofs WHERE scope=?2 AND path=?3 AND qpath=?4 AND version=?5 "
                               "AND parent_qpath=?6 AND parent_version=?7 AND observed<=?1");
    bool revoked = false;
    for (const auto& row : directories) {
        if (row.result == Result::Skipped) continue;
        auto update = [&](Statement& stmt) {
            stmt.reset();
            stmt.bind(1, observed);
            stmt.bind(2, row.key.scope);
            stmt.bind(3, row.key.path);
            stmt.bind(4, int64_t(row.key.qid.path));
            stmt.bind(5, row.key.qid.version);
        };
        auto& path = row.result == Result::WalkFailed ? remove : walk;
        update(path);
        path.bind(6, int64_t(row.parent.path));
        path.bind(7, row.parent.version);
        path.step();
        if (row.result == Result::WalkFailed && impl_->db->changes()) {
            revoked = true;
            Statement fence(impl_->db, std::string("UPDATE metadata SET checked=0,observation=") + impl_->db->random_id() + " WHERE scope=?1 AND path=?2 AND kind=1");
            fence.bind(1, row.key.scope);
            fence.bind(2, parent_path(row.key.path));
            fence.step();
        }
        auto& access = row.result == Result::Opened ? directory : deny;
        update(access);
        access.step();
        if (row.result != Result::Opened && impl_->db->changes()) revoked = true;
    }
    return revoked;
}

void CacheManager::revoke_directory_open(const CacheKey& key)
{
    Impl::WriterLock lock(*impl_, "writer (revoke directory open)", key.path);
    if (!enabled()) return;
    // A read denial concerns this user's directory open. Fence older scans and
    // leave other users' authorization and already verified file bytes intact.
    Statement revoke(impl_->db, std::string("UPDATE metadata SET opened=0,observation=") + impl_->db->random_id() + " WHERE scope=?1 AND path=?2 AND kind=1");
    revoke.bind(1, key.scope); revoke.bind(2, key.path);
    revoke.step();
    advance_metadata_epoch();
}

bool CacheManager::metadata_probe_due(const CacheKey& key, MetadataKind kind, uint64_t expiry, bool require_entry, bool force,
                                      std::optional<int64_t>& observation)
{
    if (!enabled() || !expiry) return false;
    Impl::Reader read(*impl_);
    Statement row(read.db, "SELECT observed,modified,writer,observation FROM metadata WHERE scope=?1 AND path=?2 AND kind=?3");
    row.bind(1, key.scope);
    row.bind(2, key.path);
    row.bind(3, int(kind));
    if (!row.step()) return !require_entry;
    observation = row.number(3);
    return force || row.number(2) != impl_->writer ||
           !metadata_fresh(row.number(0), row.number(1), expiry, now_seconds());
}

bool CacheManager::save_metadata(const CacheKey& key, MetadataKind kind, const p9::DirectoryPage& records,
                                 uint64_t observed, uint64_t modified, uint32_t eof_count, uint64_t expected,
                                 MetadataSource source, std::optional<int64_t> observation, bool only_missing)
{
    Impl::WriterLock lock(*impl_, kind == MetadataKind::Directory ? "writer (save directory)" :
                          "writer (save stat)", key.path);
    if (!enabled()) return false;
    WriteTransaction tx(impl_->db);
    // Independent directory probes may publish in either order. A mutation,
    // invalidation or newer observation of this same path revokes its token.
    if (observation ? !impl_->same_observation(key, kind, *observation) : expected != metadata_epoch())
        return false;
    bool changed = false;
    if (!store_metadata(tx, key, kind, records, observed, modified, eof_count, expected, source, changed, only_missing)) return false;
    tx.commit();
    if (changed) advance_metadata_epoch();
    return true;
}

std::optional<uint64_t> CacheManager::save_browse(const std::vector<BrowseDirectory>& directories,
                                                  const std::vector<BrowseListing>& listings, uint64_t observed,
                                                  uint64_t expected, bool checked)
{
    auto parent = directories.empty() ? std::string{} : parent_path(directories.front().key.path);
    Impl::WriterLock lock(*impl_, "writer (save sibling listings)", parent);
    if (!enabled() || expected != metadata_epoch()) return std::nullopt;
    // A newer child observation can reject one speculative page without
    // discarding other listings ready for this commit.
    WriteTransaction tx(impl_->db);
    auto source = checked ? MetadataSource::WalkCheckedDirectory : MetadataSource::WalkedPath;
    bool changed = update_directory_access(directories, observed);
    for (const auto& listing : listings) {
        sql(impl_->db, "SAVEPOINT sibling");
        bool updated = false;
        if (store_metadata(tx, listing.key, MetadataKind::Directory, listing.records, observed,
                           listing.mtime, listing.eof_count, expected, source, updated, true))
            changed |= updated;
        else sql(impl_->db, "ROLLBACK TO sibling");
        sql(impl_->db, "RELEASE SAVEPOINT sibling");
    }
    tx.commit();
    if (!changed) return expected;
    auto next = advance_metadata_epoch();
    // The scan can continue after its own revocation, unless another update
    // already invalidated its observations.
    if (next == expected + 1) return next;
    return std::nullopt;
}

bool CacheManager::store_metadata(WriteTransaction& tx, const CacheKey& key, MetadataKind kind,
                                  const p9::DirectoryPage& records,
                                  uint64_t observed, uint64_t modified, uint32_t eof_count, uint64_t expected, MetadataSource source,
                                  bool& changed, bool only_missing)
{
    if (!observed || (!key.path.empty() && !valid_metadata_path(key.path))) return false;
    std::vector<uint64_t> pending;
    {
        // A directory page also supplies the stats of its children. Never
        // publish a page that could resurrect an alias of a pending write.
        std::lock_guard lock(impl_->active_mutex);
        // A guard can end after the caller checked its observation. Check
        // both sides of that transition under the same mutex as release.
        if (expected < impl_->last_write_epoch) return false;
        auto group = impl_->active_writes.find(key.export_id);
        if (group != impl_->active_writes.end()) {
            if (group->second.count(key.qid.path)) return false;
            if (kind == MetadataKind::Directory) {
                pending.reserve(group->second.size());
                for (const auto& entry : group->second) pending.push_back(entry.first);
            }
        }
    }
    // A large directory must not block reads on the active-write mutex.
    if (!pending.empty()) {
        for (const auto& entry : records.entries)
            if (std::binary_search(pending.begin(), pending.end(), entry.second.stat.qid.path)) return false;
    }
    auto old = impl_->image(impl_->db, key, kind, INT64_MAX);
    if (only_missing && old) return true; // Foreground already published a snapshot.
    if (old && old->observed > observed) return false;
    if (kind == MetadataKind::Stat && source == MetadataSource::Fid) {
        // Stat follows the open fid even after its pathname has been replaced.
        auto file = impl_->record(key);
        if ((old && (old->stat.qid.path != key.qid.path || old->stat.qid.type != key.qid.type)) ||
            (file && file->validated && file->stat.qid.path != key.qid.path)) return false;
    }
    changed = old && !p9::same_qid(old->stat.qid, key.qid);
    if (old && !changed && (old->bytes == records.bytes || (!track_atime() &&
        p9::same_stat_records_except_atime(old->bytes, records.bytes.data(), records.bytes.size())))) {
        impl_->renew_metadata(key, kind, observed, eof_count, kind == MetadataKind::Directory);
        if (source == MetadataSource::WalkCheckedDirectory) impl_->confirm_walks(key, observed);
        return true;
    }
    if (old && !changed) {
        changed = !p9::same_stat_records_except_atime(old->bytes, records.bytes.data(), records.bytes.size());
        if (!changed) modified = std::max(modified, old->modified);
    }
    Statement put(impl_->db, impl_->db->replace("metadata",
            "scope,export_id,path,parent,kind,qpath,version,type,observed,modified,writer,eof_count,"
            "listed,wire,mode,mtime,size,opened",
            "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,CASE WHEN ?5=1 THEN ?9 ELSE 0 END)", "scope,path,kind"));
    auto store = [&](const CacheKey& item, MetadataKind what, uint64_t mtime, uint32_t eof,
                     bool listed, const unsigned char* data, size_t size, const StatInfo& stat) {
        put.reset();
        put.bind(1, item.scope);
        put.bind(2, item.export_id);
        put.bind(3, item.path);
        put.bind(4, parent_path(item.path));
        put.bind(5, int(what));
        put.bind(6, int64_t(item.qid.path));
        put.bind(7, item.qid.version);
        put.bind(8, item.qid.type);
        put.bind(9, observed);
        put.bind(10, mtime);
        put.bind(11, impl_->writer);
        put.bind(12, eof);
        put.bind(13, listed);
        put.blob(14, data, size);
        put.bind(15, stat.mode);
        put.bind(16, stat.mtime);
        put.bind(17, int64_t(stat.length));
        put.step();
    };
    // Check exact paths and QID aliases separately so each branch uses its
    // own index. Joining the export and applying an OR here can scan the
    // entire file index once per entry while holding the SQLite writer.
    const std::string indexed_file = "SELECT qpath FROM files WHERE validated>0 "
                                    "AND tree IN (SELECT id FROM trees WHERE export_id=:export) AND ";
    const std::string changed_file = " AND (qpath!=:qid OR type!=:type OR version!=:version "
                                    "OR mode!=:mode OR mtime!=:mtime OR size!=:size)";
    Statement revised(impl_->db, indexed_file + "path=:path" + changed_file + " UNION ALL " +
                                  indexed_file + "qpath=:qid" + changed_file + " LIMIT 1");
    std::optional<Statement> missing;
    auto retire_bytes = [&](const CacheKey& item, const StatInfo* stat) {
        if (!stat && !missing) {
            missing.emplace(impl_->db, indexed_file + "path=:path UNION ALL " +
                                       indexed_file + "qpath=:qid UNION ALL " +
                                       indexed_file + ":directory!=0 AND path>=:child AND path<:child_end LIMIT 1");
        }
        auto& existing = stat ? revised : *missing;
        existing.reset();
        existing.bind_if_present(":export", item.export_id);
        existing.bind_if_present(":path", item.path);
        existing.bind_if_present(":qid", int64_t(item.qid.path));
        if (stat) {
            existing.bind_if_present(":type", stat->qid.type);
            existing.bind_if_present(":version", stat->qid.version);
            existing.bind_if_present(":mode", stat->mode);
            existing.bind_if_present(":mtime", stat->mtime);
            existing.bind_if_present(":size", int64_t(stat->length));
        } else {
            // '/' and '0' are consecutive in SQLite's binary path order.
            const auto descendants = item.path + '/';
            auto end = descendants;
            ++end.back();
            existing.bind_if_present(":directory", int64_t(item.qid.type == p9::QTDIR));
            existing.bind_if_present(":child", descendants);
            existing.bind_if_present(":child_end", end);
        }
        if (!existing.step()) return;
        Qid old_qid = item.qid;
        old_qid.path = uint64_t(existing.number(0));
        existing.reset();
        auto selection = !stat && item.qid.type == p9::QTDIR ? Impl::Selection::Subtree : Impl::Selection::PathAndQid;
        impl_->expire(tx, item, old_qid, selection);
        changed = true;
    };
    if (kind == MetadataKind::Directory) {
        std::vector<CacheKey> removed;
        Statement children(impl_->db, "SELECT path,type,version,qpath,observed FROM metadata "
                           "WHERE scope=?1 AND parent=?2 AND path!=?2 AND kind=0");
        children.bind(1, key.scope);
        children.bind(2, key.path);
        while (children.step()) {
            auto path = children.text(0);
            auto name = path.substr(key.path.empty() ? 0 : key.path.size() + 1);
            if (!records.entries.count(name)) {
                if (only_missing && uint64_t(children.number(4)) >= observed) return false;
                removed.push_back({key.export_id, key.scope, path,
                    {uint8_t(children.number(1)), uint32_t(children.number(2)), uint64_t(children.number(3))}});
            }
        }
        for (const auto& item : removed) {
            changed = true;
            retire_bytes(item, nullptr);
            impl_->drop_metadata(&key.export_id, item.path, &item.qid);
        }
    }
    struct EntryUpdate { CacheKey key; const p9::ListedStat& entry; uint64_t modified; bool listed; };
    std::vector<EntryUpdate> updates;
    for (const auto& [name, entry] : records.entries) {
        CacheKey item = key;
        item.qid = entry.stat.qid;
        if (kind == MetadataKind::Directory) {
            if (name.empty() || name.find('/') != std::string::npos) return false;
            item.path = key.path.empty() ? name : key.path + "/" + name;
            if (!valid_metadata_path(item.path)) return false;
        }
        const auto* data = records.bytes.data() + entry.offset;
        auto prior = kind == MetadataKind::Stat ? old : impl_->image(impl_->db, item, MetadataKind::Stat, UINT16_MAX);
        bool different = prior && !p9::same_stat_records_except_atime(prior->bytes, data, entry.size);
        if (only_missing && prior && prior->observed >= observed) {
            // A direct stat can overtake a speculative parent scan. Keep the
            // newer wire record and timestamp if both saw the same revision.
            if (different) return false;
            Statement mark(impl_->db, "UPDATE metadata SET listed=1 WHERE scope=?1 AND path=?2 AND kind=0");
            mark.bind(1, item.scope);
            mark.bind(2, item.path);
            mark.step();
            modified = std::max(modified, prior->modified);
            continue;
        }
        if (prior && prior->observed > observed) return false;
        if (different) {
            changed = true;
            if (same_directory_access(*prior, entry, data))
                impl_->revise_directory(item);
            else
                impl_->drop_metadata(&item.export_id, item.path, &prior->stat.qid);
        }
        retire_bytes(item, &entry.stat);
        auto mtime = different ? std::max<uint64_t>(entry.stat.mtime, observed) :
                     prior ? std::max<uint64_t>(entry.stat.mtime, prior->modified) : entry.stat.mtime;
        modified = std::max(modified, mtime);
        updates.push_back({std::move(item), entry, mtime, kind == MetadataKind::Directory || (prior && prior->listed)});
    }
    // Clearing an old hard-link alias can remove another row in this same page.
    // Publish all new records together after the withdrawals.
    for (const auto& row : updates) {
        store(row.key, MetadataKind::Stat, row.modified, 0, row.listed,
              records.bytes.data() + row.entry.offset, row.entry.size, row.entry.stat);
    }
    if (kind == MetadataKind::Directory)
        store(key, kind, changed ? std::max(observed, modified) : modified, eof_count,
              false, records.bytes.data(), records.bytes.size(), {});
    impl_->confirm_ranges(key, kind);
    if (source == MetadataSource::WalkCheckedDirectory) impl_->confirm_walks(key, observed);
    return true;
}

bool CacheManager::confirm_directory(const CacheKey& key, int64_t observation, uint64_t observed, bool walk_checked,
                                     const MetadataImage& matched, uint64_t expected)
{
    Impl::WriterLock lock(*impl_, "writer (confirm directory)", key.path);
    if (!enabled()) return false;
    Transaction tx(impl_->db);
    if (!impl_->same_observation(key, MetadataKind::Directory, observation)) {
        // A failed walk can race this stamp. It rules out publishing a changed
        // scan, but is consistent with the exact image that already lacked the
        // name. A withdrawn proof, denial of access or invalidation wins.
        if (!walk_checked || expected != metadata_epoch()) return false;
        auto current = impl_->image(impl_->db, key, MetadataKind::Directory, matched.bytes.size());
        if (!current || !current->checked || !current->opened || current->observed > observed ||
            !p9::same_qid(current->stat.qid, matched.stat.qid) || current->bytes != matched.bytes) return false;
    }
    // A complete matching stamp establishes EOF independently of client msize.
    impl_->renew_metadata(key, MetadataKind::Directory, observed, UINT32_MAX);
    if (walk_checked) impl_->confirm_walks(key, observed);
    tx.commit();
    return true;
}

void CacheManager::forget_metadata(const CacheKey& key, uint64_t expected, MetadataKind kind,
                                  std::optional<int64_t> observation)
{
    Impl::WriterLock lock(*impl_, "writer (invalidate metadata)", key.path);
    if (!enabled()) return;
    WriteTransaction tx(impl_->db);
    if (observation ? !impl_->same_observation(key, kind, *observation) : expected != metadata_epoch()) return;
    const bool known = key.qid.type || key.qid.version || key.qid.path;
    impl_->drop_metadata(&key.export_id, key.path, known ? &key.qid : nullptr);
    auto file = impl_->record(key);
    if (file && file->validated)
        impl_->expire(tx, key, file->stat.qid);
    tx.commit();
    advance_metadata_epoch();
}

std::optional<WalkEvidence> CacheManager::walk_proof(const CacheKey& child, const Qid& parent, uint64_t expiry,
                                                    bool directory_prefix)
{
    if (!enabled()) return {};
    Impl::Reader read(*impl_);
    // A successful walk proves an intermediate directory even when the client
    // went straight to a deep folder without listing its ancestors. Prefer a
    // stat over a directory image, and use the shortest TTL if neither exists.
    // Prefer a listed child or its own opened directory image. A direct
    // walk + stat is also useful, but only on the attachment that walked it.
    const char* evidence = directory_prefix ?
        "LEFT JOIN metadata m ON m.scope=w.scope AND m.path=w.path AND m.kind="
        "(SELECT min(kind) FROM metadata WHERE scope=w.scope AND path=w.path) "
        "WHERE w.type=?5 AND (m.scope IS NULL OR (m.qpath=w.qpath AND m.version=w.version AND m.type=w.type))" :
        "JOIN metadata m ON m.scope=w.scope AND m.path=w.path AND "
        "(m.kind=0 OR (w.type=?5 AND m.kind=1 AND m.opened>0)) "
        "WHERE m.qpath=w.qpath AND m.version=w.version AND m.type=w.type";
    Statement q(read.db, std::string("SELECT w.type,w.version,w.qpath,w.observed,coalesce(m.modified,w.observed),m.listed,m.kind,"
                "(SELECT d.observation FROM metadata d WHERE m.listed=1 AND d.scope=w.scope AND d.path=m.parent "
                "AND d.kind=1 AND d.checked=1 AND d.qpath=w.parent_qpath AND d.version=w.parent_version) "
                "FROM walk_proofs w ") + evidence + " AND w.scope=?1 AND w.path=?2 "
                "AND w.parent_qpath=?3 AND w.parent_version=?4 ORDER BY m.listed DESC,m.kind DESC LIMIT 1");
    q.bind(1, child.scope);
    q.bind(2, child.path);
    q.bind(3, int64_t(parent.path));
    q.bind(4, parent.version);
    q.bind(5, p9::QTDIR);
    if (!q.step() || !q.number(3)) return {};
    return WalkEvidence{{uint8_t(q.number(0)), uint32_t(q.number(1)), uint64_t(q.number(2))},
                        metadata_fresh(q.number(3), q.number(4), expiry, now_seconds()), bool(q.number(5)),
                        !directory_prefix && !q.number(5) && q.number(6) == 0, q.optional_number(7)};
}

void CacheManager::save_walk(const Qid& parent, const std::vector<CacheKey>& children, uint64_t observed,
                             uint64_t expected)
{
    if (children.empty()) return;
    Impl::WriterLock lock(*impl_, "writer (save walk)", children.back().path);
    if (!enabled() || expected != metadata_epoch()) return;
    Transaction tx(impl_->db);
    Statement q(impl_->db, impl_->db->replace("walk_proofs",
                "scope,export_id,path,parent_qpath,parent_version,qpath,version,type,observed",
                "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)", "scope,path"));
    Qid directory = parent;
    for (const auto& child : children) {
        if (!valid_metadata_path(child.path) || writing(child)) return;
        q.reset();
        q.bind(1, child.scope); q.bind(2, child.export_id); q.bind(3, child.path);
        q.bind(4, int64_t(directory.path)); q.bind(5, directory.version);
        q.bind(6, int64_t(child.qid.path)); q.bind(7, child.qid.version); q.bind(8, child.qid.type);
        q.bind(9, observed);
        q.step();
        directory = child.qid;
    }
    if (expected != metadata_epoch()) return;
    tx.commit();
}

bool CacheManager::revoke_walk(const CacheKey& child, bool walk_checked)
{
    Impl::WriterLock lock(*impl_, "writer (revoke walk)", child.path);
    if (!enabled()) return false;
    Transaction tx(impl_->db);
    Statement q(impl_->db, "DELETE FROM walk_proofs WHERE scope=?1 AND path=?2");
    q.bind(1, child.scope);
    q.bind(2, child.path);
    q.step();
    bool revoked = impl_->db->changes() != 0;
    if (walk_checked) {
        // Always fence a changed scan that could introduce the denied name.
        // Only a denial of a known name contradicts the existing listing.
        Statement listed(impl_->db, "SELECT 1 FROM metadata WHERE scope=?1 AND path=?2 AND kind=0 AND listed=1");
        listed.bind(1, child.scope);
        listed.bind(2, child.path);
        revoked = listed.step() || revoked;
        Statement parent(impl_->db, std::string("UPDATE metadata SET observation=") + impl_->db->random_id() + ",checked=CASE WHEN ?3!=0 THEN 0 ELSE checked END "
            "WHERE scope=?1 AND path=?2 AND kind=1");
        parent.bind(1, child.scope); parent.bind(2, parent_path(child.path));
        parent.bind(3, int(revoked));
        parent.step();
    }
    tx.commit();
    return revoked;
}

bool CacheManager::indexed(const CacheKey& key)
{
    if (!enabled()) return false;
    Impl::Reader read(*impl_);
    return impl_->record(key, read.db).has_value();
}

CacheLookup CacheManager::lookup(const CacheKey& key, uint64_t expiry, ProxyStats& stats)
{
    Impl::Reader read(*impl_);
    Transaction tx(read.db, false);
    CacheLookup result{impl_->epoch(read.db), {}};
    auto r = impl_->record(key, read.db);
    result.indexed = bool(r);
    if (!r || r->stat.qid.path != key.qid.path) {
        stats.stat_cache_miss();
    } else if (!metadata_fresh(r->validated, std::max<uint64_t>(r->stat.mtime, r->changed),
                               expiry, now_seconds())) {
        stats.stat_cache_expired();
        // Expiry schedules a probe. Explicitly retired generations, zero
        // revisions and synchronous mode still require authoritative validation.
        if (expiry && r->validated && r->stat.qid.version)
            result.file = CachedFile{r->id, r->generation, r->stat, r->validated, r->changed};
    } else {
        stats.stat_cache_hit();
        result.file = CachedFile{r->id, r->generation, r->stat, r->validated, r->changed};
    }
    tx.commit();
    return result;
}

void CacheManager::observe_open(const CacheKey& key)
{
    {
        // Most opens confirm the cached QID. A WAL snapshot can answer
        // without waiting on unrelated writes to the cache.
        if (!enabled()) return;
        Impl::Reader read(*impl_);
        Transaction snapshot(read.db, false);
        auto r = impl_->record(key, read.db);
        if ((!r || !r->validated || p9::same_qid(r->stat.qid, key.qid)) &&
            !impl_->conflicting_alias(key, key.qid, read.db)) return;
    }

    Impl::WriterLock lock(*impl_, "writer (invalidate replaced file)", key.path);
    if (!enabled()) return;
    WriteTransaction tx(impl_->db);
    // Recheck both the pathname and aliases in the writer transaction.
    auto r = impl_->record(key);
    if (r && r->validated && !p9::same_qid(r->stat.qid, key.qid))
        impl_->expire(tx, key, r->stat.qid);
    if (impl_->conflicting_alias(key, key.qid))
        impl_->expire(tx, key, key.qid, Impl::Selection::Qid);
    tx.commit();
}

std::optional<CachedFile> CacheManager::validate(const CacheKey& key, const StatInfo& stat,
                                                  uint64_t expected_epoch, bool after_read)
{
    if (!valid_path(key.path) || key.qid.path != stat.qid.path ||
        stat.length > uint64_t(INT64_MAX)) return {};
    Impl::WriterLock lock(*impl_, "writer (validate file)", key.path);
    if (writing(key)) return {};
    WriteTransaction tx(impl_->db);
    auto old = impl_->record(key);
    if (!old || after_read) {
        // Discovering a sibling does not invalidate this file. A mutation or
        // manual invalidation still fences unknown paths and already-read bytes.
        Statement fence(impl_->db, "SELECT epoch FROM last_invalidation");
        fence.step();
        if (uint64_t(fence.number(0)) > expected_epoch) return {};
    }
    if (old && old->generation > expected_epoch) {
        // Another stat won. Use its published generation only if it independently
        // confirmed this revision. Its validation deadline remains authoritative.
        if (old->validated && p9::same_file_revision(old->stat, stat))
            return CachedFile{old->id, old->generation, old->stat, old->validated, old->changed};
        return {};
    }
    // A live fid can still name an unlinked file after another open established
    // its replacement. Its stat cannot reassign the current pathname's mirror.
    if (old && old->validated && old->stat.qid.path != stat.qid.path) return {};
    uint64_t now = now_seconds();
    uint64_t changed = old ? old->changed : 0;
    if (old && old->validated && (!p9::same_file_revision(old->stat, stat) || stat.qid.version == 0)) {
        if (!p9::same_file_revision(old->stat, stat)) changed = now;
        impl_->expire(tx, key, old->stat.qid);
    } else if (!old) {
        sql(impl_->db, "UPDATE state SET epoch=epoch+1");
    }
    if (impl_->conflicting_alias(key, stat.qid)) {
        changed = now;
        impl_->expire(tx, key, stat.qid, Impl::Selection::Qid);
    }
    Statement tree(impl_->db, impl_->db->insert_once("trees(scope,export_id) VALUES(?1,?2)", "id"));
    tree.bind(1, key.scope);
    tree.bind(2, key.export_id);
    tree.step();
    const std::string insert = "INSERT INTO files(tree,path,qpath,version,type,mode,mtime,size,"
        "validated,changed,generation) VALUES((SELECT id FROM trees WHERE scope=?1),?2,?3,?4,?5,?6,?7,?8,?9,?10,(SELECT epoch FROM state))";
    Statement update(impl_->db, insert + (impl_->db->mysql() ?
        " ON DUPLICATE KEY UPDATE qpath=?3,version=?4,type=?5,mode=?6,mtime=?7,size=?8,validated=?9,changed=?10" :
        " ON CONFLICT(tree,path) DO UPDATE SET qpath=excluded.qpath,version=excluded.version,"
        "type=excluded.type,mode=excluded.mode,mtime=excluded.mtime,size=excluded.size,"
        "validated=excluded.validated,changed=excluded.changed RETURNING id,generation"));
    update.bind(1, key.scope);
    update.bind(2, key.path);
    update.bind(3, int64_t(stat.qid.path));
    update.bind(4, stat.qid.version);
    update.bind(5, stat.qid.type);
    update.bind(6, stat.mode);
    update.bind(7, stat.mtime);
    update.bind(8, stat.length);
    update.bind(9, now);
    update.bind(10, changed);
    update.step();
    CachedFile result{0, 0, stat, now, changed};
    if (impl_->db->mysql()) {
        auto row = impl_->record(key);
        if (!row) throw std::runtime_error("file missing after database upsert");
        result.id = row->id;
        result.generation = row->generation;
    } else {
        result.id = update.number(0);
        result.generation = uint64_t(update.number(1));
        update.step();
    }
    tx.commit();
    return result;
}

LocalRead CacheManager::read(const CacheKey& key, const CachedFile& file, uint64_t offset, std::size_t count,
                             size_t local_window, std::shared_ptr<const LocalFile> handle)
{
    if (!enabled()) return {};
    if (auto queued = read_queued(file, offset, count); queued.data) return queued;
    LocalRead result;
    std::shared_lock<std::shared_timed_mutex> reader;
    UniqueFd fd; // Release the shared flock before another worker can start a write.
    bool check_blocks = false;
    if (!handle || !handle->covers(file, offset, count)) {
        std::optional<Record> r;
        std::shared_ptr<std::atomic<bool>> valid;
        uint64_t start = 0;
        auto snapshot = [&] {
            result = {};
            // Take the pin before starting the snapshot. Invalidation can
            // now proceed during the query and revoke the result in flight.
            {
                std::lock_guard pins(impl_->pin_mutex);
                if (impl_->retiring_revisions.count(file.id)) return false;
                valid = impl_->retiring_readers.count(file.id) ? nullptr : impl_->pin_readers(file.id);
            }
            Impl::Reader read(*impl_);
            Transaction tx(read.db, false);
            r = impl_->record(key, read.db);
            if (!r || !r->validated || r->id != file.id || r->generation != file.generation ||
                (valid && !*valid)) return false;
            result.valid = valid;
            result.same_generation = true;
            if (!count) {
                result.data.emplace();
                return false;
            }
            if (!valid) return false;
            Statement range(read.db, "SELECT \"end\",start FROM ranges WHERE file=?1 AND start<=?2 ORDER BY start DESC LIMIT 1");
            range.bind(1, file.id);
            range.bind(2, offset);
            if (!range.step() || uint64_t(range.number(0)) <= offset) return false;
            result.verified_end = range.number(0);
            start = range.number(1);
            return valid->load();
        };
        if (!snapshot()) return result;
        if (handle && handle->valid == valid && handle->id == file.id &&
            handle->generation == file.generation && !handle->check_blocks && !r->check_blocks) {
            // The same disk pin covers every immutable range of this inode.
            // A new fill can extend it without reopening or waiting for sync.
            handle->start = start;
            handle->end = result.verified_end;
        } else {
            handle.reset();
            // Published inodes are immutable. Only a staged file can be filled
            // or moved to its public name while we acquire its descriptor.
            if (r->staged) {
                auto waiting = std::chrono::steady_clock::now();
                reader = std::shared_lock(impl_->file_locks[file.id % impl_->file_locks.size()], std::defer_lock);
                if (!reader.try_lock()) {
                    if (auto queued = read_queued(file, offset, count); queued.data) return queued;
                    if (!reader.try_lock_for(std::chrono::milliseconds(5))) {
                        result.writer_busy = true;
                        return result;
                    }
                    // The writer may have published or replaced the file.
                    if (!snapshot()) return result;
                }
                local_lock_wait_ns_ += std::chrono::duration_cast<std::chrono::nanoseconds>(
                    std::chrono::steady_clock::now() - waiting).count();
            }
            // Invalidation revokes the snapshot even while the open is pending.
            auto dir = impl_->parent(r->tree, key.path, false);
            auto base = fs::path(key.path).filename();
            if (r->staged) {
                dir = partials(dir.get(), false);
                base = part_name(file.id);
            }
            fd.reset(open_readonly_at(dir.get(), base.c_str(),
                                      O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC, track_atime()));
            struct stat st {};
            if (flock(fd.get(), LOCK_SH | LOCK_NB) || fstat(fd.get(), &st) || !r->intact(st)) return result;
            check_blocks = r->check_blocks;
            if (local_window && file.stat.qid.version) {
                // Stores only fill holes. A pinned range remains immutable until
                // its token is revoked, even while another range is syncing on NFS.
                bool full = !start && result.verified_end == file.stat.length;
                if (full || !flock(fd.get(), LOCK_UN)) {
                    handle = std::make_shared<LocalFile>(LocalFile{
                        std::move(fd), r->id, r->generation, start, result.verified_end, valid, check_blocks});
                    if (reader.owns_lock()) reader.unlock();
                    if (full) ++local_file_opens_;
                    else ++local_partial_opens_;
                }
            }
        }
    }
    if (handle) {
        result.same_generation = true;
        result.verified_end = handle->end;
        result.valid = handle->valid;
        check_blocks = handle->check_blocks;
    }
    // Grow the window over any contiguous range. The range end below
    // still stops a partial read at the first hole.
    constexpr size_t small_window = 1024 * 1024;
    if (!handle || check_blocks)
        local_window = std::min(local_window, small_window);
    // The verified range still bounds the window and leaves holes untouched.
    if (file.stat.qid.version) count = std::max(count, local_window);
    count = std::min<uint64_t>(count, result.verified_end - std::min(result.verified_end, offset));
    int source = handle ? handle->fd.get() : fd.get();
    // A move that changed the inode left a candidate at the final name.
    // Read just the enclosing blocks. Only matching bytes enter the window.
    const uint64_t requested = offset;
    const auto wanted = count;
    std::vector<BlockHash> blocks;
    if (check_blocks && count && (!handle || offset + count > handle->checked_prefix)) {
        blocks = impl_->hashes(file.id, offset, offset + count);
        if (blocks.empty() || blocks.back().end > result.verified_end) {
            ++block_check_failures_;
            result.block_failed = true;
            return result;
        }
        offset = blocks.front().start;
        count = blocks.back().end - offset;
    }
    Bytes data(count);
    size_t done = 0;
    while (done < count) {
        auto start = std::chrono::steady_clock::now();
        auto n = pread(source, data.data()+done, count-done, offset+done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return result;
        local_pread_ns_ += std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now() - start).count();
        ++local_pread_calls_;
        local_pread_bytes_ += n;
        done += n;
    }
    if (!blocks.empty()) {
        uint64_t good = offset;
        for (const auto& block : blocks) {
            ++block_checks_;
            if (block_digest(data.data() + (block.start - offset), block.end - block.start) != block.digest) {
                ++block_check_failures_;
                break;
            }
            good = block.end;
        }
        if (good <= requested) {
            result.block_failed = true;
            return result;
        }
        // Once a sequential reader has proved the whole candidate, later
        // opens can trust the recorded identity. No per-block SQLite writes.
        if (handle && offset <= handle->checked_prefix) {
            handle->checked_prefix = std::max(handle->checked_prefix, good);
            if (handle->checked_prefix == file.stat.length) impl_->confirm_blocks(key, *handle);
        }
        data.resize(good - offset);
        data.erase(data.begin(), data.begin() + (requested - offset));
        if ((!local_window || !file.stat.qid.version) && data.size() > wanted) data.resize(wanted);
    }
    if (!*result.valid || !enabled()) return {};
    result.handle = std::move(handle);
    result.data = std::move(data);
    return result;
}

std::optional<CacheGap> CacheManager::next_gap(const CachedFile& file, uint64_t offset, uint64_t end, bool ahead)
{
    Impl::Reader read(*impl_);
    Transaction tx(read.db, false);
    Statement current(read.db, "SELECT imported FROM files WHERE id=?1 AND generation=?2 AND validated>0");
    current.bind(1, file.id);
    current.bind(2, file.generation);
    if (!current.step() || (ahead && current.number(0))) return {};
    auto gaps = impl_->gaps(file.id, offset, end, !ahead, read.db);
    if (!ahead || gaps.empty()) return gaps.empty() ? std::nullopt : std::optional{gaps.front()};
    std::lock_guard queued(impl_->writes_mutex);
    for (auto gap : gaps) {
        while (gap.offset < gap.end) {
            uint64_t covered = gap.offset, next = gap.end;
            for (const auto& write : impl_->writes) {
                if (!write.matches(file)) continue;
                if (write.offset <= gap.offset) covered = std::max(covered, write.end());
                else next = std::min(next, write.offset);
            }
            if (covered == gap.offset) return CacheGap{gap.offset, next};
            gap.offset = covered;
        }
    }
    return {};
}

std::shared_ptr<ImportFile> CacheManager::begin_import(const CacheKey& key, const CachedFile& file, uint64_t epoch,
                                                        bool optimistic)
{
    if (!enabled() || !valid_path(key.path) || !file.stat.length || !file.stat.qid.version ||
        file.stat.length > INT64_MAX || !is_regular_flat_file(file.stat) ||
        !p9::same_qid(file.stat.qid, key.qid)) return {};
    int64_t tree = 1;
    std::optional<Record> row;
    bool resuming = false;
    uint64_t verified = 0;
    {
        Impl::Reader read(*impl_);
        row = impl_->record(key, read.db);
        if (file.id && (!row || row->id != file.id || row->generation != file.generation)) return {};
        if (row) {
            if (row->staged && row->inode) return {};
            if (row->validated && !p9::same_file_revision(row->stat, file.stat)) return {};
            tree = row->tree;
            Statement ranges(read.db, "SELECT start,\"end\" FROM ranges WHERE file=?1 ORDER BY start LIMIT 1");
            ranges.bind(1, row->id);
            resuming = ranges.step();
            if (resuming && (!row->imported || (ranges.number(0) == 0 && uint64_t(ranges.number(1)) == file.stat.length)))
                return {};
            if (resuming) {
                Statement bytes(read.db, "SELECT sum(\"end\"-start) FROM ranges WHERE file=?1");
                bytes.bind(1, row->id);
                if (bytes.step()) verified = bytes.number(0);
            }
        } else {
            // The very first data access may come from a directory listing,
            // before validate() has assigned a mirror to this attachment.
            Statement scope(read.db, "SELECT id FROM trees WHERE scope=?1 UNION ALL "
                                           "SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM trees)");
            scope.bind(1, key.scope);
            if (!scope.step()) return {};
            tree = scope.number(0);
        }
    }
    auto dir = impl_->parent(tree, key.path, false);
    if (dir.get() < 0) return {};
    const auto name = fs::path(key.path).filename();
    struct stat st {};
    if (fstatat(dir.get(), name.c_str(), &st, AT_SYMLINK_NOFOLLOW) || !S_ISREG(st.st_mode) ||
        uint64_t(st.st_size) != file.stat.length) return {};
    UniqueFd fd(open_readonly_at(dir.get(), name.c_str(),
                                O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, track_atime()));
    if (fd.get() < 0 || fstat(fd.get(), &st) || !S_ISREG(st.st_mode) || uint64_t(st.st_size) != file.stat.length ||
        flock(fd.get(), LOCK_SH | LOCK_NB)) return {};
    if (resuming && !row->intact(st)) return {};
    auto source = file;
    std::shared_ptr<ImportStatus> status;
    if (optimistic) {
        // A listing can start a read before there is a file row. Establish
        // its generation before exposing any bytes, including to other fids.
        if (!source.id) {
            auto indexed = validate(key, file.stat, epoch, true);
            if (!indexed) return {};
            source = *indexed;
        }
        {
            std::lock_guard pins(impl_->pin_mutex);
            if (impl_->retiring_readers.count(source.id)) return {};
            auto& pin = impl_->readers[source.id].importing;
            status = pin.lock();
            if (status && status->mismatch) return {};
            if (!status || !status->valid) pin = status = std::make_shared<ImportStatus>();
        }
        Impl::Reader read(*impl_);
        auto current = impl_->record(key, read.db);
        if (!current || !current->validated || current->tree != tree || current->id != source.id ||
            current->generation != source.generation || current->staged || !status->valid ||
            !p9::same_file_revision(current->stat, source.stat) || writing(key)) return {};
        // A known change makes the former mirror ineligible for speculation.
        if (current->changed) return {};
    }
    // Classic 9P reports mtime in whole seconds, even when the local
    // filesystem records nanoseconds. Only trust a recognized standalone.
    bool matches = status && st.st_mtim.tv_sec == source.stat.mtime;
    auto candidate = std::make_shared<ImportFile>(ImportFile{std::move(fd), st, tree, key, source, epoch,
        verified, {matches ? "import" : "scan", key.path}, std::move(status), matches});
    if (!matches) candidate->activity.progress(verified, file.stat.length);
    return candidate;
}

std::optional<ImportRead> CacheManager::import_view(const ImportFile& candidate)
{
    auto status = candidate.status;
    if (!status || !status->valid || !enabled()) return {};
    UniqueFd fd(fcntl(candidate.fd.get(), F_DUPFD_CLOEXEC, 0));
    if (fd.get() < 0) return {};
    const auto& file = candidate.file;
    auto valid = std::shared_ptr<std::atomic<bool>>(status, &status->valid);
    auto handle = std::make_shared<LocalFile>(LocalFile{
        std::move(fd), file.id, file.generation, 0, file.stat.length, std::move(valid), false});
    return ImportRead{file, std::move(handle), std::move(status)};
}

void CacheManager::finish_import(const ImportFile& candidate)
{
    if (!candidate.status) return;
    if (candidate.verified == candidate.file.stat.length) candidate.status->complete = true;
    else candidate.status->valid = false;
}

bool CacheManager::import_by_mtime(ImportFile& candidate)
{
    if (!candidate.matches_mtime) return false;
    // Publish one whole-file range without opening a checksum attachment,
    // walking saved hashes or reading any payload beyond client demand.
    publish_import(candidate, 0, candidate.file.stat.length, {});
    return true;
}

bool CacheManager::has_import_hashes(const ImportFile& candidate)
{
    // An index can lose its ranges without losing the original fill hashes.
    // Those may have arbitrary boundaries. Use them only as a complete map.
    if (!candidate.file.id) return false;
    Impl::Reader read(*impl_);
    Statement rows(read.db, "SELECT start,\"end\",length(sha256) FROM block_hashes WHERE file=?1 ORDER BY start");
    rows.bind(1, candidate.file.id);
    uint64_t end = 0;
    while (rows.step()) {
        auto next = uint64_t(rows.number(1));
        if (uint64_t(rows.number(0)) != end || next <= end || next - end > kHashBlock ||
            rows.number(2) != stamp_size) return false;
        end = next;
    }
    return end == candidate.file.stat.length;
}

std::optional<CachedFile> CacheManager::import_blocks(ImportFile& candidate, uint64_t first, size_t count,
                                                       const Bytes& digests)
{
    auto& file = candidate.file;
    const auto& key = candidate.key;
    if (!enabled() || !count || count > kHashBatch) return {};
    const auto start = first * kHashBlock;
    const auto end = std::min(file.stat.length, (first + count) * kHashBlock);
    auto mismatch = [&] {
        if (candidate.status) {
            candidate.status->mismatch = true;
            candidate.status->valid = false;
        }
        console::log_line("cache import checksum mismatch: " + key.path);
        if (candidate.status) {
            // Preserve independently verified ranges, but never speculate
            // on the known-bad remainder again, even after restart.
            Impl::WriterLock lock(*impl_, "writer (reject import)", key.path);
            Statement changed(impl_->db, "UPDATE files SET changed=?1 WHERE id=?2 AND generation=?3 AND staged=0");
            changed.bind(1, now_seconds());
            changed.bind(2, file.id);
            changed.bind(3, file.generation);
            changed.step();
        }
        ++import_mismatches_;
    };
    if (digests.empty()) {
        auto saved = impl_->hashes(file.id, start, end);
        if (saved.empty() || saved.back().end < end || saved.back().end > file.stat.length) return {};
        Bytes buffer, digest(stamp_size);
        for (const auto& block : saved) {
            hash_extent(candidate.fd.get(), block.start, block.end - block.start, buffer, digest.data());
            if (digest != block.digest) {
                mismatch();
                return {};
            }
        }
    } else {
        auto local = hash_blocks(candidate.fd.get(), file.stat.length, first, count);
        if (local != digests) {
            mismatch();
            return {};
        }
    }
    return publish_import(candidate, start, end, digests);
}

std::optional<CachedFile> CacheManager::publish_import(ImportFile& candidate, uint64_t start, uint64_t end,
                                                       const Bytes& digests)
{
    auto& file = candidate.file;
    const auto& key = candidate.key;
    std::vector<BlockHash> hashes;
    for (size_t i = 0; i < digests.size() / stamp_size; ++i) {
        auto pos = start + i * kHashBlock;
        auto digest = digests.begin() + i * stamp_size;
        hashes.push_back({pos, std::min(pos + kHashBlock, end), Bytes(digest, digest + stamp_size)});
    }
    // No cache lock is held while either side reads or hashes the file.
    if (!file.id) {
        auto indexed = validate(key, file.stat, candidate.epoch, true);
        if (!indexed) return {};
        file = *indexed;
    }
    std::unique_lock writer(impl_->file_locks[file.id % impl_->file_locks.size()]);
    if (!enabled() || (candidate.status && !candidate.status->valid)) return {};
    auto dir = impl_->parent(candidate.tree, key.path, false);
    auto name = fs::path(key.path).filename();
    struct stat current {};
    if (fstatat(dir.get(), name.c_str(), &current, AT_SYMLINK_NOFOLLOW) ||
        !same_snapshot(candidate.initial, current) || !same_size_mtime(candidate.initial, current)) return {};

    // The per-file writer serializes fills. Count only newly covered bytes,
    // including after a restart or a seek into a previously imported range.
    uint64_t added = 0;
    {
        Impl::Reader read(*impl_);
        for (auto gap : impl_->gaps(file.id, start, end, false, read.db)) added += gap.end - gap.offset;
    }
    if (candidate.verified + added == file.stat.length && current.st_mtim.tv_sec != file.stat.mtime) {
        // Do this only after every byte matched. Use the locked descriptor
        // so a replacement can never receive the old file's timestamp.
        timespec times[2]{{0, UTIME_OMIT}, {time_t(file.stat.mtime), 0}};
        if (futimens(candidate.fd.get(), times)) {
            console::log_line("cannot set imported file mtime: " + key.path + ": " + std::strerror(errno));
        } else if (fstatat(dir.get(), name.c_str(), &current, AT_SYMLINK_NOFOLLOW) ||
                   !same_inode(candidate.initial, current) || current.st_size != candidate.initial.st_size ||
                   current.st_mtim.tv_sec != file.stat.mtime) return {};
    }
    Impl::WriterLock lock(*impl_, "writer (import file)", key.path);
    WriteTransaction tx(impl_->db);
    auto row = impl_->record(key);
    if (!enabled() || !row || row->tree != candidate.tree || !row->validated || row->id != file.id ||
        row->generation != file.generation || !p9::same_file_revision(file.stat, row->stat) ||
        (row->staged && row->inode)) return {};
    if (!row->imported || !row->intact(candidate.initial)) {
        Statement range(impl_->db, "SELECT 1 FROM ranges WHERE file=?1 LIMIT 1");
        range.bind(1, file.id);
        if (range.step()) return {}; // A normal fill won.
        if (candidate.matches_mtime || !digests.empty()) impl_->clear_ranges(file.id);
        impl_->retire_readers(tx, file.id, false, candidate.status);
    }
    bool full = impl_->publish_range(file.id, file.stat.length, start, end, hashes);
    impl_->set_location(file.id, false, current, false, false, true);
    tx.commit();
    imported_bytes_ += added;
    candidate.verified += added;
    candidate.activity.progress(candidate.verified, file.stat.length);
    if (full && added) ++imported_files_;
    return file;
}

void CacheManager::print_coverage(std::ostream& out, const std::string& path)
{
    if (!enabled()) { out << "disk cache disabled\n"; return; }
    Impl::WriterLock lock(*impl_, "writer (coverage query)", path);
    bool found = false;
    Statement directories(impl_->db, "SELECT t.id,d.observed,d.checked,d.eof_count,"
        "(SELECT count(*) FROM metadata m WHERE m.scope=d.scope AND m.parent=d.path "
        "AND m.path!=d.path AND m.kind=0 AND m.listed=1) FROM metadata d "
        "LEFT JOIN trees t ON t.scope=d.scope WHERE d.path=?1 AND d.kind=1 ORDER BY t.id");
    directories.bind(1, path);
    while (directories.step()) {
        found = true;
        if (auto tree = directories.number(0)) out << "tree " << tree << "  ";
        auto observed = uint64_t(directories.number(1));
        auto now = now_seconds();
        out << "directory  " << directories.number(4) << " entries  age " << now - std::min(observed, now)
            << "s  " << (directories.number(2) && directories.number(3) >= 2 + UINT16_MAX ?
                         "walk-checked" : "unchecked") << '\n';
    }
    Statement q(impl_->db, "SELECT tree,size,validated,staged,coalesce(sum(\"end\"-start),0),files.id,dev,ino,ctime,ns,"
                           "staged!=0 AND part_writer=?2,mtime,count(start),min(start),max(\"end\"),check_blocks,imported "
                           "FROM files LEFT JOIN ranges ON files.id=ranges.file "
                           "WHERE path=?1 AND (files.type & ?3)=0 GROUP BY files.id ORDER BY tree");
    q.bind(1, path);
    q.bind(2, impl_->writer);
    q.bind(3, p9::QTDIR);
    while (q.step()) {
        found = true;
        auto covered = q.number(4), size = q.number(1);
        if (q.number(2) && covered && valid_path(path)) {
            auto dir = impl_->parent(q.number(0), path, false);
            auto name = fs::path(path).filename();
            if (q.number(3)) {
                dir = partials(dir.get(), false);
                name = part_name(q.number(5));
            }
            const char* issue = nullptr;
            struct stat st {};
            if (fstatat(dir.get(), name.c_str(), &st, AT_SYMLINK_NOFOLLOW)) issue = "local file unavailable";
            else if (!S_ISREG(st.st_mode) || st.st_size != size) issue = "local type or size changed";
            else if (int64_t(st.st_dev) != q.number(6) || int64_t(st.st_ino) != q.number(7)) issue = "local identity changed";
            else if (!cache_time_matches(st, q.number(8), q.number(9), q.number(10), q.number(11)))
                issue = q.number(10) ? "local mtime changed" : "local ctime changed";
            if (issue) {
                out << "tree " << q.number(0) << "  " << issue << "  " << covered << " / " << size << " indexed bytes\n";
                continue;
            }
        }
        out << "tree " << q.number(0) << "  "
            << (!q.number(2) ? "invalidated" : covered != size ? "partial" :
                q.number(3) ? "complete (staged)" : "complete")
            << "  " << covered << " / " << size
            << (q.number(15) ? " indexed bytes (SHA-256 checked on read)" : " verified bytes");
        if (q.number(16) && covered) out << " (imported)";
        if (covered && covered < size)
            out << "  ranges=" << q.number(12) << " first=" << q.number(13) << " end=" << q.number(14);
        out << '\n';
    }
    if (!found) out << "unindexed path\n";
}

// An older release may have left a completed mirror with its staging inode
// in SQLite. Once that descriptor is gone, use a checksum from the source.
void CacheManager::rebind(int64_t tree, const std::string& path, const std::string& digest)
{
    if (!enabled() || !valid_path(path)) throw std::runtime_error("unavailable cache or invalid path");
    if (digest.size() != 64 || digest.find_first_not_of("0123456789abcdef") != std::string::npos)
        throw std::runtime_error("expected a lowercase SHA-256 checksum from the source file");
    const std::string complete = "tree=?1 AND path=?2 AND validated>0 AND staged=0 AND ino!=0 "
        "AND EXISTS (SELECT 1 FROM ranges WHERE file=files.id AND start=0 AND \"end\"=files.size)";
    int64_t id, generation, size;
    {
        Impl::WriterLock lock(*impl_, "writer (look up rebind)", path);
        Statement row(impl_->db, "SELECT id,generation,size FROM files WHERE " + complete);
        row.bind(1, tree);
        row.bind(2, path);
        if (!row.step()) throw std::runtime_error("no completed published cache entry for this tree and path");
        id = row.number(0);
        generation = row.number(1);
        size = row.number(2);
    }
    auto dir = impl_->parent(tree, path, false);
    auto name = fs::path(path).filename();
    UniqueFd candidate(open_readonly_at(dir.get(), name.c_str(),
                                       O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, track_atime()));
    system_check(candidate.get() >= 0, "open published file");
    struct stat before {}, after {};
    system_check(flock(candidate.get(), LOCK_SH | LOCK_NB) == 0 && fstat(candidate.get(), &before) == 0,
                 "inspect published file");
    if (!S_ISREG(before.st_mode) || before.st_size != size || file_sha256(candidate.get(), size) != digest)
        throw std::runtime_error("published file does not match the source checksum and size");
    Impl::WriterLock lock(*impl_, "writer (rebind file)", path);
    WriteTransaction tx(impl_->db);
    dir = impl_->parent(tree, path, false);
    if (fstatat(dir.get(), name.c_str(), &after, AT_SYMLINK_NOFOLLOW) || !same_snapshot(before, after))
        throw std::runtime_error("published file changed during verification");
    Statement current(impl_->db, "SELECT 1 FROM files WHERE " + complete + " AND id=?3 AND generation=?4");
    current.bind(1, tree); current.bind(2, path);
    current.bind(3, id); current.bind(4, generation);
    if (!current.step()) throw std::runtime_error("cache entry changed during verification");
    impl_->set_location(id, false, after);
    impl_->retire_readers(tx, id);
    tx.commit();
}

bool CacheManager::write_queue_has_room(size_t count) const
{
    std::lock_guard lock(impl_->writes_mutex);
    return impl_->writes.size() < write_queue_entries && count <= write_queue_limit - impl_->queued_bytes;
}

size_t CacheManager::queued_write_bytes() const
{
    std::lock_guard lock(impl_->writes_mutex);
    return impl_->queued_bytes;
}

bool CacheManager::queue_write(const CacheKey& key, const CachedFile& file, uint64_t offset,
                               const unsigned char* bytes, size_t count)
{
    if (!file.id || !count || offset > file.stat.length || count > file.stat.length - offset ||
        count > write_queue_limit || !enabled()) return false;
    std::shared_ptr<const std::atomic<bool>> valid;
    {
        std::lock_guard pins(impl_->pin_mutex);
        // Staging and publication can replace the disk inode without
        // invalidating independently verified bytes in this generation.
        if (impl_->retiring_revisions.count(file.id)) return false;
        valid = impl_->pin_readers(file.id, true);
    }
    {
        Impl::Reader read(*impl_);
        Statement row(read.db, "SELECT 1 FROM files WHERE id=?1 AND generation=?2 AND validated>0");
        row.bind(1, file.id);
        row.bind(2, file.generation);
        if (!row.step()) return false;
    }
    std::lock_guard lock(impl_->writes_mutex);
    if (!*valid || impl_->stop_writes || count > write_queue_limit - impl_->queued_bytes) return false;
    // Merge neighbouring arrivals while they are still queued. Another file's
    // writer may already be syncing, so search past unrelated entries.
    auto last = std::find_if(impl_->writes.rbegin(), impl_->writes.rend(), [&](const auto& write) {
        return write.matches(file) && !write.writing && write.end() == offset;
    });
    if (last != impl_->writes.rend() && last->bytes.size() + count <= write_batch_limit) {
        last->bytes.insert(last->bytes.end(), bytes, bytes + count);
    } else {
        if (impl_->writes.size() >= write_queue_entries) return false;
        if (impl_->writers.size() < std::min(write_workers, impl_->writes.size() + 1))
            impl_->writers.emplace_back([this] { write_cache(); });
        impl_->writes.push_back({key, file, offset, Bytes(bytes, bytes + count), std::move(valid)});
    }
    impl_->queued_bytes += count;
    impl_->writes_ready.notify_one();
    return true;
}

LocalRead CacheManager::read_queued(const CachedFile& file, uint64_t offset, size_t count)
{
    if (!count || !enabled()) return {};
    std::lock_guard lock(impl_->writes_mutex);
    Bytes bytes;
    std::shared_ptr<const std::atomic<bool>> valid;
    uint64_t end = offset;
    while (bytes.size() < count) {
        auto pos = offset + bytes.size();
        auto part = std::find_if(impl_->writes.begin(), impl_->writes.end(), [&](const auto& write) {
            return write.offset <= pos && pos < write.end() && write.matches(file);
        });
        if (part == impl_->writes.end() || (valid && part->valid != valid)) return {};
        valid = part->valid;
        end = part->end();
        auto start = part->bytes.begin() + (pos - part->offset);
        bytes.insert(bytes.end(), start, start + std::min<uint64_t>(count - bytes.size(), end - pos));
    }
    if (!*valid) return {};
    return {std::move(bytes), true, end, {}, std::move(valid)};
}

void CacheManager::write_cache()
{
    for (;;) {
        std::unique_lock lock(impl_->writes_mutex);
        auto next = impl_->writes.end();
        impl_->writes_ready.wait(lock, [&] {
            next = std::find_if(impl_->writes.begin(), impl_->writes.end(), [&](const auto& job) {
                return !impl_->writing_files.count(job.file.id);
            });
            return next != impl_->writes.end() || (impl_->stop_writes && impl_->writes.empty());
        });
        if (next == impl_->writes.end()) return;
        next->writing = true;
        impl_->writing_files.insert(next->file.id);
        lock.unlock();
        try {
            if (*next->valid) {
                console::Activity activity("cache write", next->key.path, next->offset, next->bytes.size());
                auto started = std::chrono::steady_clock::now();
                auto written = store(next->key, next->file, next->offset, next->bytes);
                console::trace_wait("cache", -1, p9::kNoTag, "cache-write", started, "slow", next->offset);
                if (written) written_bytes_ += *written;
            }
        } catch (const std::exception& ex) {
            console::log_line(std::string("cache fill skipped: ") + ex.what());
        }
        lock.lock();
        impl_->queued_bytes -= next->bytes.size();
        impl_->writing_files.erase(next->file.id);
        impl_->writes.erase(next);
        impl_->writes_ready.notify_all();
    }
}

std::optional<size_t> CacheManager::store(const CacheKey& key, const CachedFile& file, uint64_t offset,
                                          const Bytes& data)
{
    if (!enabled() || data.empty() || offset > file.stat.length || data.size() > file.stat.length-offset)
        return {};
    // Serialize writes to the same mirror, without holding the metadata lock.
    std::unique_lock writer(impl_->file_locks[file.id % impl_->file_locks.size()]);
    UniqueFd fd, dir, parts;
    const auto base = fs::path(key.path).filename();
    const auto part = part_name(file.id);
    struct stat st {};
    std::optional<Record> r;
    std::vector<CacheGap> gaps;
    {
        Impl::Reader read(*impl_);
        Transaction snapshot(read.db, false);
        r = impl_->record(key, read.db);
        if (!r || !r->validated || r->id != file.id || r->generation != file.generation) return {};
        // Fills can overlap on the wire. Write only holes that remain after
        // taking the writer lock, so pinned ranges cannot change under readers.
        if (r->staged) gaps = impl_->gaps(file.id, offset, offset + data.size(), false, read.db);
    }
    dir = impl_->parent(r->tree, key.path, true);
    system_check(dir.get() >= 0, "open cache parent");
    parts = partials(dir.get(), true);
    system_check(parts.get() >= 0, "open partial cache directory");
    if (r->staged) {
        fd.reset(openat(parts.get(), part.c_str(), O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
        system_check(fd.get() >= 0 || errno == ENOENT, "open staged cache file");
        if (fd.get() >= 0 && flock(fd.get(), LOCK_EX | LOCK_NB)) return {};
        if (fd.get() >= 0) system_check(fstat(fd.get(), &st) == 0, "stat staged cache file");
    } else if (r->inode && fstatat(dir.get(), base.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0 && r->intact(st)) {
        // Published mirrors are read-only. A late fill may already be covered.
        Impl::Reader read(*impl_);
        Statement covered(read.db, "SELECT 1 FROM ranges WHERE file=?1 AND start<=?2 AND \"end\">=?3");
        covered.bind(1, file.id);
        covered.bind(2, offset);
        covered.bind(3, offset + data.size());
        if (covered.step()) return {};
    }
    const bool created = fd.get() < 0 || !r->intact(st);
    if (created) {
        // Only replacement needs to retire the previous inode and range map.
        // Recheck the generation after the unlocked filesystem operations.
        Impl::WriterLock lock(*impl_, "writer (replace partial file)", key.path);
        WriteTransaction tx(impl_->db);
        auto current = impl_->record(key);
        if (!current || !current->validated || current->id != file.id || current->generation != file.generation ||
            current->inode != r->inode || current->device != r->device) return {};
        impl_->retire_readers(tx, file.id);
        impl_->clear_ranges(file.id);
        gaps = {{offset, offset + data.size()}};
        // Create under its lasting private name. A staging descriptor
        // opened under a temporary name can retain a path-derived inode.
        system_check(unlinkat(parts.get(), part.c_str(), 0) == 0 || errno == ENOENT, "retire old partial");
        fd.reset(openat(parts.get(), part.c_str(), O_CREAT | O_EXCL | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0644));
        system_check(fd.get() >= 0, "create cache file");
        system_check(flock(fd.get(), LOCK_EX | LOCK_NB) == 0 && ftruncate(fd.get(), file.stat.length) == 0,
                     "stage partial download");
        system_check(fstat(fd.get(), &st) == 0, "stat cache file");
        impl_->set_location(file.id, true, st);
        tx.commit();
        if (r->staged && r->inode) ++partial_resets_;
    } else if (r->active_part && (st.st_ctim.tv_sec != r->ctime || st.st_ctim.tv_nsec != r->ctime_ns)) {
        ++partial_ctime_changes_;
    }
    // Metadata requests can continue during disk I/O. Invalidating this inode
    // retires its generation, and the second transaction rejects late completions.
    if (created) system_check(fsync(parts.get()) == 0 && fsync(dir.get()) == 0, "sync partial cache directory");
    if (gaps.empty()) return 0;
    size_t written = 0;
    std::vector<BlockHash> hashes;
    for (const auto& gap : gaps) {
        for (auto pos = gap.offset; pos < gap.end;) {
            auto stop = std::min(gap.end, pos + kHashBlock);
            hashes.push_back({pos, stop, block_digest(data.data() + (pos - offset), stop - pos)});
            pos = stop;
        }
        for (auto pos = gap.offset; pos < gap.end;) {
            auto n = pwrite(fd.get(), data.data() + (pos - offset), gap.end - pos, pos);
            if (n < 0 && errno == EINTR) continue;
            system_check(n > 0, "write cache data");
            pos += n;
            written += n;
        }
    }
    timespec times[2]{{0, UTIME_OMIT}, {time_t(file.stat.mtime), 0}};
    system_check(futimens(fd.get(), times) == 0 && fdatasync(fd.get()) == 0 &&
                 fstat(fd.get(), &st) == 0, "sync cache data");
    // Close can finish writeback and change ctime. Sample the reopened name
    // before taking the database writer lock to publish the new range.
    system_check(close(fd.release()) == 0, "close cache data");
    struct stat on_disk {};
    if (st.st_size < 0 || uint64_t(st.st_size) != file.stat.length ||
        st.st_mtim.tv_sec != file.stat.mtime || st.st_mtim.tv_nsec != 0 ||
        fstatat(parts.get(), part.c_str(), &on_disk, AT_SYMLINK_NOFOLLOW) ||
        !same_inode(st, on_disk) || !same_size_mtime(st, on_disk)) return {};
    UniqueFd pinned;
    struct stat source {}, moved {};
    {
        Impl::WriterLock lock(*impl_, "writer (publish file range)", key.path);
        Transaction tx(impl_->db);
        auto current = impl_->record(key);
        if (!current || !current->validated || current->id != file.id ||
            current->generation != file.generation || !current->owns(st)) return {};
        // The hashes and range map must describe the same durable snapshot.
        bool full = impl_->publish_range(file.id, file.stat.length, offset, offset + data.size(), hashes);
        impl_->set_location(file.id, true, on_disk, true, current->check_blocks);
        tx.commit();
        if (!full) return written;

        // Serialize the rename with invalidation. Leave the complete staged
        // record in SQLite until both directories are durable so startup can
        // recover either name if the process exits during publication.
        pinned.reset(openat(parts.get(), part.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
        if (fstat(pinned.get(), &source) || !same_inode(source, on_disk) || !same_size_mtime(source, on_disk) ||
            !move_without_replacing(parts.get(), part, dir.get(), base.string())) return written;
        if (!current->check_blocks && !fstatat(dir.get(), base.c_str(), &moved, AT_SYMLINK_NOFOLLOW) &&
            same_inode(source, moved) && same_size_mtime(source, moved))
            impl_->publishing.emplace(file.id, moved);
    }
    // The per-file lock and pin survive the sync. An invalidation can still
    // revoke this generation and unlink the owned name while we're waiting.
    int sync_error = (fsync(dir.get()) || fsync(parts.get())) ? errno : 0;
    bool present = fstatat(dir.get(), base.c_str(), &on_disk, AT_SYMLINK_NOFOLLOW) == 0;
    Impl::WriterLock lock(*impl_, "writer (publish complete file)", key.path);
    bool owned = impl_->publishing.erase(file.id);
    if (sync_error) throw std::system_error(sync_error, std::generic_category(), "sync complete download");
    if (!present || !S_ISREG(on_disk.st_mode) || !same_size_mtime(source, on_disk)) return written;

    WriteTransaction publish(impl_->db);
    auto complete = impl_->record(key);
    if (!complete || !complete->validated || complete->id != file.id || complete->generation != file.generation ||
        !complete->staged || !complete->owns(source)) return written;
    // A different inode or a change during the sync must prove its blocks
    // at read time. Never scan the source or destination during publication.
    bool check = !owned || !same_snapshot(moved, on_disk);
    if (check) impl_->retire_readers(publish, file.id);
    impl_->set_location(file.id, false, on_disk, false, check);
    publish.commit();
    return written;
}

void CacheManager::modified(const CacheKey& key, std::optional<uint64_t> expected_generation)
{
    invalidate(key, expected_generation, nullptr);
}

void CacheManager::invalidate(const CacheKey& key, std::optional<uint64_t> expected_generation, WriteGuard* guard)
{
    Impl::WriterLock lock(*impl_, "writer (invalidate changed file)", key.path);
    WriteTransaction tx(impl_->db);
    if (expected_generation) {
        auto record = impl_->record(key);
        if (*expected_generation) {
            if (!record || record->generation != *expected_generation) return;
        } else {
            // A fill started from listing metadata has no generation yet.
            // Never let its late failure evict a newer occupant of the path.
            if (record && record->validated && !p9::same_qid(record->stat.qid, key.qid)) return;
            auto image = impl_->image(impl_->db, key, MetadataKind::Stat, UINT16_MAX);
            if (image && !p9::same_qid(image->stat.qid, key.qid)) return;
        }
    }
    impl_->drop_metadata(&key.export_id, key.path, &key.qid);
    auto selection = (key.qid.type & p9::QTDIR) ? Impl::Selection::Subtree : Impl::Selection::PathAndQid;
    impl_->expire(tx, key, key.qid, selection);
    int64_t marker = 0;
    if (guard) {
        Statement add(impl_->db, std::string("INSERT INTO pending_writes(export_id,qpath,path) VALUES(?1,?2,?3)") +
                                  (impl_->db->mysql() ? "" : " RETURNING id"));
        add.bind(1, key.export_id);
        add.bind(2, int64_t(key.qid.path));
        add.bind(3, key.path);
        add.step();
        if (impl_->db->mysql()) {
            Statement last(impl_->db, "SELECT LAST_INSERT_ID()");
            last.step();
            marker = last.number(0);
        } else {
            marker = add.number(0);
            add.step();
        }
    }
    tx.commit();
    if (guard) guard->marker = marker;
    advance_metadata_epoch();
}

bool CacheManager::invalidate_path(const std::string& path, std::string& error)
{
    if (!enabled() || !valid_path(path)) {
        error = enabled() ? "invalid cache path" : "cache is disabled";
        return false;
    }
    try {
        Impl::WriterLock lock(*impl_, "writer (invalidate path)", path);
        WriteTransaction tx(impl_->db);
        impl_->drop_metadata(nullptr, path, nullptr);
        impl_->expire_path(tx, path);
        impl_->resolve(tx, path);
        advance_metadata_epoch();
        return true;
    } catch (const std::exception& ex) { error = ex.what(); return false; }
}

bool CacheManager::invalidate_all(std::string& error)
{
    if (!enabled()) { error = "cache is disabled"; return false; }
    try {
        Impl::WriterLock lock(*impl_, "writer (invalidate all)");
        WriteTransaction tx(impl_->db);
        sql(impl_->db, "DELETE FROM metadata; DELETE FROM walk_proofs;");
        impl_->expire_selected(tx, true);
        impl_->resolve(tx);
        advance_metadata_epoch();
        return true;
    } catch (const std::exception& ex) { error = ex.what(); return false; }
}

RuntimeConfig::RuntimeConfig(std::size_t readahead, uint64_t stat_expiry)
    : readahead_(readahead), stat_expiry_(stat_expiry)
{
}

std::size_t RuntimeConfig::readahead() const
{
    return readahead_.load();
}

void RuntimeConfig::set_readahead(std::size_t value)
{
    readahead_.store(value);
}

uint64_t RuntimeConfig::stat_expiry() const
{
    return stat_expiry_.load();
}

void RuntimeConfig::set_stat_expiry(uint64_t value)
{
    stat_expiry_.store(value);
}

void ProxyStats::add_server_read(uint64_t value)
{
    server_read_bytes_.fetch_add(value);
}

void ProxyStats::add_client_read(uint64_t value)
{
    client_read_bytes_.fetch_add(value);
}

void ProxyStats::add_cache_read(uint64_t value)
{
    cache_read_bytes_.fetch_add(value);
}

void ProxyStats::cache_hit()
{
    cache_hits_.fetch_add(1);
}

void ProxyStats::cache_miss()
{
    cache_misses_.fetch_add(1);
}

void ProxyStats::stat_cache_hit()
{
    stat_cache_hits_.fetch_add(1);
}

void ProxyStats::stat_cache_miss()
{
    stat_cache_misses_.fetch_add(1);
}

void ProxyStats::stat_cache_expired()
{
    stat_cache_expired_.fetch_add(1);
}

void ProxyStats::invalidation()
{
    invalidations_.fetch_add(1);
}

StatsSnapshot ProxyStats::snapshot() const
{
    StatsSnapshot out;
    out.server_read_bytes = server_read_bytes_.load();
    out.client_read_bytes = client_read_bytes_.load();
    out.cache_read_bytes = cache_read_bytes_.load();
    out.cache_hits = cache_hits_.load();
    out.cache_misses = cache_misses_.load();
    out.stat_cache_hits = stat_cache_hits_.load();
    out.stat_cache_misses = stat_cache_misses_.load();
    out.stat_cache_expired = stat_cache_expired_.load();
    out.directory_cache_hits = directory_cache_hits_.load();
    out.walk_cache_hits = walk_cache_hits_.load();
    out.walk_readahead_requests = walk_readahead_requests_.load();
    out.directory_upstream_reads = directory_upstream_reads_.load();
    out.invalidations = invalidations_.load();
    return out;
}

ProxyServer::ProxyServer(std::string cache_root,
                         std::size_t readahead,
                         uint64_t stat_expiry,
                         bool cache_listings, bool track_atime, db::Settings settings)
    : config_(readahead, stat_expiry), cache_(std::move(cache_root), track_atime, std::move(settings)), cache_listings_(cache_listings)
{
}

bool ProxyServer::cache_enabled() const
{
    return cache_.enabled();
}

const std::string& ProxyServer::cache_root() const
{
    return cache_.root();
}

std::size_t ProxyServer::readahead() const
{
    return config_.readahead();
}

void ProxyServer::set_readahead(std::size_t value)
{
    config_.set_readahead(value);
}

uint64_t ProxyServer::stat_expiry() const
{
    return config_.stat_expiry();
}

void ProxyServer::set_stat_expiry(uint64_t value)
{
    config_.set_stat_expiry(value);
    if (!value) expire_listings();
}

void ProxyServer::expire_listings()
{
    last_listing_change_ = now_seconds();
    cache_.advance_metadata_epoch();
}

bool ProxyServer::invalidate_path(const std::string& remote_path,
                                  std::string& error)
{
    bool memory_only = cache_listings_ && cache_.root().empty();
    bool ok = memory_only ? valid_path(remote_path) : cache_.invalidate_path(remote_path, error);
    if (ok) {
        expire_listings();
        stats_.invalidation();
    } else if (error.empty()) {
        error = "invalid cache path";
    }
    return ok;
}

bool ProxyServer::invalidate_all(std::string& error)
{
    bool ok = (cache_listings_ && cache_.root().empty()) || cache_.invalidate_all(error);
    if (ok) {
        expire_listings();
        stats_.invalidation();
    }
    return ok;
}

void ProxyServer::add_server_read(uint64_t value)
{
    stats_.add_server_read(value);
}

void ProxyServer::add_client_read(uint64_t value)
{
    stats_.add_client_read(value);
}

void ProxyServer::add_cache_read(uint64_t value)
{
    stats_.add_cache_read(value);
}

void ProxyServer::cache_hit()
{
    stats_.cache_hit();
}

void ProxyServer::cache_miss()
{
    stats_.cache_miss();
}

StatsSnapshot ProxyServer::stats_snapshot() const
{
    auto snapshot = stats_.snapshot();
    snapshot.cache_write_bytes = cache_.written_bytes();
    return snapshot;
}

void ProxyServer::print_stats(std::ostream& out) const
{
    StatsSnapshot snapshot = stats_snapshot();
    uint64_t cache_requests = snapshot.cache_hits + snapshot.cache_misses;
    double hit_rate = cache_requests == 0
                          ? 0.0
                          : (100.0 * static_cast<double>(snapshot.cache_hits) /
                             static_cast<double>(cache_requests));
    double byte_hit_rate =
        snapshot.client_read_bytes == 0
            ? 0.0
            : (100.0 * static_cast<double>(snapshot.cache_read_bytes) /
               static_cast<double>(snapshot.client_read_bytes));

    out << "bytes_read_from_server " << snapshot.server_read_bytes << '\n';
    out << "readahead_bytes " << readahead_bytes_.load() << '\n';
    out << "readahead_waits " << readahead_waits_.load() << '\n';
    out << "readahead_wait_us " << readahead_wait_us_.load() << '\n';
    out << "readahead_stall_retries " << readahead_stall_retries_.load() << '\n';
    out << "bytes_read_by_client " << snapshot.client_read_bytes << '\n';
    out << "cached_bytes_read " << snapshot.cache_read_bytes << '\n';
    out << "cached_bytes_written " << snapshot.cache_write_bytes << '\n';
    out << "cache_write_queue_bytes " << cache_.queued_write_bytes() << '\n';
    out << "unresolved_writes " << cache_.unresolved_writes() << '\n';
    out << "imported_bytes " << cache_.imported_bytes() << '\n';
    out << "imported_files " << cache_.imported_files() << '\n';
    out << "import_mismatches " << cache_.import_mismatches() << '\n';
    out << "partial_ctime_changes " << cache_.partial_ctime_changes() << '\n';
    out << "partial_resets " << cache_.partial_resets() << '\n';
    out << "local_file_opens " << cache_.local_file_opens() << '\n';
    out << "local_partial_opens " << cache_.local_partial_opens() << '\n';
    out << "local_lock_wait_us " << cache_.local_lock_wait_us() << '\n';
    out << "block_checks " << cache_.block_checks() << '\n';
    out << "block_check_failures " << cache_.block_check_failures() << '\n';
    out << "local_buffer_hits " << local_buffer_hits_.load() << '\n';
    out << "local_pread_calls " << cache_.local_pread_calls() << '\n';
    out << "local_pread_bytes " << cache_.local_pread_bytes() << '\n';
    out << "local_pread_us " << cache_.local_pread_us() << '\n';
    out << "cache_hits " << snapshot.cache_hits << '\n';
    out << "cache_misses " << snapshot.cache_misses << '\n';
    out << "hit_rate " << std::fixed << std::setprecision(2) << hit_rate
        << "%\n";
    out << "byte_hit_rate " << std::fixed << std::setprecision(2)
        << byte_hit_rate << "%\n";
    out << "stat_cache_hits " << snapshot.stat_cache_hits << '\n';
    out << "stat_cache_misses " << snapshot.stat_cache_misses << '\n';
    out << "stat_cache_expired " << snapshot.stat_cache_expired << '\n';
    out << "sqlite_metadata_hits " << sqlite_metadata_hits_.load() << '\n';
    out << "listing_stat_hits " << listing_stat_hits_.load() << '\n';
    out << "negative_walk_hits " << negative_walk_hits_.load() << '\n';
    out << "upstream_walks " << upstream_walks_.load() << '\n';
    out << "upstream_walk_failures " << upstream_walk_failures_.load() << '\n';
    out << "metadata_probes " << metadata_probes_.load() << '\n';
    out << "metadata_stamp_checks " << metadata_stamp_checks_.load() << '\n';
    out << "metadata_stamp_hits " << metadata_stamp_hits_.load() << '\n';
    out << "metadata_probe_errors " << metadata_probe_errors_.load() << '\n';
    out << "directory_cache_hits " << snapshot.directory_cache_hits << '\n';
    out << "directory_open_cache_hits " << directory_open_cache_hits_.load() << '\n';
    out << "walk_cache_hits " << snapshot.walk_cache_hits << '\n';
    out << "walk_readahead_requests " << snapshot.walk_readahead_requests << '\n';
    out << "directory_upstream_reads " << snapshot.directory_upstream_reads << '\n';
    out << "invalidations " << snapshot.invalidations << '\n';
    out << "readahead " << readahead() << '\n';
    out << "stat_expiry " << stat_expiry() << '\n';
    out << "db_backend " << (cache_.root().empty() ? "disabled" : cache_.backend_name()) << '\n';
    out << "cache_root "
        << (cache_enabled() ? cache_root() : std::string("<disabled>"))
        << '\n';
    out.flush();
}

} // namespace p9proxy
