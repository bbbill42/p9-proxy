#ifndef P9_PROXY_CACHE_H
#define P9_PROXY_CACHE_H

#include "p9.h"
#include "db.h"

#include <atomic>
#include <cstdint>
#include <iosfwd>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace p9proxy {

constexpr std::size_t kDefaultReadahead = 64 * 1024 * 1024;
constexpr uint64_t kDefaultStatExpiry = 5 * 60;
constexpr uint64_t kNegativeWalkExpiry = 5;

struct StatsSnapshot {
    uint64_t server_read_bytes = 0;
    uint64_t client_read_bytes = 0;
    uint64_t cache_read_bytes = 0;
    uint64_t cache_write_bytes = 0;
    uint64_t cache_hits = 0;
    uint64_t cache_misses = 0;
    uint64_t stat_cache_hits = 0;
    uint64_t stat_cache_misses = 0;
    uint64_t stat_cache_expired = 0;
    uint64_t directory_cache_hits = 0;
    uint64_t walk_cache_hits = 0;
    uint64_t walk_readahead_requests = 0;
    uint64_t directory_upstream_reads = 0;
    uint64_t invalidations = 0;
};

uint64_t now_seconds();
bool metadata_fresh(uint64_t observed, uint64_t modified, uint64_t cap, uint64_t now);

struct CacheKey {
    std::string export_id;
    std::string scope;
    std::string path;
    Qid qid;
};

enum class MetadataKind { Stat, Directory };
enum class MetadataSource { Fid, WalkedPath, WalkCheckedDirectory };
enum class CachedAbsence { Unproven, Expired, Confirmed };

struct BrowseDirectory {
    CacheKey key;
    Qid parent;
    bool cached;
    enum class Result { Skipped, WalkFailed, OpenFailed, Opened } result = Result::Skipped;
};

struct BrowseListing {
    CacheKey key;
    p9::DirectoryPage records;
    uint32_t mtime, eof_count;
};

struct WalkEvidence {
    Qid qid;
    bool fresh, listed, direct_stat;
    std::optional<int64_t> listing_observation;
};

struct MetadataImage {
    StatInfo stat;
    uint64_t observed, modified, opened;
    uint32_t eof_count;
    bool listed, previous_run, checked;
    std::vector<unsigned char> bytes;
    int64_t observation;
};

std::string parent_path(const std::string& path);

struct CachedFile {
    int64_t id;
    uint64_t generation;
    StatInfo stat;
    uint64_t validated = 0, changed = 0;
};

struct CacheLookup {
    uint64_t epoch;
    std::optional<CachedFile> file;
    bool indexed = false;
};

struct CacheGap { uint64_t offset, end; };

struct LocalFile;
struct ImportFile;

// A speculative descriptor and its buffered bytes share this revocation
// token. Only the scanner can add verified ranges to the disk index.
struct ImportStatus {
    std::atomic<bool> valid{true}, mismatch{false}, complete{false};
};

struct ImportRead {
    CachedFile file;
    std::shared_ptr<const LocalFile> handle;
    std::shared_ptr<ImportStatus> status;
};

struct LocalRead {
    std::optional<std::vector<unsigned char>> data;
    bool same_generation = false;
    uint64_t verified_end = 0;
    std::shared_ptr<const LocalFile> handle;
    std::shared_ptr<const std::atomic<bool>> valid;
    bool block_failed = false;
    bool writer_busy = false;
};

class CacheManager {
public:
    explicit CacheManager(std::string root, bool track_atime, db::Settings settings = {});
    const char* backend_name() const;
    ~CacheManager();

    CacheManager(const CacheManager&) = delete;
    CacheManager& operator=(const CacheManager&) = delete;
    bool enabled() const;
    bool track_atime() const;
    bool disable();
    const std::string& root() const;
    std::vector<std::string> complete_path(const std::string& prefix);
    uint64_t epoch();
    uint64_t metadata_epoch() const { return metadata_epoch_.load(); }
    uint64_t advance_metadata_epoch() { return ++metadata_epoch_; }
    std::optional<MetadataImage> metadata(const CacheKey& key, MetadataKind kind, size_t limit);
    bool verified_listing(const CacheKey& key, const p9::DirectoryPage& page, uint64_t observed);
    CachedAbsence cached_absence(const CacheKey& directory, const CacheKey& child, size_t limit, uint64_t ttl);
    void record_directory_open(const CacheKey& key, uint64_t opened, uint64_t expected_epoch);
    std::vector<BrowseDirectory> browse_directories(const CacheKey& parent, uint64_t expiry, size_t limit);
    std::optional<uint64_t> save_browse(const std::vector<BrowseDirectory>& directories,
                                        const std::vector<BrowseListing>& listings, uint64_t observed,
                                        uint64_t expected_epoch, bool checked);
    void revoke_directory_open(const CacheKey& key);
    bool metadata_probe_due(const CacheKey& key, MetadataKind kind, uint64_t expiry, bool require_entry, bool force,
                            std::optional<int64_t>& observation);
    bool confirm_directory(const CacheKey& key, int64_t observation, uint64_t observed, bool walk_checked,
                           const MetadataImage& matched, uint64_t expected_epoch);
    bool save_metadata(const CacheKey& key, MetadataKind kind, const p9::DirectoryPage& records,
                       uint64_t observed, uint64_t modified, uint32_t eof_count, uint64_t expected_epoch,
                       MetadataSource source = MetadataSource::Fid, std::optional<int64_t> observation = {},
                       bool only_missing = false);
    void forget_metadata(const CacheKey& key, uint64_t expected_epoch,
                         MetadataKind kind = MetadataKind::Stat, std::optional<int64_t> observation = {});
    std::optional<WalkEvidence> walk_proof(const CacheKey& child, const Qid& parent, uint64_t expiry, bool directory_prefix);
    void save_walk(const Qid& parent, const std::vector<CacheKey>& children, uint64_t observed, uint64_t expected_epoch);
    bool revoke_walk(const CacheKey& child, bool walk_checked);
    bool indexed(const CacheKey& key);
    CacheLookup lookup(const CacheKey& key, uint64_t expiry, class ProxyStats& stats);
    std::optional<CachedFile> validate(const CacheKey& key, const StatInfo& stat,
                                       uint64_t expected_epoch, bool after_read = false);
    void observe_open(const CacheKey& key);
    // Keep an invalidated object out of the mirror until the upstream
    // operation finishes, including flush and connection teardown.
    struct WriteGuard;
    std::shared_ptr<WriteGuard> begin_write(const CacheKey& key);
    void abandon_write(const std::shared_ptr<WriteGuard>& guard);
    size_t unresolved_writes() const;
    bool writing(const std::string& export_id, uint64_t qpath) const;
    bool writing(const CacheKey& key) const { return writing(key.export_id, key.qid.path); }
    void modified(const CacheKey& key, std::optional<uint64_t> expected_generation = {});
    LocalRead read(const CacheKey& key, const CachedFile& file, uint64_t offset, std::size_t count,
                   std::size_t local_window = 0, std::shared_ptr<const LocalFile> handle = {});
    bool queue_write(const CacheKey& key, const CachedFile& file, uint64_t offset,
                     const unsigned char* data, size_t count);
    LocalRead read_queued(const CachedFile& file, uint64_t offset, size_t count);
    bool write_queue_has_room(size_t count) const;
    size_t queued_write_bytes() const;
    uint64_t written_bytes() const { return written_bytes_.load(); }
    std::optional<CacheGap> next_gap(const CachedFile& file, uint64_t offset, uint64_t end, bool ahead = false);
    std::shared_ptr<ImportFile> begin_import(const CacheKey& key, const CachedFile& file, uint64_t epoch,
                                             bool optimistic);
    std::optional<ImportRead> import_view(const ImportFile& candidate);
    void finish_import(const ImportFile& candidate);
    bool import_by_mtime(ImportFile& candidate);
    bool has_import_hashes(const ImportFile& candidate);
    std::optional<CachedFile> import_blocks(ImportFile& candidate, uint64_t first, size_t count,
                                            const std::vector<unsigned char>& digests);
    uint64_t imported_bytes() const { return imported_bytes_.load(); }
    uint64_t imported_files() const { return imported_files_.load(); }
    uint64_t import_mismatches() const { return import_mismatches_.load(); }
    uint64_t partial_ctime_changes() const { return partial_ctime_changes_.load(); }
    uint64_t partial_resets() const { return partial_resets_.load(); }
    uint64_t local_partial_opens() const { return local_partial_opens_.load(); }
    uint64_t local_file_opens() const { return local_file_opens_.load(); }
    uint64_t local_lock_wait_us() const { return local_lock_wait_ns_.load() / 1000; }
    uint64_t block_checks() const { return block_checks_.load(); }
    uint64_t block_check_failures() const { return block_check_failures_.load(); }
    uint64_t local_pread_calls() const { return local_pread_calls_.load(); }
    uint64_t local_pread_bytes() const { return local_pread_bytes_.load(); }
    uint64_t local_pread_us() const { return local_pread_ns_.load() / 1000; }
    void print_coverage(std::ostream& out, const std::string& path);
    void rebind(int64_t tree, const std::string& path, const std::string& source_sha256);
    bool invalidate_path(const std::string& remote_path, std::string& error);
    bool invalidate_all(std::string& error);

private:
    struct WriteTransaction;
    void invalidate(const CacheKey& key, std::optional<uint64_t> expected_generation, WriteGuard* guard);
    std::optional<CachedFile> publish_import(ImportFile& candidate, uint64_t start, uint64_t end,
                                             const std::vector<unsigned char>& digests);
    void write_cache();
    std::optional<size_t> store(const CacheKey& key, const CachedFile& file, uint64_t offset,
                                const std::vector<unsigned char>& data);
    bool update_directory_access(const std::vector<BrowseDirectory>& directories, uint64_t observed);
    bool store_metadata(WriteTransaction& tx, const CacheKey& key, MetadataKind kind, const p9::DirectoryPage& records,
                        uint64_t observed, uint64_t modified, uint32_t eof_count, uint64_t expected, MetadataSource source,
                        bool& changed, bool only_missing = false);
    std::atomic<uint64_t> metadata_epoch_{0};
    std::atomic<uint64_t> imported_bytes_{0}, imported_files_{0}, import_mismatches_{0};
    std::atomic<uint64_t> partial_ctime_changes_{0}, partial_resets_{0};
    std::atomic<uint64_t> local_partial_opens_{0}, local_file_opens_{0}, local_lock_wait_ns_{0};
    std::atomic<uint64_t> block_checks_{0}, block_check_failures_{0};
    std::atomic<uint64_t> local_pread_calls_{0}, local_pread_bytes_{0}, local_pread_ns_{0};
    std::atomic<uint64_t> written_bytes_{0};
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

class RuntimeConfig {
public:
    RuntimeConfig(std::size_t readahead, uint64_t stat_expiry);

    std::size_t readahead() const;
    void set_readahead(std::size_t value);
    uint64_t stat_expiry() const;
    void set_stat_expiry(uint64_t value);

private:
    std::atomic<std::size_t> readahead_;
    std::atomic<uint64_t> stat_expiry_;
};

class ProxyStats {
public:
    void add_server_read(uint64_t value);
    void add_client_read(uint64_t value);
    void add_cache_read(uint64_t value);
    void cache_hit();
    void cache_miss();
    void stat_cache_hit();
    void stat_cache_miss();
    void stat_cache_expired();
    void directory_cache_hit() { ++directory_cache_hits_; }
    void walk_cache_hit() { ++walk_cache_hits_; }
    void walk_readahead_request() { ++walk_readahead_requests_; }
    void directory_upstream_read() { ++directory_upstream_reads_; }
    void invalidation();
    StatsSnapshot snapshot() const;

private:
    std::atomic<uint64_t> server_read_bytes_{0};
    std::atomic<uint64_t> client_read_bytes_{0};
    std::atomic<uint64_t> cache_read_bytes_{0};
    std::atomic<uint64_t> cache_hits_{0};
    std::atomic<uint64_t> cache_misses_{0};
    std::atomic<uint64_t> stat_cache_hits_{0};
    std::atomic<uint64_t> stat_cache_misses_{0};
    std::atomic<uint64_t> stat_cache_expired_{0};
    std::atomic<uint64_t> directory_cache_hits_{0};
    std::atomic<uint64_t> walk_cache_hits_{0};
    std::atomic<uint64_t> walk_readahead_requests_{0};
    std::atomic<uint64_t> directory_upstream_reads_{0};
    std::atomic<uint64_t> invalidations_{0};
};

class ProxyServer {
public:
    ProxyServer(std::string cache_root,
                std::size_t readahead,
                uint64_t stat_expiry,
                bool cache_listings, bool track_atime, db::Settings settings = {});

    bool cache_enabled() const;
    const std::string& cache_root() const;
    std::size_t readahead() const;
    void set_readahead(std::size_t value);
    uint64_t stat_expiry() const;
    void set_stat_expiry(uint64_t value);

    CacheManager& cache() { return cache_; }
    uint64_t listing_epoch() const { return cache_.metadata_epoch(); }
    uint64_t last_listing_change() const { return last_listing_change_.load(); }
    void expire_listings();
    void sqlite_metadata_hit() { ++sqlite_metadata_hits_; }
    void listing_stat_hit() { ++listing_stat_hits_; }
    void negative_walk_hit() { ++negative_walk_hits_; }
    void upstream_walk() { ++upstream_walks_; }
    void upstream_walk_failure() { ++upstream_walk_failures_; }
    void metadata_probe() { ++metadata_probes_; }
    void metadata_stamp_check() { ++metadata_stamp_checks_; }
    void metadata_stamp_hit() { ++metadata_stamp_hits_; }
    void metadata_probe_error() { ++metadata_probe_errors_; }
    void add_readahead_read(uint64_t bytes) { add_server_read(bytes); readahead_bytes_ += bytes; }
    void readahead_wait() { ++readahead_waits_; }
    void add_readahead_wait_us(uint64_t value) { readahead_wait_us_ += value; }
    void readahead_stall_retry() { ++readahead_stall_retries_; }
    void local_buffer_hit() { ++local_buffer_hits_; }
    void directory_open_cache_hit() { ++directory_open_cache_hits_; }
    CacheLookup lookup(const CacheKey& key)
    {
        return cache_.lookup(key, config_.stat_expiry(), stats_);
    }

    bool invalidate_path(const std::string& remote_path, std::string& error);
    bool invalidate_all(std::string& error);

    void add_server_read(uint64_t value);
    void add_client_read(uint64_t value);
    void add_cache_read(uint64_t value);
    void cache_hit();
    void cache_miss();
    void stat_cache_hit() { stats_.stat_cache_hit(); }
    void directory_cache_hit() { stats_.directory_cache_hit(); }
    void walk_cache_hit() { stats_.walk_cache_hit(); }
    void walk_readahead_request() { stats_.walk_readahead_request(); }
    void directory_upstream_read() { stats_.directory_upstream_read(); }
    StatsSnapshot stats_snapshot() const;
    void print_stats(std::ostream& out) const;

private:
    RuntimeConfig config_;
    ProxyStats stats_;
    CacheManager cache_;
    const bool cache_listings_;
    std::atomic<uint64_t> sqlite_metadata_hits_{0}, metadata_probes_{0}, metadata_probe_errors_{0};
    std::atomic<uint64_t> listing_stat_hits_{0}, negative_walk_hits_{0};
    std::atomic<uint64_t> upstream_walks_{0}, upstream_walk_failures_{0};
    std::atomic<uint64_t> metadata_stamp_checks_{0}, metadata_stamp_hits_{0};
    std::atomic<uint64_t> local_buffer_hits_{0}, readahead_bytes_{0}, readahead_waits_{0};
    std::atomic<uint64_t> readahead_wait_us_{0}, readahead_stall_retries_{0};
    std::atomic<uint64_t> directory_open_cache_hits_{0};
    std::atomic<uint64_t> last_listing_change_{0};
};

} // namespace p9proxy

#endif
