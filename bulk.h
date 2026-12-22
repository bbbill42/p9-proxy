#pragma once

#include "cache.h"

#include <atomic>
#include <functional>
#include <memory>
#include <utility>

namespace p9proxy {

struct Attachment {
    p9::AttachRequest request;
    Qid root;
    std::string export_id;
    std::string scope;
    bool replayable = false;
    mutable std::atomic<bool> checked_listings{false};
};

struct OpenFile {
    std::shared_ptr<const Attachment> attachment;
    CacheKey key;
    uint8_t mode;
    uint32_t control_iounit;
    mutable std::atomic<bool> retired{false};
    // A secondary walk found a replacement. Only the original open fid
    // still names this object, so never fill the pathname from it again.
    mutable std::atomic<bool> detached{false};
    mutable std::atomic<bool> import_checked{false};
    mutable std::atomic<int64_t> retry_after{0};
    // A scheduling hint only. Each socket enforces its own negotiated limits.
    mutable std::atomic<uint32_t> read_unit{0};

    OpenFile(std::shared_ptr<const Attachment> attach, CacheKey cache_key,
             uint8_t open_mode, uint32_t unit)
        : attachment(std::move(attach)), key(std::move(cache_key)), mode(open_mode), control_iounit(unit) {}
};

struct BulkOptions {
    unsigned connections = 4;
    unsigned depth = 4;
    bool reuse = true;

    // Leave one read slot for demand. At depth one, demand cancels read-ahead.
    unsigned ahead_depth() const { return depth > 1 ? depth - 1 : 1; }
    unsigned ahead_batches() const { return depth > 1 ? 2 : 1; }
};

enum class BulkRead { Direct, Fill, ReadAhead };

// Wake a worker with a verified prefix when a client joins its batch.
// The callback runs without any socket or pool locks held.
struct ReadAheadProgress {
    const std::atomic<uint64_t>& requests;
    std::function<void(const std::vector<unsigned char>&)> publish;
};

// Shared by client sessions. Refreshes use their own replayable attachment
// and remain valid after the client clunks its directory or disconnects.
enum class MetadataCheck { IfDue, Changed, DirectoryRevision, CachedNames, Parent, Browse, WalkObservation };

class MetadataScanner {
public:
    MetadataScanner(ProxyServer& server, unsigned depth, bool reuse);
    ~MetadataScanner();
    void request(int primary, const std::shared_ptr<const Attachment>& attachment,
                 CacheKey key, MetadataKind kind, uint32_t msize, size_t budget, uint64_t epoch,
                 MetadataCheck check = MetadataCheck::IfDue);
    bool checking_directory(const CacheKey& directory) const;
    bool directory_confirmed(const CacheKey& directory, const std::shared_ptr<const Attachment>& attachment,
                             int64_t observation, uint64_t epoch) const;
    void publish(std::function<void(CacheManager&)> write, bool wait = false);
    void revoke_walk(CacheKey child, bool walk_checked, bool locally_revoked);
    bool walk_revoking(const std::string& scope, const std::string& parent, const std::string& name) const;
    std::optional<ImportRead> import_file(int primary, const std::shared_ptr<const OpenFile>& file,
                                         const CachedFile& cached, uint64_t epoch, uint32_t msize,
                                         uint64_t offset, uint32_t count, const std::atomic<bool>& cancelled);
    void seek_import(const CacheKey& key, uint64_t offset, uint32_t count);
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

class BulkPool {
public:
    BulkPool(int primary, BulkOptions options);
    ~BulkPool();
    void preconnect(const std::shared_ptr<const Attachment>& attachment, uint32_t msize);
    void prepare(unsigned index, const std::shared_ptr<const OpenFile>& file, const StatInfo& stat, uint32_t msize);
    std::optional<std::vector<unsigned char>> read(
        const std::shared_ptr<const OpenFile>& file, const StatInfo& stat,
        uint32_t msize, uint64_t offset, uint32_t count,
        const std::atomic<bool>& cancelled, BulkRead kind, bool& changed,
        const ReadAheadProgress* progress = nullptr);
    bool retry_stalled(const std::shared_ptr<const OpenFile>& file, uint64_t offset);
    void wake();
    void reset();
    void retire(const std::shared_ptr<const OpenFile>& file);
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace p9proxy
