#include "bulk.h"
#include "console.h"
#include "dirstamp.h"
#include "fd.h"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <filesystem>
#include <future>
#include <map>
#include <mutex>
#include <set>
#include <stdexcept>
#include <sys/socket.h>
#include <system_error>
#include <thread>

namespace p9proxy {
namespace {
using namespace p9;
using File = std::shared_ptr<const OpenFile>;
using Clock = std::chrono::steady_clock;
constexpr auto rpc_timeout = std::chrono::seconds(10);

struct Cancelled {};
struct ScanChanged {};
struct RemoteError : std::runtime_error { using std::runtime_error::runtime_error; };

struct ScanResult {
    Qid qid;
    DirectoryPage records;
    uint32_t eof_count = 0;
};

struct RemoteFile {
    uint32_t fid;
    Qid qid;
    uint32_t iounit;
};

struct OpenState {
    explicit OpenState(uint32_t id) : fid(id) {}
    uint32_t fid;
    std::mutex mutex;
    std::optional<RemoteFile> remote;
};

struct Reply {
    std::optional<Frame> frame;
    std::optional<uint16_t> flushes;
    Clock::time_point sent{};
    uint8_t expected = 0;
    bool discard = false;
    bool read_ahead = false;
};

struct Ticket {
    uint16_t tag;
    std::shared_ptr<Reply> reply;
};

struct CheckedPrefix {
    const ReadAheadProgress* progress;
    const std::vector<unsigned char>& data;
    uint64_t seen = 0;

    bool requested() const
    {
        return progress && !data.empty() && progress->requests.load() != seen;
    }

    void publish()
    {
        seen = progress->requests.load();
        progress->publish(data);
    }
};

// One independently negotiated 9P session. Each outstanding RPC has its own
// wire tag. The receiver can complete replies in any order.
class BulkConnection {
public:
    BulkConnection(const sockaddr_storage& peer, socklen_t peer_size,
                   std::shared_ptr<const Attachment> attachment, uint32_t msize)
        : attachment(std::move(attachment)), peer_(peer), peer_size_(peer_size),
          socket_(socket(peer.ss_family, SOCK_STREAM | SOCK_CLOEXEC, 0)), limit_(msize)
    {
        if (socket_.get() < 0) throw std::system_error(errno, std::generic_category(), "bulk socket");
    }

    ~BulkConnection()
    {
        stop();
        if (receiver_.joinable()) receiver_.join();
    }

    void stop()
    {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!closed_.exchange(true)) shutdown(socket_.get(), SHUT_RDWR);
        }
        ready_.notify_all();
    }

    bool closed() const { return closed_; }

    bool stop_stalled(Clock::time_point cutoff, uint64_t offset)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        // Check the oldest unanswered RPC, including a batch's final stat.
        // Receiving even part of a frame on a slow link counts as progress.
        if (closed_ || progress_.load(std::memory_order_relaxed) > cutoff) return false;
        auto oldest = pending_.end();
        for (auto it = pending_.begin(); it != pending_.end(); ++it) {
            const auto& rpc = *it->second;
            if (rpc.frame || !rpc.expected || rpc.sent > cutoff) continue;
            if (oldest == pending_.end() || rpc.sent < oldest->second->sent) oldest = it;
        }
        if (oldest == pending_.end()) return false;
        console::trace_wait("secondary", socket_.get(), oldest->first, type_name(oldest->second->expected),
                            oldest->second->sent, "retry", offset);
        closed_ = true;
        shutdown(socket_.get(), SHUT_RDWR);
        ready_.notify_all();
        return true;
    }

    void connect_data() { ensure_started(true); }

    bool has_file(const File& file)
    {
        std::lock_guard<std::mutex> lock(open_mutex_);
        return opened_.count(file);
    }

    void prepare(const File& file, const StatInfo& stat)
    {
        // A speculative open never selects a revision or publishes data.
        // Leave a mismatched path for the authoritative demand path to handle.
        connect_data();
        if (ordered_reads_ && !open_file(file, stat, file->retired)) stop();
    }

    void wake()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        ready_.notify_all();
    }

    void retire(const File& file)
    {
        std::shared_ptr<OpenState> state;
        {
            std::lock_guard<std::mutex> lock(open_mutex_);
            auto it = opened_.find(file);
            if (it == opened_.end()) return;
            state = it->second;
            opened_.erase(it);
        }
        std::lock_guard<std::mutex> open_lock(state->mutex);
        if (!state->remote || closed_) return;
        clunk_later(state->fid);
    }

    std::optional<std::vector<unsigned char>> read(const File& file, const StatInfo& stat,
        uint64_t offset, uint32_t count, const std::atomic<bool>& cancelled, BulkRead kind,
        bool& changed, unsigned depth, const ReadAheadProgress* progress)
    {
        auto opened = open_file(file, stat, cancelled);
        if (!opened) {
            file->detached = true;
            changed = true;
            return {};
        }
        const auto& remote = *opened;
        auto unit = limit_ - 11;
        if (remote.iounit) unit = std::min(unit, remote.iounit);
        count = std::min<uint64_t>(count, uint64_t(unit) * depth);
        file->read_unit = unit;
        struct Part {
            Ticket read;
            uint32_t count;
            std::optional<Ticket> revision;
        };
        std::vector<Part> reads;
        std::vector<unsigned char> data;
        // A prefix may only contain individually checked reads. Keep small
        // iounits batched under one final stat.
        CheckedPrefix prefix{ordered_reads_ && unit >= kHashBlock ? progress : nullptr, data};
        try {
            {
                // Keep a batch's offsets together on the wire. The next batch
                // can refill returned tags while this one collects its replies.
                std::unique_lock<std::mutex> issuing;
                if (kind == BulkRead::ReadAhead) issuing = std::unique_lock(ahead_mutex_);
                for (uint32_t sent = 0; sent < count;) {
                    auto n = std::min(unit, count - sent);
                    auto packet = make_tread(0, remote.fid, offset + sent, n);
                    reads.push_back({submit(std::move(packet), &cancelled,
                                            kind == BulkRead::ReadAhead ? depth : 0), n, {}});
                    sent += n;
                    // Confirmed standalone servers execute in wire order.
                    // Queue checks behind each MiB without draining read tags.
                    if (ordered_reads_ && kind != BulkRead::Direct && (sent == count || prefix.progress))
                        reads.back().revision = submit(make_tstat(0, remote.fid), &cancelled);
                }
            }
            bool contiguous = true;
            if (reads.size() > 1) data.reserve(count);
            for (auto& read : reads) {
                auto bytes = parse_rread_data(wait_reply(read.read, Rread, &cancelled, &prefix));
                if (bytes.size() > read.count) throw std::runtime_error("oversized bulk read");
                const auto size = bytes.size();
                if (read.revision) {
                    auto after = parse_rstat(wait_reply(*read.revision, Rstat, &cancelled, &prefix));
                    if (!same_file_revision(after, stat)) {
                        changed = true;
                        throw Cancelled{};
                    }
                }
                if (contiguous) {
                    if (reads.size() == 1) data = std::move(bytes);
                    else data.insert(data.end(), bytes.begin(), bytes.end());
                }
                // A short read leaves a gap before the next tagged offset.
                contiguous = contiguous && size == read.count;
                prefix.seen = 0;
            }
            if (!ordered_reads_ && kind != BulkRead::Direct) {
                auto after = parse_rstat(rpc(make_tstat(0, remote.fid), Rstat, &cancelled));
                if (!same_file_revision(after, stat)) {
                    changed = true;
                    return {};
                }
            }
        } catch (...) {
            for (auto& read : reads) {
                abandon(read.read);
                if (read.revision) abandon(*read.revision);
            }
            throw;
        }
        return data;
    }

    // A cooperating standalone export exposes this check as an ordinary
    // read-only 9P file. A reused fid recomputes the current stamp at offset zero.
    bool open_directory_stamp(const std::string& path, bool checked, std::optional<Ticket>* first_read = nullptr)
    {
        if (!stamp_supported_) return false;
        ensure_started();
        const auto& marker = checked ? walk_checked_stamp : stamp_file;
        if (!stamp_fid_ || path != stamp_path_ || checked != stamp_walk_checked_) {
            auto attach = attachment->request;
            attach.aname = directory_stamp_aname(attach.aname, path, checked);
            if (attach.aname.size() > UINT16_MAX || 19 + attach.uname.size() + attach.aname.size() > limit_)
                return false;
            if (stamp_fid_) clunk_later(*stamp_fid_);
            stamp_fid_.reset();
            stamp_walk_checked_ = false;
            if (next_fid_ == UINT32_MAX) throw std::runtime_error("scan fid space exhausted");
            uint32_t id = next_fid_++;
            Frame attached;
            try { attached = rpc(make_tattach(0, id, attach), Rattach); }
            catch (const RemoteError&) { stamp_supported_ = false; return false; }
            if (!same_qid(parse_response_qid(attached), marker)) {
                clunk_later(id);
                stamp_supported_ = false;
                return false;
            }
            try {
                auto opening = submit(make_topen(0, id, 0), nullptr);
                // This fid returned the standalone marker. The server runs
                // the read after the open, so they can share one round trip.
                if (checked && first_read && limit_ - 11 >= stamp_size)
                    *first_read = submit(make_tread(0, id, 0, stamp_size), nullptr);
                auto opened = wait_reply(opening, Ropen, nullptr);
                auto unit = parse_iounit(opened);
                if (!same_qid(parse_response_qid(opened), marker)) {
                    if (first_read && *first_read) abandon(**first_read);
                    clunk_later(id);
                    return false;
                }
                stamp_unit_ = std::min(limit_ - 11, unit ? unit : uint32_t(stamp_size));
            } catch (const RemoteError&) {
                if (first_read && *first_read) abandon(**first_read);
                clunk_later(id);
                return false;
            }
            stamp_fid_ = id;
            stamp_path_ = path;
            stamp_walk_checked_ = checked;
        }
        return true;
    }

    std::optional<std::vector<unsigned char>> directory_stamp(const std::string& path, bool checked)
    {
        std::optional<Ticket> first_read;
        if (!open_directory_stamp(path, checked, &first_read)) return {};
        try {
            std::vector<unsigned char> stamp;
            while (stamp.size() < stamp_size) {
                auto count = first_read ? stamp_size : std::min<size_t>(stamp_size - stamp.size(), stamp_unit_);
                auto reply = first_read ? wait_reply(*first_read, Rread, nullptr)
                                        : rpc(make_tread(0, *stamp_fid_, stamp.size(), count), Rread);
                first_read.reset();
                auto bytes = parse_rread_data(reply);
                if (bytes.empty() || bytes.size() > count) return {};
                stamp.insert(stamp.end(), bytes.begin(), bytes.end());
            }
            return stamp;
        } catch (const RemoteError&) {
            // The authoritative directory walk/open below handles permission
            // changes and disappearance. A failed optional check proves neither.
        }
        return {};
    }

    bool walk_checked_listings() const { return stamp_walk_checked_; }

    // The importer owns a separate session. Its attached checksum fid is
    // pinned to one file revision and never competes with normal bulk reads.
    std::vector<unsigned char> block_hashes(const CacheKey& key, const StatInfo& stat, uint64_t first, size_t count)
    {
        ensure_started();
        if (!stamp_fid_) {
            auto attach = attachment->request;
            attach.aname = block_stamp_aname(attach.aname, key.path, stat);
            if (attach.aname.size() > UINT16_MAX || 19 + attach.uname.size() + attach.aname.size() > limit_) return {};
            auto fid = next_fid_++;
            auto attached = rpc(make_tattach(0, fid, attach), Rattach);
            if (!same_qid(parse_response_qid(attached), block_stamp)) return {};
            auto opened = rpc(make_topen(0, fid, 0), Ropen);
            if (!same_qid(parse_response_qid(opened), block_stamp)) return {};
            auto unit = parse_iounit(opened);
            stamp_unit_ = unit ? std::min(limit_ - 11, unit) : limit_ - 11;
            stamp_fid_ = fid;
        }
        std::vector<unsigned char> result;
        while (result.size() < count * stamp_size) {
            auto want = std::min<size_t>(count * stamp_size - result.size(), stamp_unit_);
            auto offset = first * stamp_size + result.size();
            auto bytes = parse_rread_data(rpc(make_tread(0, *stamp_fid_, offset, want), Rread));
            if (bytes.empty() || bytes.size() > want) return {};
            result.insert(result.end(), bytes.begin(), bytes.end());
        }
        return result;
    }

    // Recheck the standalone marker on the actual secondary, in parallel
    // with an independent walk or the ordinary root attach.
    std::optional<Ticket> probe_standalone(uint32_t id)
    {
        auto attach = attachment->request;
        attach.aname = directory_stamp_aname(attach.aname, "", true);
        if (id == UINT32_MAX || attach.aname.size() > UINT16_MAX ||
            19 + attach.uname.size() + attach.aname.size() > limit_) return {};
        ++next_fid_;
        return submit(make_tattach(0, id, attach), nullptr);
    }

    bool confirm_standalone(const Ticket& capability, uint32_t id)
    {
        try {
            auto marker = parse_response_qid(wait_reply(capability, Rattach, nullptr));
            clunk_later(id);
            return same_qid(marker, walk_checked_stamp);
        } catch (const RemoteError&) { return false; }
    }

    Qid walk_for_listing(const std::string& path, uint32_t id, bool need_check, bool& checked)
    {
        checked = walk_checked_listings();
        const auto probe = next_fid_;
        auto capability = !checked && need_check ? probe_standalone(probe) : std::nullopt;
        auto directory = walk_path(path, id);
        if (capability) checked = confirm_standalone(*capability, probe);
        return directory;
    }

    void browse(ProxyServer& server, const CacheKey& parent, std::vector<BrowseDirectory>& rows,
                uint64_t epoch)
    {
        ensure_started();
        if (next_fid_ >= UINT32_MAX - rows.size() - 2) throw std::runtime_error("scan fid space exhausted");
        const auto base = next_fid_++;
        bool checked;
        bool cold = std::any_of(rows.begin(), rows.end(), [](const auto& row) { return !row.cached; });
        auto directory = walk_for_listing(parent.path, base, cold, checked);
        const auto observed = now_seconds();
        using Result = BrowseDirectory::Result;
        enum class Stage { Walk, Open, Page, Eof, Stat, Done };
        constexpr uint32_t count = 2u + UINT16_MAX;
        struct Item {
            BrowseDirectory* row;
            uint32_t fid;
            Ticket ticket;
            Stage stage = Stage::Walk;
            DirectoryPage records{};
        };
        std::vector<Item> items;
        for (auto& row : rows) {
            if (!same_qid(row.parent, directory)) continue;
            const auto id = next_fid_++;
            auto name = std::filesystem::path(row.key.path).filename().string();
            items.push_back({&row, id, submit(make_twalk(0, base, id, {name}), nullptr)});
        }
        auto advance = [&](Item& item, std::vector<BrowseListing>& listings) {
            auto& row = *item.row;
            bool walked = item.stage != Stage::Walk;
            auto issue = [&](Stage stage, Frame request) {
                item.ticket = submit(std::move(request), nullptr);
                item.stage = stage;
            };
            if (!walked) row.result = Result::WalkFailed;
            try {
                auto reply = wait_reply(item.ticket, item.ticket.reply->expected, nullptr);
                switch (item.stage) {
                case Stage::Walk: {
                    Qid qid;
                    walked = parse_rwalk_count(reply, &qid) == 1;
                    if (!walked || !same_qid(qid, row.key.qid)) break;
                    row.result = Result::OpenFailed;
                    return issue(Stage::Open, make_topen(0, item.fid, 0));
                }
                case Stage::Open: {
                    if (!same_qid(parse_response_qid(reply), row.key.qid)) break;
                    row.result = Result::Opened;
                    // An empty read is conclusive only if any stat can fit.
                    auto unit = parse_iounit(reply);
                    if (!row.cached && limit_ - 11 >= count && (!unit || unit >= count))
                        return issue(Stage::Page, make_tread(0, item.fid, 0, count));
                    break;
                }
                case Stage::Page: {
                    item.records.bytes = parse_rread_data(reply);
                    auto size = item.records.bytes.size();
                    if (size > count) throw std::runtime_error("oversized directory read");
                    if (size) return issue(Stage::Eof, make_tread(0, item.fid, size, count));
                    return issue(Stage::Stat, make_tstat(0, item.fid));
                }
                case Stage::Eof:
                    // Larger directories use the ordinary foreground path.
                    if (parse_rread_data(reply).empty()) return issue(Stage::Stat, make_tstat(0, item.fid));
                    break;
                case Stage::Stat: {
                    auto after = parse_rstat(reply);
                    if (same_qid(after.qid, row.key.qid) && item.records.parse())
                        listings.push_back({row.key, std::move(item.records), after.mtime, count});
                    break;
                }
                case Stage::Done: break;
                }
            } catch (const RemoteError&) {}
            if (walked) clunk_later(item.fid);
            item.stage = Stage::Done;
        };

        std::optional<uint64_t> publish_epoch = epoch;
        bool timed_out = false;
        while (!items.empty()) {
            std::vector<size_t> available;
            {
                std::unique_lock<std::mutex> lock(mutex_);
                auto deadline = Clock::time_point::max();
                for (const auto& item : items)
                    deadline = std::min(deadline, item.ticket.reply->sent + rpc_timeout);
                ready_.wait_until(lock, deadline, [&] {
                    return closed_ || std::any_of(items.begin(), items.end(), [](const auto& item) {
                        return item.ticket.reply->frame.has_value();
                    });
                });
                if (closed_) throw std::runtime_error("bulk connection closed");
                auto now = Clock::now();
                for (size_t i = 0; i < items.size(); ++i) {
                    auto& item = items[i];
                    const auto& reply = *item.ticket.reply;
                    if (reply.frame) available.push_back(i);
                    else if (now >= reply.sent + rpc_timeout) {
                        console::trace_wait("secondary", socket_.get(), item.ticket.tag,
                                            type_name(reply.expected), reply.sent, "timeout");
                        item.stage = Stage::Done;
                        timed_out = true;
                    }
                }
            }

            // Advance every ready fid and publish completed listings without
            // waiting for the other fids to reach the same stage.
            std::vector<BrowseDirectory> completed;
            std::vector<BrowseListing> listings;
            for (auto index : available) {
                auto& item = items[index];
                advance(item, listings);
                if (item.stage == Stage::Done) completed.push_back(std::move(*item.row));
            }
            if (!completed.empty() && publish_epoch && server.stat_expiry())
                publish_epoch = server.cache().save_browse(completed, listings, observed, *publish_epoch, checked);
            items.erase(std::remove_if(items.begin(), items.end(), [](const auto& item) {
                return item.stage == Stage::Done;
            }), items.end());
        }
        // The caller closes this socket and releases any fids whose replies
        // never arrived. Other siblings have already been drained.
        if (timed_out) throw std::runtime_error("browse RPC timed out");
        clunk_later(base);
    }

    Qid directory_revision(const std::string& path)
    {
        ensure_started();
        if (path.empty()) return parse_rstat(rpc(make_tstat(0, 1), Rstat)).qid;
        if (next_fid_ == UINT32_MAX) throw std::runtime_error("scan fid space exhausted");
        auto id = next_fid_++;
        auto qid = walk_path(path, id);
        clunk_later(id);
        return qid;
    }

    ScanResult scan(const std::string& path, MetadataKind kind, size_t budget, bool parent)
    {
        ensure_started();
        // Each scanner worker owns its session. A new fid lets the next
        // scan overlap the preceding clunk without delaying publication.
        if (next_fid_ == UINT32_MAX) throw std::runtime_error("scan fid space exhausted");
        uint32_t id = next_fid_++;
        ScanResult result{};
        if (kind == MetadataKind::Directory) {
            bool checked;
            auto walked = walk_for_listing(path, id, parent, checked);
            if (parent && (!checked || walked.type != QTDIR)) throw RemoteError("unverified parent directory");
            auto open = rpc(make_topen(0, id, 0), Ropen);
            result.qid = parse_response_qid(open);
            if (result.qid.type != QTDIR) throw RemoteError("directory replaced");
            uint32_t count = std::min(limit_ - 11, 2u + UINT16_MAX);
            if (auto unit = parse_iounit(open)) count = std::min(count, unit);
            if (parent && count < 2u + UINT16_MAX) throw RemoteError("insufficient parent directory iounit");
            for (;;) {
                Frame reply;
                try { reply = rpc(make_tread(0, id, result.records.bytes.size(), count), Rread); }
                catch (const RemoteError&) { throw std::runtime_error("directory scan interrupted"); }
                auto page = parse_rread_data(reply);
                if (page.empty()) break;
                if (page.size() > count) throw std::runtime_error("oversized directory page");
                if (page.size() > budget - result.records.bytes.size())
                    throw RemoteError("directory outgrew cached window");
                result.records.bytes.insert(result.records.bytes.end(), page.begin(), page.end());
            }
            result.eof_count = count;
            auto after = parse_rstat(rpc(make_tstat(0, id), Rstat));
            if (!same_qid(after.qid, result.qid)) throw ScanChanged{};
        } else {
            auto walked = walk_path(path, id);
            auto reply = rpc(make_tstat(0, id), Rstat);
            if (reply.bytes.size() < 11 || read_le16(reply.bytes.data() + 7) + 9u != reply.bytes.size())
                throw std::runtime_error("invalid refresh stat");
            result.qid = parse_rstat(reply).qid;
            if (walked.path != result.qid.path || walked.type != result.qid.type) throw ScanChanged{};
            result.records.bytes.assign(reply.bytes.begin() + 9, reply.bytes.end());
        }
        if (!result.records.parse() || (kind == MetadataKind::Stat && result.records.entries.size() != 1))
            throw std::runtime_error("invalid refresh records");
        clunk_later(id);
        return result;
    }

    const std::shared_ptr<const Attachment> attachment;
private:
    void clunk_later(uint32_t fid)
    {
        uint16_t tag;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            tag = tag_locked();
            pending_[tag] = std::make_shared<Reply>();
            pending_[tag]->discard = true;
        }
        send(make_tclunk(tag, fid));
    }

    uint16_t tag_locked()
    {
        for (unsigned i = 0; i <= UINT16_MAX; ++i) {
            uint16_t tag = next_tag_++;
            if (tag != kNoTag && !pending_.count(tag)) return tag;
        }
        throw std::runtime_error("out of bulk tags");
    }

    void send(const Frame& frame)
    {
        std::lock_guard<std::mutex> lock(write_mutex_);
        console::trace("secondary", socket_.get(), frame);
        if (frame.bytes.size() > limit_ ||
            !write_all(socket_.get(), frame.bytes.data(), frame.bytes.size()))
            throw std::runtime_error("bulk send failed");
    }

    Ticket submit(Frame frame, const std::atomic<bool>* cancelled, unsigned ahead_depth = 0)
    {
        auto reply = std::make_shared<Reply>();
        std::unique_lock<std::mutex> lock(mutex_);
        if (ahead_depth) {
            // Count unanswered reads, not workers. The receiver wakes us for
            // any returned tag, even if an earlier offset is still outstanding.
            reply->read_ahead = true;
            auto waiting = Clock::now();
            if (!ready_.wait_for(lock, rpc_timeout, [&] {
                    if (closed_ || (cancelled && *cancelled)) return true;
                    unsigned busy = 0;
                    for (const auto& entry : pending_)
                        if (entry.second->read_ahead && !entry.second->frame && ++busy >= ahead_depth) return false;
                    return true;
                })) {
                console::trace_wait("secondary", socket_.get(), kNoTag, "read-slot", waiting,
                                    "timeout", parse_tread(frame).offset);
                throw std::runtime_error("bulk read-ahead timed out");
            }
        }
        if (cancelled && *cancelled) throw Cancelled{};
        if (closed_) throw std::runtime_error("bulk connection closed");
        uint16_t tag = tag_locked();
        reply->sent = Clock::now();
        reply->expected = frame.type + 1; // Each 9P R-message follows its T-message.
        pending_[tag] = reply;
        lock.unlock();
        send(retag_frame(std::move(frame), tag));
        return {tag, std::move(reply)};
    }

    void abandon(const Ticket& ticket)
    {
        std::unique_lock<std::mutex> lock(mutex_);
        auto it = pending_.find(ticket.tag);
        if (it == pending_.end() || it->second != ticket.reply) return;
        if (ticket.reply->frame || closed_) {
            pending_.erase(it);
            return;
        }
        uint16_t flush_tag = tag_locked();
        pending_[flush_tag] = std::make_shared<Reply>();
        pending_[flush_tag]->flushes = ticket.tag;
        lock.unlock();
        send(make_tflush(flush_tag, ticket.tag));
    }

    Frame wait_reply(const Ticket& ticket, uint8_t expected, const std::atomic<bool>* cancelled,
                     CheckedPrefix* prefix = nullptr)
    {
        const auto& reply = ticket.reply;
        std::unique_lock<std::mutex> lock(mutex_);
        auto deadline = Clock::now() + rpc_timeout;
        while (!closed_ && !reply->frame && !(cancelled && *cancelled)) {
            if (prefix && prefix->requested()) {
                lock.unlock();
                prefix->publish();
                lock.lock();
            } else if (ready_.wait_until(lock, deadline) == std::cv_status::timeout && !reply->frame) {
                console::trace_wait("secondary", socket_.get(), ticket.tag, type_name(expected), reply->sent, "timeout");
                throw std::runtime_error("bulk RPC timed out");
            }
        }
        if (closed_) throw std::runtime_error("bulk connection closed");
        if (!reply->frame) throw Cancelled{};
        pending_.erase(ticket.tag);
        if (reply->frame->type == Rerror) throw RemoteError("upstream request rejected");
        if (reply->frame->type != expected) throw std::runtime_error("unexpected bulk reply");
        return std::move(*reply->frame);
    }

    Frame rpc(Frame frame, uint8_t expected, const std::atomic<bool>* cancelled = nullptr)
    {
        auto ticket = submit(std::move(frame), cancelled);
        try { return wait_reply(ticket, expected, cancelled); }
        catch (...) { abandon(ticket); throw; }
    }

    void receive()
    {
        try {
            while (!closed_) {
                Frame reply;
                std::string error;
                if (read_frame(socket_.get(), limit_, reply, error, &progress_) != ReadStatus::Ok) break;
                std::lock_guard<std::mutex> lock(mutex_);
                auto it = pending_.find(reply.tag);
                if (it == pending_.end()) break;
                if (it->second->flushes) {
                    if (reply.type != Rflush) break;
                    pending_.erase(*it->second->flushes);
                    pending_.erase(it);
                } else if (it->second->discard) {
                    pending_.erase(it);
                } else {
                    console::trace_wait("secondary", socket_.get(), reply.tag, type_name(reply.type), it->second->sent);
                    it->second->frame = std::move(reply);
                }
                ready_.notify_all();
            }
        } catch (const std::exception&) {}
        stop();
    }

    void start(bool data_socket)
    {
        set_tcp_nodelay(socket_.get());
        timeval timeout{rpc_timeout.count(), 0};
        if (setsockopt(socket_.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ||
            setsockopt(socket_.get(), SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) ||
            connect(socket_.get(), reinterpret_cast<sockaddr*>(&peer_), peer_size_))
            throw std::system_error(errno, std::generic_category(), "connect bulk socket");
        send(make_tversion(limit_, "9P2000"));
        Frame reply;
        std::string error;
        if (read_frame(socket_.get(), limit_, reply, error) != ReadStatus::Ok ||
            reply.type != Rversion || reply.tag != kNoTag) throw std::runtime_error("bulk version failed");
        auto version = parse_tversion(reply);
        if (version.version != "9P2000" || version.msize <= 24)
            throw std::runtime_error("bulk version mismatch");
        limit_ = std::min(limit_, version.msize);
        timeout = {};
        if (setsockopt(socket_.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)))
            throw std::system_error(errno, std::generic_category(), "bulk receive timeout");
        receiver_ = std::thread([this] { receive(); });
        auto attach = submit(make_tattach(0, 1, attachment->request), nullptr);
        const auto probe = next_fid_;
        auto capability = data_socket && attachment->checked_listings ? probe_standalone(probe) : std::nullopt;
        auto root = parse_response_qid(wait_reply(attach, Rattach, nullptr));
        if (root.path != attachment->root.path || root.type != attachment->root.type)
            throw std::runtime_error("bulk attach mismatch");
        if (capability) ordered_reads_ = confirm_standalone(*capability, probe);
    }

    void ensure_started(bool data_socket = false)
    {
        std::call_once(started_, [this, data_socket] {
            if (closed_) throw std::runtime_error("bulk connection closed");
            try { start(data_socket); }
            catch (...) { stop(); throw; }
        });
    }

    Qid walk_path(const std::string& path, uint32_t id)
    {
        uint32_t from = 1;
        std::vector<std::string> names;
        size_t size = 17;
        Qid last = attachment->root;
        auto walk = [&] {
            auto result = rpc(make_twalk(0, from, id, names), Rwalk);
            if (parse_rwalk_count(result, &last) != names.size())
                throw RemoteError("short walk");
            from = id;
            names.clear();
            size = 17;
        };
        for (const auto& part : std::filesystem::path(path)) {
            auto name = part.string();
            if (!names.empty() && (names.size() == 16 || size + 2 + name.size() > limit_)) walk();
            size += 2 + name.size();
            names.push_back(std::move(name));
        }
        walk();
        return last;
    }

    std::optional<RemoteFile> open_file(const File& file, const StatInfo& stat, const std::atomic<bool>& cancelled)
    {
        ensure_started(true);
        std::shared_ptr<OpenState> state;
        {
            std::lock_guard<std::mutex> lock(open_mutex_);
            if (cancelled || file->retired) throw Cancelled{};
            auto it = opened_.find(file);
            if (it == opened_.end()) {
                if (next_fid_ == UINT32_MAX) throw std::runtime_error("bulk fid space exhausted");
                it = opened_.emplace(file, std::make_shared<OpenState>(next_fid_++)).first;
            }
            state = it->second;
        }
        // Concurrent readers share this fid's setup. Different files can walk
        // and open concurrently using independent tags on the same connection.
        std::lock_guard<std::mutex> open_lock(state->mutex);
        if (cancelled || file->retired || file->detached) throw Cancelled{};
        if (state->remote) return *state->remote;
        const uint32_t id = state->fid;
        auto replaced = [&](const Qid& qid) {
            if (qid.path == stat.qid.path && qid.type == stat.qid.type) return false;
            clunk_later(id);
            return true;
        };
        auto last = walk_path(file->key.path, id);
        if (replaced(last)) return {};
        auto opened = rpc(make_topen(0, id, file->mode), Ropen);
        RemoteFile remote{id, parse_response_qid(opened), parse_iounit(opened)};
        if (replaced(remote.qid)) return {};
        state->remote = remote;
        return remote;
    }

    sockaddr_storage peer_;
    socklen_t peer_size_;
    UniqueFd socket_;
    SocketWatch socket_watch_{socket_.get()};
    uint32_t limit_;
    std::mutex mutex_, write_mutex_, open_mutex_, ahead_mutex_;
    std::condition_variable ready_;
    std::thread receiver_;
    ReadProgress progress_{Clock::time_point{}};
    std::atomic<bool> closed_{false};
    std::once_flag started_;
    uint16_t next_tag_ = 0;
    uint32_t next_fid_ = 2;
    bool ordered_reads_ = false;
    bool stamp_supported_ = true;
    bool stamp_walk_checked_ = false;
    std::optional<uint32_t> stamp_fid_;
    std::string stamp_path_;
    uint32_t stamp_unit_ = 0;
    std::map<uint16_t, std::shared_ptr<Reply>> pending_;
    std::map<File, std::shared_ptr<OpenState>> opened_;
};

struct Batch {
    const OpenFile* file;
    uint64_t offset;
    uint32_t count;
    bool retry;
};

struct Slot {
    std::shared_ptr<BulkConnection> connection;
    unsigned demands = 0;
    // Borrowed from BulkPool::read between acquire and release under the pool lock.
    std::vector<const Batch*> batches;
    bool preparing = false;

    bool idle() const { return !demands && batches.empty() && !preparing; }

    bool matches(const File& file) const
    {
        return connection && !connection->closed() && connection->attachment == file->attachment;
    }
};

int64_t steady_seconds()
{
    return std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}
} // namespace

namespace {

// At most two disk scans per proxy. A job can outlive its triggering fid,
// but only the exact attachment scope and file revision may join it.
class FileImports {
    using Key = std::pair<std::string, std::string>;
    static constexpr size_t max_jobs = 16;
    static constexpr size_t max_workers = 2;
    struct Job {
        File file;
        CachedFile source;
        uint32_t msize;
        sockaddr_storage peer{};
        socklen_t size = sizeof(peer);
        std::shared_ptr<ImportFile> candidate;
        std::unique_ptr<BulkConnection> connection;
        std::optional<CachedFile> published;
        std::set<uint64_t> demand, ahead;
        uint64_t cursor = 0;
        bool done = false;
        bool verified(uint64_t block) const { return block < cursor || ahead.count(block); }
        void prioritize(uint64_t offset, uint32_t count)
        {
            if (!count || offset >= source.stat.length) return;
            auto last = (offset + std::min<uint64_t>(count, source.stat.length - offset) - 1) / kHashBlock;
            for (auto i = offset / kHashBlock; i <= last; ++i)
                if (!verified(i)) demand.insert(i);
        }
    };
    CacheManager& cache;
    std::mutex mutex;
    std::condition_variable ready;
    std::map<Key, std::shared_ptr<Job>> jobs;
    std::deque<std::shared_ptr<Job>> queue;
    std::vector<std::thread> workers;
    bool stopping = false;

    // Run one checksum batch per turn. Timestamp matches only need to
    // publish the pinned inode and range, regardless of file size.
    bool scan_batch(Job& job)
    {
        auto blocks = (job.source.stat.length + kHashBlock - 1) / kHashBlock;
        std::unique_lock lock(mutex);
        if (stopping || job.cursor >= blocks || !cache.enabled()) return false;
        bool background = job.demand.empty();
        uint64_t first = background ? job.cursor : *job.demand.begin();
        size_t count = 1;
        if (!background) {
            while (count < kHashBatch && job.demand.count(first + count)) ++count;
        }
        lock.unlock();
        if (!job.published && cache.import_by_mtime(*job.candidate)) return false;
        if (background) {
            // SQLite also knows about verified ranges from an interrupted
            // scan. Skip those as well as seeks completed by this job.
            if (!job.published) return false;
            auto gap = cache.next_gap(*job.published, first * kHashBlock, job.source.stat.length);
            if (!gap) return false;
            first = gap->offset / kHashBlock;
            count = std::min<uint64_t>(kHashBatch, (gap->end + kHashBlock - 1) / kHashBlock - first);
        }
        if (!job.published && !cache.has_import_hashes(*job.candidate))
            job.connection = std::make_unique<BulkConnection>(job.peer, job.size, job.file->attachment, job.msize);
        std::vector<unsigned char> hashes;
        if (job.connection) {
            hashes = job.connection->block_hashes(job.file->key, job.source.stat, first, count);
            if (hashes.empty()) return false;
        }
        auto published = cache.import_blocks(*job.candidate, first, count, hashes);
        if (!published) return false;
        lock.lock();
        job.published = published;
        if (background) {
            job.cursor = first;
            job.ahead.erase(job.ahead.begin(), job.ahead.lower_bound(first));
        }
        for (uint64_t i = first; i < first + count; ++i) {
            job.demand.erase(i);
            job.ahead.insert(i);
        }
        while (job.ahead.erase(job.cursor)) ++job.cursor;
        return job.cursor < blocks;
    }

    void run()
    {
        for (;;) {
            std::unique_lock lock(mutex);
            ready.wait(lock, [&] { return stopping || !queue.empty(); });
            if (stopping) return;
            auto next = std::find_if(queue.begin(), queue.end(), [](const auto& j) { return !j->demand.empty(); });
            if (next == queue.end()) next = queue.begin();
            auto job = *next;
            queue.erase(next);
            lock.unlock();
            bool more = false;
            try { more = scan_batch(*job); }
            catch (const std::exception&) {} // Unsupported or changed source. Demand falls back to a normal read.
            lock.lock();
            if (more && !stopping) {
                queue.push_back(job);
            } else {
                cache.finish_import(*job->candidate);
                job->done = true;
                jobs.erase({job->file->key.scope, job->file->key.path});
            }
            lock.unlock();
            ready.notify_all();
        }
    }

public:
    explicit FileImports(CacheManager& cache) : cache(cache) {}
    ~FileImports()
    {
        {
            std::lock_guard lock(mutex);
            stopping = true;
        }
        ready.notify_all();
        for (auto& worker : workers) worker.join();
    }

    void seek(const CacheKey& key, uint64_t offset, uint32_t count)
    {
        std::lock_guard lock(mutex);
        auto it = jobs.find({key.scope, key.path});
        if (it != jobs.end() && same_qid(it->second->source.stat.qid, key.qid))
            it->second->prioritize(offset, count);
    }

    std::optional<ImportRead> request(int primary, const File& file, const CachedFile& cached, uint64_t epoch,
                                      uint32_t msize, uint64_t offset, uint32_t count, const std::atomic<bool>& cancelled)
    {
        Key key{file->key.scope, file->key.path};
        std::unique_lock lock(mutex);
        auto it = jobs.find(key);
        if (it == jobs.end()) {
            if (file->import_checked || jobs.size() >= max_jobs) return {};
            lock.unlock();
            auto candidate = cache.begin_import(file->key, cached, epoch, file->attachment->checked_listings);
            lock.lock();
            it = jobs.find(key);
            if (it == jobs.end()) {
                file->import_checked = true;
                if (!candidate || stopping || cancelled || jobs.size() >= max_jobs) return {};
                auto job = std::make_shared<Job>();
                job->file = file;
                job->source = cached;
                job->candidate = std::move(candidate);
                job->msize = msize;
                if (getpeername(primary, reinterpret_cast<sockaddr*>(&job->peer), &job->size)) return {};
                it = jobs.emplace(key, job).first;
                queue.push_back(job);
                if (workers.size() < std::min(jobs.size(), max_workers)) workers.emplace_back([this] { run(); });
                ready.notify_all();
            }
        }
        auto job = it->second;
        if (!same_file_revision(job->source.stat, cached.stat)) return {};
        file->import_checked = true;
        job->prioritize(offset, count);
        // The scan owns the verification work. An existing public mirror
        // can serve demand immediately, even with every scan worker busy.
        if (file->attachment->checked_listings) {
            auto view = cache.import_view(*job->candidate);
            if (!view || cancelled || (cached.id && (cached.id != view->file.id ||
                                                     cached.generation != view->file.generation))) return {};
            return view;
        }
        auto first = offset / kHashBlock, last = (offset + count - 1) / kHashBlock;
        for (auto i = first; i <= last; ++i) {
            while (!job->verified(i)) {
                if (job->done || stopping || cancelled) return {};
                ready.wait_for(lock, std::chrono::milliseconds(100));
            }
        }
        if (cancelled || !job->published) return {};
        return ImportRead{*job->published, {}, {}};
    }
};

} // namespace

struct MetadataScanner::Impl {
    using Key = std::tuple<std::string, std::string, MetadataKind, MetadataCheck>;
    using WalkKey = std::pair<std::string, std::string>;
    struct Job {
        std::shared_ptr<const Attachment> attachment;
        CacheKey key;
        MetadataKind kind;
        uint32_t msize;
        size_t budget;
        uint64_t epoch;
        MetadataCheck check;
        unsigned retries = 0;
        sockaddr_storage peer{};
        socklen_t size = sizeof(peer);
    };
    struct DirectoryConfirmation {
        std::shared_ptr<const Attachment> attachment;
        int64_t observation;
        uint64_t epoch;
    };
    static constexpr size_t confirmation_bytes_limit = 16 * 1024 * 1024;

    static Key job_key(const CacheKey& key, MetadataKind kind, MetadataCheck check)
    {
        if (check != MetadataCheck::Browse && check != MetadataCheck::WalkObservation)
            check = MetadataCheck::IfDue;
        return {key.scope, key.path, kind, check};
    }

    FileImports imports;
    Impl(ProxyServer& server, unsigned depth, bool reuse)
        : imports(server.cache()), server(server), depth(depth), reuse(reuse) {}
    ~Impl()
    {
        {
            std::lock_guard<std::mutex> lock(mutex);
            stopping = true;
        }
        ready.notify_all();
        publish_ready.notify_all();
        for (auto& worker : workers) worker.join();
        if (publisher.joinable()) publisher.join();
    }

    void run_publisher()
    {
        for (;;) {
            std::function<void(CacheManager&)> write;
            {
                std::unique_lock<std::mutex> lock(mutex);
                publish_ready.wait(lock, [&] { return stopping || !writes.empty(); });
                if (writes.empty()) return;
                write = std::move(writes.front());
                writes.pop_front();
            }
            try {
                write(server.cache());
            } catch (const std::exception& ex) {
                if (server.cache().disable())
                    console::log_line(std::string("cache index unavailable, forwarding reads: ") + ex.what());
            }
        }
    }

    void queue_write(std::function<void(CacheManager&)> write)
    {
        if (!publisher.joinable()) publisher = std::thread([this] { run_publisher(); });
        writes.push_back(std::move(write));
        publish_ready.notify_one();
    }

    void finish_revocation(const CacheKey& child)
    {
        std::lock_guard<std::mutex> lock(mutex);
        auto it = revoking.find({child.scope, child.path});
        if (--it->second == 0) revoking.erase(it);
        --revocations;
    }

    void finish_probe(const Key& id, Job job, bool failed, bool retry_scan, size_t confirmed_bytes = 0)
    {
        std::lock_guard<std::mutex> lock(mutex);
        confirmation_bytes -= confirmed_bytes;
        confirmations.erase(id);
        if (retry_scan && std::get<3>(id) != MetadataCheck::WalkObservation && !stopping) {
            ++job.retries;
            queue.emplace_back(std::move(job));
            ready.notify_one();
            return;
        }
        pending.erase(id);
        if (failed) {
            server.metadata_probe_error();
            if (retry.size() >= 128) retry.erase(retry.begin());
            retry[id] = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        }
    }

    bool publish_confirmation(const Key& id, const Job& job, int64_t observation, uint64_t observed,
                              bool checked, MetadataImage image)
    {
        const auto bytes = image.bytes.size();
        std::lock_guard<std::mutex> lock(mutex);
        if (stopping || writes.size() >= 128 || bytes > confirmation_bytes_limit - confirmation_bytes)
            return false;
        if (job.attachment->checked_listings && checked && image.checked && image.observation == observation)
            confirmations.emplace(id, DirectoryConfirmation{job.attachment, observation, job.epoch});
        confirmation_bytes += bytes;
        auto activity = std::make_shared<console::Activity>("directory stamp queued", job.key.path);
        queue_write([this, id, job, observed, observation, checked, activity, image = std::move(image)](CacheManager& cache) mutable {
            bool failed = false, published = false;
            try {
                activity->start("directory cache write", job.key.path);
                if (server.stat_expiry())
                    published = cache.confirm_directory(job.key, observation, observed, checked, image, job.epoch);
                if (published) server.metadata_stamp_hit();
            } catch (const std::exception&) { failed = true; }
            bool retry_scan = !failed && !published && job.epoch != server.listing_epoch() && job.retries < depth;
            finish_probe(id, std::move(job), failed, retry_scan, image.bytes.size());
        });
        return true;
    }

    bool inspect_walk(Job& job)
    {
        if (job.epoch != server.listing_epoch()) return false;
        console::Activity activity("walk cache check", job.key.path);
        auto prior = server.cache().metadata(job.key, MetadataKind::Stat, UINT16_MAX);
        if (!prior || p9::same_qid(prior->stat.qid, job.key.qid)) return false;
        if (job.key.qid.type == p9::QTDIR && prior->stat.qid.type == p9::QTDIR &&
            prior->stat.qid.path == job.key.qid.path) {
            job.check = MetadataCheck::Changed;
            if (prior->listed && job.budget) {
                job.key.path = parent_path(job.key.path);
                job.key.qid = {};
                job.kind = MetadataKind::Directory;
            }
            return true;
        }
        activity.start("metadata invalidation", job.key.path);
        job.key.qid = prior->stat.qid;
        server.cache().forget_metadata(job.key, job.epoch);
        return false;
    }

    void run()
    {
        std::shared_ptr<BulkConnection> connection;
        for (;;) {
            Job job;
            {
                std::unique_lock<std::mutex> lock(mutex);
                ready.wait(lock, [&] { return stopping || !queue.empty(); });
                if (stopping) return;
                job = std::move(queue.front());
                queue.pop_front();
            }
            bool failed = false;
            bool retry_scan = false;
            const auto id = job_key(job.key, job.kind, job.check);
            const bool walk_observation = job.check == MetadataCheck::WalkObservation;
            const bool browse = job.check == MetadataCheck::Browse;
            const bool parent = job.check == MetadataCheck::Parent;
            std::optional<int64_t> observation;
            try {
                if (walk_observation && !inspect_walk(job)) {
                    std::lock_guard<std::mutex> lock(mutex);
                    pending.erase(id);
                    continue;
                }
                auto epoch = server.listing_epoch();
                bool changed = job.check == MetadataCheck::Changed;
                bool names = job.check == MetadataCheck::CachedNames;
                auto expiry = server.stat_expiry();
                if (names) expiry = std::min(expiry, kNegativeWalkExpiry);
                bool due = !browse && server.cache().metadata_probe_due(job.key, job.kind, expiry,
                                                              names || epoch != job.epoch, changed, observation);
                bool revision = !due && job.check == MetadataCheck::DirectoryRevision && observation;
                std::vector<BrowseDirectory> rows;
                if (browse && epoch == job.epoch) {
                    // One capture window plus an equally bounded set of replies in flight.
                    size_t limit = std::min<size_t>(128, job.budget / (2u + UINT16_MAX));
                    rows = server.cache().browse_directories(job.key, server.stat_expiry(), limit);
                }
                if (due || revision || !rows.empty()) {
                    if (!connection || connection->closed() || connection->attachment->scope != job.key.scope)
                        connection = std::make_shared<BulkConnection>(job.peer, job.size, job.attachment, job.msize);
                }
                if (!rows.empty()) {
                    console::Activity activity("browse", job.key.path);
                    server.metadata_probe();
                    connection->browse(server, job.key, rows, epoch);
                } else if (due || revision) {
                    console::Activity activity(job.kind == MetadataKind::Directory ? "directory check" : "stat check",
                                               job.key.path);
                    job.epoch = epoch;
                    auto observed = now_seconds();
                    server.metadata_probe();
                    bool matched = false, published = false;
                    if (revision) {
                        // A walk (stat for the root) detects added or removed names without
                        // scanning children or extending the lifetime of their attributes.
                        matched = same_qid(job.key.qid, connection->directory_revision(job.key.path));
                        changed = !matched;
                        published = matched;
                    }
                    if (job.kind == MetadataKind::Directory && observation && !changed && !revision) {
                        if (auto remote = connection->directory_stamp(job.key.path, job.attachment->checked_listings)) {
                            server.metadata_stamp_check();
                            auto image = server.cache().metadata(job.key, job.kind, job.budget);
                            if (image) {
                                DirectoryDigest digest(image->stat.qid);
                                digest.add(image->bytes);
                                matched = digest.finish() == *remote;
                                if (matched && server.stat_expiry() &&
                                    publish_confirmation(id, job, *observation, observed,
                                                         connection->walk_checked_listings(), std::move(*image))) {
                                    if (!reuse) connection.reset();
                                    continue;
                                }
                            }
                        }
                    } else if (!parent && !matched && job.kind == MetadataKind::Directory && job.attachment->checked_listings &&
                               !connection->walk_checked_listings()) {
                        // The revision already changed. Establish the listing contract
                        // on this connection before the full scan, without hashing it twice.
                        connection->open_directory_stamp(job.key.path, true);
                    }
                    if (!matched) {
                        auto result = connection->scan(job.key.path, job.kind, job.budget, parent);
                        activity.start("metadata cache write", job.key.path);
                        job.key.qid = result.qid;
                        auto source = job.kind == MetadataKind::Directory && (parent || connection->walk_checked_listings()) ?
                                      MetadataSource::WalkCheckedDirectory : MetadataSource::WalkedPath;
                        published = server.stat_expiry() &&
                            server.cache().save_metadata(job.key, job.kind, result.records, observed, 0,
                                                         result.eof_count, job.epoch, source, observation,
                                                         parent && !observation);
                    }
                    // Another directory may have changed while this scan was on the wire.
                    // Recheck a still-indexed path. Withdrawn evidence stays withdrawn.
                    retry_scan = !published && job.epoch != server.listing_epoch() && job.retries < depth;
                }
            } catch (const ScanChanged&) {
                // The scan straddled a change. Keep the last complete snapshot
                // and retry once from a new attachment even if the client left.
                failed = true;
                retry_scan = job.retries == 0;
            } catch (const RemoteError&) {
                // Failing to list a parent speculatively says nothing about
                // permission to walk or stat an individual file inside it.
                try { if (!browse && !parent) server.cache().forget_metadata(job.key, job.epoch, job.kind, observation); }
                catch (const std::exception&) { server.cache().disable(); }
                failed = true;
            } catch (const std::exception&) {
                // A transport failure cannot establish a new revision or EOF.
                failed = true;
            }
            if (failed || !reuse) connection.reset();
            finish_probe(id, std::move(job), failed, retry_scan);
        }
    }

    ProxyServer& server;
    unsigned depth;
    bool reuse, stopping = false;
    std::mutex mutex;
    std::condition_variable ready;
    std::condition_variable publish_ready;
    std::thread publisher;
    std::deque<std::function<void(CacheManager&)>> writes;
    std::map<WalkKey, unsigned> revoking;
    std::atomic<unsigned> revocations{0};
    std::vector<std::thread> workers;
    std::deque<Job> queue;
    std::set<Key> pending;
    std::map<Key, std::chrono::steady_clock::time_point> retry;
    std::map<Key, std::chrono::steady_clock::time_point> revision_checks;
    std::map<Key, DirectoryConfirmation> confirmations;
    size_t confirmation_bytes = 0;
};

MetadataScanner::MetadataScanner(ProxyServer& server, unsigned depth, bool reuse)
    : impl_(std::make_unique<Impl>(server, depth, reuse)) {}
MetadataScanner::~MetadataScanner() = default;

std::optional<ImportRead> MetadataScanner::import_file(int primary, const File& file, const CachedFile& cached,
                                                      uint64_t epoch, uint32_t msize, uint64_t offset,
                                                      uint32_t count, const std::atomic<bool>& cancelled)
{
    return impl_->imports.request(primary, file, cached, epoch, msize, offset, count, cancelled);
}

void MetadataScanner::seek_import(const CacheKey& key, uint64_t offset, uint32_t count)
{
    impl_->imports.seek(key, offset, count);
}

bool MetadataScanner::checking_directory(const CacheKey& directory) const
{
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return impl_->pending.count(Impl::job_key(directory, MetadataKind::Directory, MetadataCheck::IfDue)) != 0;
}

bool MetadataScanner::directory_confirmed(const CacheKey& directory, const std::shared_ptr<const Attachment>& attachment,
                                          int64_t observation, uint64_t epoch) const
{
    auto id = Impl::job_key(directory, MetadataKind::Directory, MetadataCheck::IfDue);
    std::lock_guard<std::mutex> lock(impl_->mutex);
    auto it = impl_->confirmations.find(id);
    return it != impl_->confirmations.end() && it->second.attachment == attachment &&
           it->second.observation == observation && it->second.epoch == epoch;
}

void MetadataScanner::publish(std::function<void(CacheManager&)> write, bool wait)
{
    std::future<void> result;
    if (wait) {
        auto required = std::make_shared<std::packaged_task<void(CacheManager&)>>(std::move(write));
        result = required->get_future();
        write = [required](CacheManager& cache) { (*required)(cache); };
    }
    auto& state = *impl_;
    {
        std::lock_guard<std::mutex> lock(state.mutex);
        // Cold walks and stats can still complete when the cache writer is backed up.
        if (state.stopping || (!wait && state.writes.size() >= 128)) return;
        state.queue_write(std::move(write));
    }
    if (wait) result.get();
}

void MetadataScanner::revoke_walk(CacheKey child, bool walk_checked, bool locally_revoked)
{
    auto& state = *impl_;
    std::lock_guard<std::mutex> lock(state.mutex);
    if (state.stopping || !state.server.cache_enabled()) {
        if (locally_revoked) state.server.expire_listings();
        return;
    }
    if (state.revocations >= 1024) {
        // Never keep serving saved proofs after dropping a revocation.
        if (state.server.cache().disable())
            console::log_line("cache index disabled: too many pending walk revocations");
        state.server.expire_listings();
        return;
    }
    ++state.revoking[{child.scope, child.path}];
    ++state.revocations;
    state.queue_write([&state, child = std::move(child), walk_checked, locally_revoked](CacheManager& cache) {
        // The queue publishes earlier successes before removing their proof.
        // Keep the name fenced until the disk commit and epoch update finish.
        try {
            if (cache.revoke_walk(child, walk_checked) || locally_revoked || !cache.enabled())
                state.server.expire_listings();
        } catch (const std::exception& ex) {
            if (cache.disable())
                console::log_line(std::string("cache index unavailable, forwarding reads: ") + ex.what());
            state.server.expire_listings();
        }
        state.finish_revocation(child);
    });
}

bool MetadataScanner::walk_revoking(const std::string& scope, const std::string& parent, const std::string& name) const
{
    auto& state = *impl_;
    if (!state.revocations) return false;
    std::lock_guard<std::mutex> lock(state.mutex);
    return state.revoking.count({scope, parent.empty() ? name : parent + "/" + name}) != 0;
}

void MetadataScanner::request(int primary, const std::shared_ptr<const Attachment>& attachment,
                              CacheKey key, MetadataKind kind, uint32_t msize, size_t budget, uint64_t epoch, MetadataCheck check)
{
    const bool browse = check == MetadataCheck::Browse;
    auto id = Impl::job_key(key, kind, check);
    auto& s = *impl_;
    std::lock_guard<std::mutex> lock(s.mutex);
    auto retry = s.retry.find(id);
    if (retry != s.retry.end()) {
        if (std::chrono::steady_clock::now() < retry->second) return;
        s.retry.erase(retry);
    }
    if (s.pending.size() >= 128 || s.pending.count(id)) return;
    if (check == MetadataCheck::DirectoryRevision || browse) {
        auto now = std::chrono::steady_clock::now();
        auto last = s.revision_checks.find(id);
        if (last != s.revision_checks.end() && now - last->second < std::chrono::seconds(1)) return;
        if (s.revision_checks.size() >= 128 && last == s.revision_checks.end())
            s.revision_checks.erase(s.revision_checks.begin());
        s.revision_checks[id] = now;
    }
    Impl::Job job{attachment, std::move(key), kind, msize, budget, epoch, check};
    if (getpeername(primary, reinterpret_cast<sockaddr*>(&job.peer), &job.size)) return;
    s.pending.insert(std::move(id));
    if (browse) s.queue.emplace_front(std::move(job));
    else s.queue.emplace_back(std::move(job));
    if (s.workers.size() < s.depth && s.workers.size() < s.pending.size())
        s.workers.emplace_back([&s] { s.run(); });
    s.ready.notify_one();
}

struct BulkPool::Impl {
    Impl(int primary, BulkOptions settings) : options(settings), slots(settings.connections)
    {
        if (getpeername(primary, reinterpret_cast<sockaddr*>(&peer), &size))
            throw std::system_error(errno, std::generic_category(), "get upstream peer");
    }
    Slot* available(const File& file, bool readahead, bool warm_only)
    {
        // Spread the first batches over the pool before assigning a second
        // batch to any socket. Both batches share the same read tag budget.
        Slot* best = nullptr;
        unsigned best_load = 0;
        bool warm = false;
        for (size_t i = 0; i < slots.size(); ++i) {
            auto& slot = slots[(next + i) % slots.size()];
            if (slot.preparing) continue;
            bool matches = slot.matches(file);
            if (!matches && (warm_only || !slot.idle())) continue;
            if (readahead) {
                if (slot.batches.size() >= options.ahead_batches() ||
                    slot.demands + options.ahead_depth() > options.depth) continue;
            } else if (slot.demands + (slot.batches.empty() ? 0 : options.ahead_depth()) >= options.depth) continue;
            unsigned load = slot.demands + slot.batches.size() * options.ahead_depth();
            if (!best || load < best_load || (load == best_load && matches && !warm)) {
                best = &slot;
                best_load = load;
                warm = matches;
            }
        }
        return best;
    }

    Slot* acquire(const File& file, uint32_t msize, Batch* batch, const std::atomic<bool>& cancelled)
    {
        std::unique_lock<std::mutex> lock(mutex);
        bool readahead = batch != nullptr;
        Slot* slot = nullptr;
        if (!readahead) ++foreground_waiters;
        ready.wait(lock, [&] {
            if (cancelled || file->retired) return true;
            if (readahead && foreground_waiters) return false;
            // A failed secondary backs off new opens, but other sessions
            // can still serve and verify blocks for this same file.
            bool warm_only = steady_seconds() < file->retry_after;
            if ((slot = available(file, readahead, warm_only))) return true;
            return warm_only && std::none_of(slots.begin(), slots.end(),
                                             [&](const Slot& s) { return s.matches(file); });
        });
        if (!readahead) {
            --foreground_waiters;
            ready.notify_all();
        }
        if (!slot || cancelled || file->retired) return nullptr;
        next = (slot - slots.data() + 1) % slots.size();
        if (slot->idle() && !slot->matches(file))
            slot->connection = std::make_shared<BulkConnection>(peer, size, file->attachment, msize);
        if (batch) slot->batches.push_back(batch);
        else ++slot->demands;
        return slot;
    }

    void release(Slot& slot, const Batch* batch)
    {
        std::lock_guard<std::mutex> lock(mutex);
        if (batch) slot.batches.erase(std::find(slot.batches.begin(), slot.batches.end(), batch));
        else --slot.demands;
        if (slot.idle() && (!options.reuse || slot.connection->closed())) slot.connection.reset();
        ready.notify_all();
    }
    BulkOptions options;
    sockaddr_storage peer{};
    socklen_t size = sizeof(peer);
    std::mutex mutex;
    std::condition_variable ready;
    std::vector<Slot> slots;
    size_t next = 0;
    unsigned foreground_waiters = 0;
};

BulkPool::BulkPool(int primary, BulkOptions options) : impl_(std::make_unique<Impl>(primary, options)) {}
BulkPool::~BulkPool() = default;

void BulkPool::preconnect(const std::shared_ptr<const Attachment>& attachment, uint32_t msize)
{
    std::shared_ptr<BulkConnection> conn;
    {
        std::lock_guard<std::mutex> lock(impl_->mutex);
        auto& slot = impl_->slots.front();
        if (slot.connection) return;
        conn = std::make_shared<BulkConnection>(impl_->peer, impl_->size, attachment, msize);
        slot.connection = conn;
    }
    // A demand arriving during setup joins the same call_once. No file
    // is walked, opened or read until the control connection authorizes it.
    conn->connect_data();
}

void BulkPool::prepare(unsigned index, const File& file, const StatInfo& stat, uint32_t msize)
{
    auto& slot = impl_->slots[index];
    std::shared_ptr<BulkConnection> conn;
    {
        std::lock_guard<std::mutex> lock(impl_->mutex);
        if (!slot.idle() || file->retired || file->detached || impl_->foreground_waiters ||
            steady_seconds() < file->retry_after) return;
        if (slot.connection) {
            if (!slot.matches(file) || slot.connection->has_file(file)) return;
        } else {
            try {
                slot.connection = std::make_shared<BulkConnection>(impl_->peer, impl_->size, file->attachment, msize);
            } catch (const std::exception&) { return; }
        }
        slot.preparing = true;
        conn = slot.connection;
    }
    try { conn->prepare(file, stat); }
    catch (const Cancelled&) {}
    catch (const std::exception&) { conn->stop(); }
    std::lock_guard<std::mutex> lock(impl_->mutex);
    slot.preparing = false;
    if (conn->closed()) slot.connection.reset();
    impl_->ready.notify_all();
}

void BulkPool::wake()
{
    std::lock_guard<std::mutex> lock(impl_->mutex);
    for (auto& slot : impl_->slots) if (slot.connection) slot.connection->wake();
    impl_->ready.notify_all();
}

bool BulkPool::retry_stalled(const File& file, uint64_t offset)
{
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (file->retired || file->detached || impl_->foreground_waiters) return false;
    const auto cutoff = Clock::now() - std::chrono::seconds(1);
    for (auto& slot : impl_->slots) {
        if (slot.demands || slot.batches.empty() || !slot.matches(file)) continue;
        // A socket failure retries both rolling batches. Never interrupt a
        // foreground request, an unrelated file, or a batch on its last try.
        if (std::any_of(slot.batches.begin(), slot.batches.end(), [&](auto b) {
                return b->file != file.get() || b->retry;
            })) continue;
        if (std::none_of(slot.batches.begin(), slot.batches.end(), [&](auto b) {
                return offset >= b->offset && offset - b->offset < b->count;
            })) continue;
        if (std::none_of(impl_->slots.begin(), impl_->slots.end(), [&](const Slot& other) {
                return other.idle() && other.matches(file) && other.connection->has_file(file);
            })) return false;
        // Use the normal one-retry path, including its post-read stat.
        return slot.connection->stop_stalled(cutoff, offset);
    }
    return false;
}

void BulkPool::reset()
{
    std::lock_guard<std::mutex> lock(impl_->mutex);
    for (auto& slot : impl_->slots) if (slot.connection) slot.connection->stop();
    impl_->ready.notify_all();
}

void BulkPool::retire(const File& file)
{
    if (!file) return;
    std::vector<std::shared_ptr<BulkConnection>> connections;
    {
        std::lock_guard<std::mutex> lock(impl_->mutex);
        for (auto& slot : impl_->slots)
            if (slot.connection && slot.connection->attachment == file->attachment)
                connections.push_back(slot.connection);
    }
    for (auto& conn : connections) {
        try { conn->retire(file); }
        catch (const std::exception&) { conn->stop(); }
    }
}

std::optional<std::vector<unsigned char>> BulkPool::read(const File& file, const StatInfo& stat,
    uint32_t msize, uint64_t offset, uint32_t count, const std::atomic<bool>& cancelled, BulkRead kind,
    bool& changed, const ReadAheadProgress* progress)
{
    bool readahead = kind == BulkRead::ReadAhead;
    for (unsigned attempt = 0; attempt < 2; ++attempt) {
        Batch batch{file.get(), offset, count, attempt != 0};
        auto slot = impl_->acquire(file, msize, readahead ? &batch : nullptr, cancelled);
        if (!slot) return {};
        auto conn = slot->connection;
        std::optional<std::vector<unsigned char>> data;
        bool retry = false;
        try {
            data = conn->read(file, stat, offset, count, cancelled, kind, changed,
                              readahead ? impl_->options.ahead_depth() : 1, progress);
        } catch (const Cancelled&) {
            // Cancellation or a changed revision only retires this batch.
        } catch (const std::exception&) {
            file->retry_after = steady_seconds() + 5;
            conn->stop();
            retry = !changed;
        }
        impl_->release(*slot, readahead ? &batch : nullptr);
        if (!retry) return data;
    }
    return {};
}

} // namespace p9proxy
