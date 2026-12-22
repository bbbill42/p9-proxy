#include "cache.h"
#include "bulk.h"
#include "console.h"
#include "dirstamp.h"
#include "fd.h"
#include "localfs.h"
#include "p9.h"

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <cctype>
#include <clocale>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <future>
#include <getopt.h>
#include <iostream>
#include <iterator>
#include <limits>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <netdb.h>
#include <netinet/in.h>
#include <optional>
#include <poll.h>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <thread>
#include <tuple>
#include <unordered_map>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {

constexpr std::size_t kDefaultMaxFrameSize = 64 * 1024 * 1024;
constexpr int kListenBacklog = 128;

using namespace p9proxy::p9;

using p9proxy::console::log_line;
using p9proxy::console::Activity;
using p9proxy::console::trace_wait;
using Clock = std::chrono::steady_clock;

struct Endpoint {
    std::string host;
    std::string port;
};

struct Options {
    std::string listen_port;
    std::string unix_socket;
    Endpoint target{"localhost", "564"};
    std::string cache_root;
    std::vector<std::string> exports;
    std::string database = "sqlite";
    std::size_t max_frame_size = kDefaultMaxFrameSize;
    std::size_t readahead = p9proxy::kDefaultReadahead;
    uint64_t stat_expiry = p9proxy::kDefaultStatExpiry;
    p9proxy::BulkOptions bulk;
    std::size_t metadata_readahead = 1024 * 1024;
    unsigned metadata_depth = 8;
    bool lookup_cache = true;
    bool cache_directory_opens = true;
    bool split_reads = false;
    bool verbose = false;
    bool monitor = false;
    bool standalone = false;
    bool track_atime = false;
};

using p9proxy::UniqueFd;
using p9proxy::SocketWatch;

struct Pending;
using Request = std::shared_ptr<Pending>;

constexpr uint32_t kMaxDirectoryRecord = 2u + UINT16_MAX;
constexpr uint32_t kIoHeaderSize = 24;
constexpr uint32_t kBulkReadAheadPayload = 1024 * 1024;
constexpr uint32_t kLocalReadWindow = 8 * 1024 * 1024;
constexpr size_t kListingByteLimit = 4 * 1024 * 1024;
constexpr size_t kListingPageLimit = 64;
constexpr size_t kWalkAheadLimit = 128;
constexpr size_t kWalkProofLimit = 1024;
constexpr size_t kMaxWalkElements = 16; // 9P2000 MAXWELEM

struct DirectoryStream {
    uint32_t fid;
    uint64_t opened, epoch;
    uint32_t iounit;
    bool busy = false, client_started = false, paused = false, retiring = false;
    uint64_t next_offset = 0, fetched_offset = 0;
    size_t consumed = 0, buffered = 0;
    std::deque<std::shared_ptr<const DirectoryPage>> pages;
    std::shared_ptr<DirectoryPage> capture;
    std::optional<uint32_t> empty_count;
    uint32_t largest_read = 0;
    uint64_t scan = 0, eof_observed = 0;
    uint64_t replay_observed = 0, replay_modified = 0;
    bool eof_delivered = false;
    bool disk_replay = false;
    // An open served from SQLite pins one complete image, including across rewinds.
    std::shared_ptr<const DirectoryPage> local_page;
    std::optional<Frame> read_error;
    std::weak_ptr<Pending> prefetch;
    std::deque<std::weak_ptr<Pending>> waiting;
};

enum class DirectoryStart { UpstreamOpen, CachedOpen, Rewind };

struct Listing {
    std::shared_ptr<const p9proxy::Attachment> attachment;
    std::string parent;
    uint64_t observed, epoch, scan, offset;
    std::shared_ptr<const DirectoryPage> page;
    Qid directory;
    std::unordered_map<size_t, uint64_t> verified_walks;
    bool from_disk = false;
    bool checked_complete = false;
    uint64_t modified = 0;
    bool checking_siblings = false;
    uint64_t last_probe = 0;
    std::shared_ptr<const std::atomic<bool>> publication{};
    uint32_t eof_count = 0;

    bool live_checked() const { return !from_disk && attachment->checked_listings; }
    // A live page already proves its positive entries. Require publication
    // before using a complete page as evidence for missing names.
    bool checked() const { return checked_complete && (!publication || *publication); }
};

struct DirectorySnapshot {
    std::shared_ptr<const p9proxy::Attachment> attachment;
    std::string path;
    Qid qid;
    uint64_t observed, epoch, modified;
    size_t bytes;
    uint32_t eof_count;
    // Evicting a listing page also makes the snapshot ineligible for replay.
    std::vector<std::weak_ptr<const DirectoryPage>> pages;
};

struct FidStat {
    Frame reply;
    StatInfo stat;
    uint64_t observed, epoch;
    std::shared_ptr<const p9proxy::Attachment> attachment;
    std::optional<std::string> path;
};

struct FidInfo;

struct CachedNameFid {
    uint32_t parent_id;
    std::weak_ptr<FidInfo> parent;
    std::vector<std::string> names;
    std::vector<Qid> qids;
    uint64_t epoch = 0, checked_at = 0;
    bool opening = false, binding = false, stale = false;
    std::weak_ptr<Pending> pending_stat;
    std::optional<Frame> failure;
    std::deque<std::weak_ptr<Pending>> waiting;
};

struct WalkProof {
    Qid directory, child;
    uint64_t observed, epoch;
};

// A directory fid can be clunked and walked again between folder visits.
// The attachment and pathname identify its lookup cache. The QID in each
// proof also has to match the directory reached by the new fid.
using WalkKey = std::tuple<std::shared_ptr<const p9proxy::Attachment>, std::string, std::string>;

struct WalkCandidate {
    uint32_t parent_id;
    std::weak_ptr<FidInfo> parent;
    std::string name;
    StatInfo stat;
    uint64_t observed, epoch;
    bool from_disk;
};

struct FileReadAhead {
    std::shared_ptr<const p9proxy::OpenFile> file;
    p9proxy::CachedFile cached;
    // The connection mutex protects the first unassigned byte, window and
    // non-overlapping ranges being fetched and verified by the bulk sockets.
    uint64_t offset = 0, position = 0, window = 0;
    std::map<uint64_t, uint64_t> in_flight;
    unsigned prepare_slots = 0;
    std::deque<std::weak_ptr<Pending>> readers;
    std::atomic<uint64_t> reader_epoch{0};
    Clock::time_point next_stall_check{};
    uint32_t msize, block_size, batch_size;
    std::atomic<bool> cancelled{false};

    uint64_t end(uint64_t cap) const { return position + std::min(window, cap); }

    bool ready(uint64_t cap) const
    {
        auto limit = end(cap);
        // Let small sequential reads refill the pipeline before the window
        // reaches a full block. The final short block can never grow.
        auto threshold = std::min<uint64_t>(block_size, window / 2);
        return offset < limit && (in_flight.empty() || limit == cached.stat.length || limit - offset >= threshold);
    }

    bool covers(uint64_t pos, uint64_t cap) const
    {
        if (cancelled) return false;
        if (pos == offset && pos < end(cap)) return true;
        return fetching(pos);
    }

    bool fetching(uint64_t pos) const
    {
        auto next = in_flight.upper_bound(pos);
        return next != in_flight.begin() && pos < std::prev(next)->second;
    }

    bool same_file(const p9proxy::CachedFile& other) const
    {
        return cached.id == other.id && cached.generation == other.generation;
    }
};

uint64_t readahead_window(uint64_t sequential_bytes, uint64_t cap)
{
    return sequential_bytes > cap / 2 ? cap : sequential_bytes * 2;
}

struct SequentialReads {
    uint64_t start = 0, requested_end = 0;
    std::map<uint64_t, uint16_t> outstanding;

    // Requests in this run are adjacent. Everything before the earliest
    // outstanding offset has been delivered, even if replies arrive out of order.
    uint64_t position() const
    {
        return outstanding.empty() ? requested_end : outstanding.begin()->first;
    }

    bool begin(const ReadRequest& read, uint16_t tag)
    {
        bool seek = read.offset != requested_end;
        if (seek) {
            start = read.offset;
            outstanding.clear();
        }
        requested_end = read.offset + std::min<uint64_t>(read.count, UINT64_MAX - read.offset);
        outstanding[read.offset] = tag;
        return seek;
    }

    uint64_t including(const ReadRequest& read, uint16_t tag, uint32_t count) const
    {
        auto first = outstanding.begin();
        if (first == outstanding.end() || first->first != read.offset || first->second != tag) return 0;
        return read.offset - start + count;
    }

    bool complete(const ReadRequest& read, uint16_t tag, uint32_t count)
    {
        auto it = outstanding.find(read.offset);
        if (it == outstanding.end() || it->second != tag) return false;
        bool advances = it == outstanding.begin() && count;
        if (count < read.count) {
            // The client can continue at the short reply. Later pipelined
            // requests are across a gap and cannot grow this run.
            requested_end = read.offset + std::min<uint64_t>(count, UINT64_MAX - read.offset);
            outstanding.erase(std::next(it), outstanding.end());
        }
        outstanding.erase(it);
        return advances;
    }
};

// Only fids descended from the same attach share this evidence. It can
// relax the age check, never substitute for a missing or revoked SQLite row.
struct BrowseAccess {
    enum Grant { Walked = 1, Opened = 2, Listed = 4 };
    struct Entry {
        Qid qid;
        unsigned grants = 0;
        std::shared_ptr<const std::atomic<bool>> listed{};
    };
    std::unordered_map<std::string, Entry> paths;
    std::string previous_directory;
    uint64_t previous_visit = 0;

    void remember(const std::string& path, const Qid& qid, Grant grant,
                  std::shared_ptr<const std::atomic<bool>> publication = {})
    {
        auto& entry = paths[path];
        if (!same_qid(entry.qid, qid)) entry = Entry{qid};
        if (grant == Listed && publication) {
            if (entry.listed && *entry.listed) entry.grants |= Listed;
            entry.listed = std::move(publication);
        } else entry.grants |= grant;
    }

    bool known(const std::string& path, const Qid& qid, Grant grant) const
    {
        auto it = paths.find(path);
        if (it == paths.end() || !same_qid(it->second.qid, qid)) return false;
        const auto& entry = it->second;
        return (entry.grants & grant) || (grant == Listed && entry.listed && *entry.listed);
    }
};

struct FidInfo {
    bool preparing_write = false;
    std::list<std::weak_ptr<Pending>> after_write;
    std::weak_ptr<p9proxy::CacheManager::WriteGuard> active_write;
    std::shared_ptr<const p9proxy::Attachment> attachment;
    std::shared_ptr<BrowseAccess> access;
    std::optional<std::string> path;
    Qid qid;
    uint64_t qid_observed = 0;
    std::weak_ptr<const FidStat> last_stat;
    std::optional<CachedNameFid> cached_name;
    std::set<uint32_t> cached_children;
    bool opened = false;
    std::weak_ptr<const DirectoryPage> probe_page;
    size_t probe_from = 0, probe_to = 0;
    uint32_t client_iounit = 0;
    std::shared_ptr<const p9proxy::OpenFile> open;
    bool bulk_prepared = false;
    bool remove_on_close = false;
    std::optional<StatInfo> uncached_file_type;
    std::optional<p9proxy::CachedFile> read_hint;
    std::shared_ptr<const p9proxy::LocalFile> local_file;
    std::shared_ptr<p9proxy::ImportStatus> import_status;
    uint64_t last_read_stat_check = 0;
    SequentialReads reads;
    std::shared_ptr<DirectoryStream> directory;
};

struct LocalWindow {
    std::weak_ptr<const p9proxy::OpenFile> file;
    std::shared_ptr<const std::atomic<bool>> valid;
    uint64_t generation = 0, offset = 0, verified_end = 0;
    std::vector<unsigned char> bytes;
};

[[noreturn]] void usage(const char* prog, int exit_code)
{
    std::cerr << "usage: " << prog
              << " (-p <listen-port> | --unix <socket-path>) [--root <path>] [--db sqlite|mysql|postgres] "
              << "[--readahead <size>] [--stat-expiry <duration>] "
              << "[--data-connections N] [--pipeline-depth N] [--no-reuse-connections] "
              << "[--metadata-readahead size] [--metadata-depth N] "
              << "[--no-lookup-cache] [--no-directory-open-cache] [--atime] "
              << "[--standalone [--export <name>:<path>]...] [-m|--monitor] [-v] [target-host:target-port]\n"
              << "       standalone: --root <path> is shorthand for --export /:<path>\n"
              << "       target defaults to localhost:564\n";
    std::exit(exit_code);
}

bool parse_listen_port(const std::string& text)
{
    if (text.empty()) {
        return false;
    }

    char* end = nullptr;
    errno = 0;
    long value = std::strtol(text.c_str(), &end, 10);
    return errno == 0 && end != nullptr && *end == '\0' && value >= 0 &&
           value <= 65535;
}

bool parse_size_arg(const std::string& text, std::size_t& out)
{
    if (text.empty() || !std::isdigit(static_cast<unsigned char>(text.front()))) {
        return false;
    }

    char* end = nullptr;
    errno = 0;
    unsigned long long value = std::strtoull(text.c_str(), &end, 10);
    if (errno != 0 || end == text.c_str()) {
        return false;
    }

    std::string suffix(end);
    std::transform(suffix.begin(), suffix.end(), suffix.begin(), [](char ch) {
        return static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    });

    unsigned long long scale = 1;
    if (suffix.empty() || suffix == "b") {
        scale = 1;
    } else if (suffix == "k" || suffix == "kb") {
        scale = 1024ULL;
    } else if (suffix == "m" || suffix == "mb") {
        scale = 1024ULL * 1024ULL;
    } else if (suffix == "g" || suffix == "gb") {
        scale = 1024ULL * 1024ULL * 1024ULL;
    } else {
        return false;
    }

    if (value > std::numeric_limits<std::size_t>::max() / scale) {
        return false;
    }
    out = static_cast<std::size_t>(value * scale);
    return true;
}

bool parse_duration_arg(const std::string& text, uint64_t& out)
{
    if (text.empty() || !std::isdigit(static_cast<unsigned char>(text.front()))) {
        return false;
    }

    char* end = nullptr;
    errno = 0;
    unsigned long long value = std::strtoull(text.c_str(), &end, 10);
    if (errno != 0 || end == text.c_str()) {
        return false;
    }

    std::string suffix(end);
    std::transform(suffix.begin(), suffix.end(), suffix.begin(), [](char ch) {
        return static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    });

    unsigned long long scale = 1;
    if (suffix.empty() || suffix == "s" || suffix == "sec" ||
        suffix == "secs") {
        scale = 1;
    } else if (suffix == "m" || suffix == "min" || suffix == "mins") {
        scale = 60ULL;
    } else if (suffix == "h" || suffix == "hr" || suffix == "hrs") {
        scale = 60ULL * 60ULL;
    } else if (suffix == "d" || suffix == "day" || suffix == "days") {
        scale = 24ULL * 60ULL * 60ULL;
    } else {
        return false;
    }

    if (value > std::numeric_limits<uint64_t>::max() / scale) {
        return false;
    }
    out = static_cast<uint64_t>(value * scale);
    return true;
}

Endpoint parse_endpoint(const std::string& text)
{
    if (text.empty()) {
        throw std::runtime_error("empty target");
    }

    Endpoint endpoint;
    if (text[0] == '[') {
        std::size_t close = text.find(']');
        if (close == std::string::npos || close == 1 ||
            close + 1 >= text.size() || text[close + 1] != ':') {
            throw std::runtime_error("invalid bracketed target");
        }
        endpoint.host = text.substr(1, close - 1);
        endpoint.port = text.substr(close + 2);
    } else {
        std::size_t colon = text.rfind(':');
        if (colon == std::string::npos || colon == 0 ||
            colon + 1 == text.size()) {
            throw std::runtime_error("target must be host:port");
        }
        if (text.find(':') != colon) {
            throw std::runtime_error(
                "IPv6 targets must use [address]:port syntax");
        }
        endpoint.host = text.substr(0, colon);
        endpoint.port = text.substr(colon + 1);
    }

    if (endpoint.host.empty() || endpoint.port.empty()) {
        throw std::runtime_error("target must be host:port");
    }
    return endpoint;
}

std::string format_endpoint(const Endpoint& endpoint)
{
    if (endpoint.host.find(':') != std::string::npos) {
        return "[" + endpoint.host + "]:" + endpoint.port;
    }
    return endpoint.host + ":" + endpoint.port;
}

std::string sockaddr_name(const sockaddr* addr, socklen_t addr_len)
{
    char host[NI_MAXHOST];
    char service[NI_MAXSERV];

    int rc = getnameinfo(addr,
                         addr_len,
                         host,
                         sizeof(host),
                         service,
                         sizeof(service),
                         NI_NUMERICHOST | NI_NUMERICSERV);
    if (rc != 0) {
        return "<unknown>";
    }

    std::string host_text(host);
    if (host_text.find(':') != std::string::npos) {
        return "[" + host_text + "]:" + service;
    }
    return host_text + ":" + service;
}

std::string local_socket_name(int fd)
{
    sockaddr_storage addr {};
    socklen_t addr_len = sizeof(addr);

    if (getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &addr_len) == -1) {
        return "<unknown>";
    }
    return sockaddr_name(reinterpret_cast<const sockaddr*>(&addr), addr_len);
}

UniqueFd create_listener(const std::string& port)
{
    addrinfo hints {};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;

    addrinfo* results = nullptr;
    int rc = getaddrinfo(nullptr, port.c_str(), &hints, &results);
    if (rc != 0) {
        throw std::runtime_error(std::string("getaddrinfo listen: ") +
                                 gai_strerror(rc));
    }

    UniqueFd listener;
    std::string last_error;

    for (addrinfo* addr = results; addr != nullptr; addr = addr->ai_next) {
        UniqueFd fd(socket(addr->ai_family, addr->ai_socktype,
                           addr->ai_protocol));
        if (fd.get() < 0) {
            last_error = std::strerror(errno);
            continue;
        }

        int one = 1;
        setsockopt(fd.get(), SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

        if (addr->ai_family == AF_INET6) {
            int off = 0;
            setsockopt(fd.get(),
                       IPPROTO_IPV6,
                       IPV6_V6ONLY,
                       &off,
                       sizeof(off));
        }

        if (bind(fd.get(), addr->ai_addr, addr->ai_addrlen) == -1) {
            last_error = std::strerror(errno);
            continue;
        }

        if (listen(fd.get(), kListenBacklog) == -1) {
            last_error = std::strerror(errno);
            continue;
        }

        listener = std::move(fd);
        break;
    }

    freeaddrinfo(results);

    if (listener.get() < 0) {
        if (last_error.empty()) {
            last_error = "no usable listen address";
        }
        throw std::runtime_error("listen failed: " + last_error);
    }

    return listener;
}

class UnixSocketPath {
public:
    ~UnixSocketPath()
    {
        struct stat current {};
        if (!path_.empty() && lstat(path_.c_str(), &current) == 0 && S_ISSOCK(current.st_mode) &&
            current.st_dev == bound_.st_dev && current.st_ino == bound_.st_ino)
            unlink(path_.c_str());
    }

    UniqueFd listen_at(const std::string& path)
    {
        sockaddr_un address {};
        if (path.empty() || path.size() >= sizeof(address.sun_path))
            throw std::runtime_error("Unix socket path is empty or too long");
        address.sun_family = AF_UNIX;
        std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
#ifdef __FreeBSD__
        address.sun_len = sizeof(address);
#endif
        UniqueFd fd(socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
        if (fd.get() < 0) throw std::system_error(errno, std::generic_category(), "create Unix socket");
        // Startup is single-threaded. Restrict access from the moment bind
        // creates the pathname and preserve any tighter caller umask.
        auto mask = umask(0177);
        umask(mask | 0177);
        int result = bind(fd.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address));
        int bind_error = errno;
        umask(mask);
        if (result < 0) throw std::system_error(bind_error, std::generic_category(), "bind " + path);
        if (lstat(path.c_str(), &bound_) < 0 || !S_ISSOCK(bound_.st_mode))
            throw std::runtime_error("Unix socket disappeared after bind: " + path);
        path_ = path;
        if (listen(fd.get(), kListenBacklog) < 0)
            throw std::system_error(errno, std::generic_category(), "listen on " + path);
        return fd;
    }

private:
    std::string path_;
    struct stat bound_ {};
};

UniqueFd connect_target(const Endpoint& endpoint)
{
    addrinfo hints {};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    addrinfo* results = nullptr;
    int rc = getaddrinfo(endpoint.host.c_str(),
                         endpoint.port.c_str(),
                         &hints,
                         &results);
    if (rc != 0) {
        throw std::runtime_error(std::string("resolve ") +
                                 format_endpoint(endpoint) + ": " +
                                 gai_strerror(rc));
    }

    std::unique_ptr<addrinfo, decltype(&freeaddrinfo)> addresses(results, freeaddrinfo);
    UniqueFd target;
    std::string last_error;

    for (addrinfo* addr = results; addr != nullptr; addr = addr->ai_next) {
        UniqueFd fd(socket(addr->ai_family, addr->ai_socktype,
                           addr->ai_protocol));
        if (fd.get() < 0) {
            last_error = std::strerror(errno);
            continue;
        }

        SocketWatch connecting(fd.get());
        if (connect(fd.get(), addr->ai_addr, addr->ai_addrlen) == -1) {
            last_error = std::strerror(errno);
            continue;
        }

        target = std::move(fd);
        break;
    }

    if (target.get() < 0) {
        if (last_error.empty()) {
            last_error = "no usable target address";
        }
        throw std::runtime_error("connect " + format_endpoint(endpoint) +
                                 ": " + last_error);
    }

    return target;
}

std::vector<std::string> split_path(const std::string& path)
{
    std::vector<std::string> parts;
    std::size_t start = 0;
    while (start < path.size()) {
        std::size_t slash = path.find('/', start);
        std::size_t end = slash == std::string::npos ? path.size() : slash;
        parts.push_back(path.substr(start, end - start));
        if (slash == std::string::npos) {
            break;
        }
        start = slash + 1;
    }
    return parts;
}

std::string join_path(const std::vector<std::string>& parts)
{
    std::string path;
    for (const std::string& part : parts) {
        if (!path.empty()) {
            path += '/';
        }
        path += part;
    }
    return path;
}

bool valid_remote_component(const std::string& name)
{
    return !name.empty() && name != "." && name != ".." &&
           name.find('/') == std::string::npos && name.find('\0') ==
                                                 std::string::npos;
}

std::optional<std::string> apply_walk_path(const std::string& base,
                                           const std::vector<std::string>& names,
                                           std::size_t count)
{
    std::vector<std::string> parts = split_path(base);

    for (std::size_t i = 0; i < count && i < names.size(); ++i) {
        const std::string& name = names[i];
        if (name == ".") {
            continue;
        }
        if (name == "..") {
            if (!parts.empty()) {
                parts.pop_back();
            }
            continue;
        }
        if (!valid_remote_component(name)) {
            return std::nullopt;
        }
        parts.push_back(name);
    }

    return join_path(parts);
}

enum class Stage { Forwarded, PreparingWrite, WaitingForWrite, Validating, LocalRead, Bulk, OpeningDirectory, DirectoryQueued, DirectoryRead, Prefetch, PrefetchFlush,
                   WaitingForFid, BindFid, BindDirectoryOpen, DiscardFid, ProbeWalk, ProbeListingSupport, ProbeClunk,
                   WaitingForProof, WaitingForNumber, LookupStat, LookupClunk };

struct ProbeWaiters {
    Qid expected;
    std::deque<std::weak_ptr<Pending>> lookups, allocations;
};

struct Pending {
    Activity activity;
    uint8_t type = 0;
    uint16_t tag = 0;
    std::optional<uint16_t> client_tag;
    uint32_t fid = 0;
    uint32_t newfid = 0;
    std::vector<std::string> names;
    std::shared_ptr<FidInfo> lookup;
    uint8_t mode = 0;
    std::string name;
    AttachRequest attach{};
    std::shared_ptr<p9proxy::Attachment> attaching;
    std::shared_ptr<FidInfo> base;
    std::shared_ptr<const p9proxy::OpenFile> file;
    std::shared_ptr<Pending> flushed;
    bool flushing = false;
    bool cache_reply = false;
    size_t deferred_bytes = 0;
    std::shared_ptr<p9proxy::CacheManager::WriteGuard> write_guard;
    std::atomic<bool> cancelled{false};
    Stage stage = Stage::Forwarded;
    ReadRequest read;
    uint64_t epoch = 0;
    uint64_t metadata_observed = 0, listing_epoch = 0;
    bool fill_from_listing = false, mutates = false, block_failed = false, cache_writer_busy = false;
    bool directory_prepared = false;
    uint32_t upstream_count = 0;
    std::optional<p9proxy::CachedFile> cached;
    std::unique_ptr<p9proxy::ImportRead> imported;
    uint64_t verified_end = 0;
    uint32_t msize = 0, upstream_msize = 0;
    std::optional<Frame> deferred;
    std::weak_ptr<FidInfo> waiting_on;
    std::weak_ptr<FileReadAhead> waiting_for_ahead;
    Clock::time_point received{};
    Clock::time_point wait_started{};
    bool retried_ahead = false;
    std::unique_ptr<ProbeWaiters> probe;
    std::weak_ptr<Pending> waiting_probe;
};

class ProxyConnection {
public:
    ProxyConnection(UniqueFd client, UniqueFd target, Options options,
                    p9proxy::ProxyServer& server, p9proxy::MetadataScanner& scanner, std::string peer)
        : client_(std::move(client)), target_(std::move(target)), options_(std::move(options)),
          server_(server), scanner_(scanner), peer_(std::move(peer)), bulk_(target_.get(), options_.bulk),
          directory_slots_(options_.metadata_depth)
    {
        sockaddr_storage address{};
        socklen_t len = sizeof(address);
        if (getpeername(target_.get(), reinterpret_cast<sockaddr*>(&address), &len))
            throw std::system_error(errno, std::generic_category(), "get upstream peer");
        set_tcp_nodelay(target_.get());
        // Only the spill workers issue blocking sends. A peer that makes no
        // progress must not retain a session forever. Leave idle reads alone.
        timeval timeout{30, 0};
        for (int fd : {client_.get(), target_.get()})
            if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)))
                throw std::system_error(errno, std::generic_category(), "control send timeout");
        origin_ = format_endpoint(options_.target) + '\0' +
                  sockaddr_name(reinterpret_cast<sockaddr*>(&address), len);
    }

    void run()
    {
        log_line("accepted " + peer_);
        std::thread responses([this] { pump(target_.get(), false); });
        try {
            pump(client_.get(), true);
        } catch (const std::exception& ex) {
            log_line(ex.what());
        }
        stop();
        {
            std::lock_guard<std::mutex> lock(mutex_);
            closing_ = true;
            reset_pending();
        }
        ready_.notify_all();
        local_ready_.notify_all();
        cache_ready_.notify_all();
        open_ready_.notify_all();
        ahead_ready_.notify_all();
        responses.join();
        for (auto& worker : open_workers_) worker.join();
        if (cache_worker_.joinable()) cache_worker_.join();
        if (local_worker_.joinable()) local_worker_.join();
        for (auto& worker : ahead_workers_) worker.join();
        for (auto& worker : workers_) worker.join();
        if (to_target_.worker.joinable()) to_target_.worker.join();
        if (to_client_.worker.joinable()) to_client_.worker.join();
        log_line("closed " + peer_);
    }

private:
    // Each direction has one FIFO. Keep the common case to one nonblocking
    // send without a payload copy or a context switch. Only a short send or
    // a full socket buffer starts a worker for that direction.
    struct Output {
        std::mutex mutex;
        std::condition_variable ready, space;
        std::deque<std::vector<unsigned char>> chunks;
        std::thread worker;
        size_t bytes = 0;
        bool closed = false;

        static constexpr size_t high_water = 4 * 1024 * 1024;
        static constexpr size_t max_chunks = 1024;

        bool wait_for_space(bool drain = false)
        {
            std::unique_lock lock(mutex);
            space.wait(lock, [&] {
                return closed || (drain ? chunks.empty() : bytes < high_water && chunks.size() < max_chunks);
            });
            return !closed;
        }

        void close()
        {
            std::lock_guard lock(mutex);
            closed = true;
            ready.notify_all();
            space.notify_all();
        }
    };

    void drain_output(Output& output, int fd)
    {
        const bool client = fd == client_.get();
        std::unique_lock lock(output.mutex);
        for (;;) {
            output.ready.wait(lock, [&] { return output.closed || !output.chunks.empty(); });
            if (output.closed) return;
            // Leaving the front in place also keeps subsequent producers
            // from attempting an inline send while this one is in progress.
            const auto& bytes = output.chunks.front();
            lock.unlock();
            Activity sending(client ? "client send" : "upstream send", peer_, 0, bytes.size());
            auto started = Clock::now();
            bool sent = write_all(fd, bytes.data(), bytes.size());
            trace_wait(client ? "client" : "upstream", fd, kNoTag, "send", started);
            if (!sent) {
                stop();
                return;
            }
            lock.lock();
            output.bytes -= bytes.size();
            output.chunks.pop_front();
            output.space.notify_all();
        }
    }

    bool send_bytes(int fd, const std::vector<unsigned char>& bytes)
    {
        auto& output = fd == client_.get() ? to_client_ : to_target_;
        std::lock_guard lock(output.mutex);
        if (output.closed) return false;
        size_t sent = 0;
        if (output.chunks.empty()) {
            ssize_t count;
            do {
                count = ::send(fd, bytes.data(), bytes.size(), MSG_DONTWAIT);
            } while (count < 0 && errno == EINTR);
            if (!count || (count < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) return false;
            if (count > 0) sent = size_t(count);
            if (sent == bytes.size()) return true;
        }
        // Allow one maximum frame past the pump's high-water mark. Local
        // completions and speculative requests can still arrive independently.
        // Fail the session rather than drop a frame or grow without bound.
        if (output.bytes + bytes.size() - sent > Output::high_water + options_.max_frame_size ||
            output.chunks.size() >= 2 * Output::max_chunks) {
            log_line("control output queue limit reached for " + peer_);
            return false;
        }
        output.chunks.emplace_back(bytes.begin() + sent, bytes.end());
        output.bytes += bytes.size() - sent;
        if (!output.worker.joinable()) {
            try {
                output.worker = std::thread([this, &output, fd] { drain_output(output, fd); });
            } catch (const std::system_error& ex) {
                log_line(std::string("cannot start socket writer: ") + ex.what());
                return false;
            }
        }
        output.ready.notify_one();
        return true;
    }

    void stop()
    {
        if (!stopped_.exchange(true)) {
            to_client_.close();
            to_target_.close();
            shutdown(client_.get(), SHUT_RDWR);
            shutdown(target_.get(), SHUT_RDWR);
            bulk_.reset();
        }
    }

    void pump(int fd, bool from_client)
    {
        try {
            // Backpressure the producer before taking the connection lock.
            // The opposite pump can still deliver outstanding replies.
            auto& output = from_client ? to_target_ : to_client_;
            while (!stopped_ && output.wait_for_space()) {
                Frame frame;
                std::string error;
                auto status = read_frame(fd, options_.max_frame_size, frame, error);
                if (status != ReadStatus::Ok) {
                    if (!from_client && status == ReadStatus::Eof) {
                        // A complete Rstat can be waiting for the cache
                        // worker even though the target has closed its side.
                        std::unique_lock lock(mutex_);
                        stats_drained_.wait(lock, [&] { return closing_ || !pending_stats_; });
                        lock.unlock();
                        output.wait_for_space(true);
                    }
                    break;
                }
                if (options_.verbose) log_line(std::string(from_client ? "client " : "target ") +
                                               type_name(frame.type) + " tag=" + std::to_string(frame.tag));
                auto arrival = Clock::now();
                auto channel = from_client ? "client" : "upstream";
                if (from_client) p9proxy::console::trace(channel, fd, frame);
                std::unique_lock<std::mutex> lock(mutex_);
                trace_wait(channel, fd, frame.tag, "connection-lock", arrival);
                if (from_client) {
                    dispatch(std::move(frame), arrival);
                } else {
                    auto started = Clock::now();
                    response(frame, lock);
                    trace_wait(channel, fd, frame.tag, type_name(frame.type), started);
                }
                flush_metadata_reads();
            }
        } catch (const std::exception& ex) {
            log_line("connection " + peer_ + ": " + ex.what());
        }
        stop();
    }

    void upstream_request(const Frame& frame)
    {
        p9proxy::console::trace("upstream", target_.get(), frame);
        auto it = pending_.find(frame.tag);
        if (it == pending_.end()) return;
        auto& req = *it->second;
        auto path = req.base && req.base->path ? *req.base->path : std::string();
        if (frame.type == Twalk && !req.names.empty())
            path = apply_walk_path(path, req.names, req.names.size()).value_or(path);
        if (frame.type == Tread && frame.bytes.size() >= 23) {
            auto read = parse_tread(frame);
            bool directory = req.base && (req.base->qid.type & QTDIR);
            req.activity.start(directory ? "directory" : "download", path, read.offset, read.count);
        } else {
            auto name = type_name(frame.type);
            req.activity.start(name[0] == 'T' ? name + 1 : name, path);
        }
    }

    void queue_metadata(const Frame& frame)
    {
        upstream_request(frame);
        metadata_writes_.insert(metadata_writes_.end(), frame.bytes.begin(), frame.bytes.end());
    }

    void send(int fd, const Frame& frame)
    {
        if (fd == target_.get()) {
            if (frame.type == Twalk) server_.upstream_walk();
            upstream_request(frame);
        }
        if (!send_bytes(fd, frame.bytes)) stop();
    }

    void reset_pending()
    {
        for (const auto& [tag, req] : pending_) {
            req->cancelled = true;
            if (req->write_guard) server_.cache().abandon_write(req->write_guard);
        }
        pending_stats_ = 0;
        stats_drained_.notify_all();
        pending_.clear();
        clients_.clear();
        flush_pins_.clear();
        metadata_backlog_.clear();
        metadata_writes_.clear();
        cache_work_.clear();
        directory_opens_.clear();
        deferred_bytes_ = deferred_count_ = 0;
        queue_.clear();
        local_reads_.clear();
        local_windows_ = {};
        cancel_file_ahead();
        retired_files_.clear();
        bulk_.reset();
        fids_.clear();
        listings_.clear();
        snapshots_.clear();
        saved_stats_.clear();
        walks_.clear();
        walk_order_.clear();
        auth_fids_.clear();
        walk_ahead_.clear();
        probes_.clear();
        listing_bytes_ = 0;
        plain_ = false;
        msize_ = upstream_msize_ = 0;
    }

    bool current(const Request& req) const
    {
        auto it = pending_.find(req->tag);
        return it != pending_.end() && it->second == req;
    }

    bool tag_free(uint16_t tag) const
    {
        return !pending_.count(tag) && !flush_pins_.count(tag);
    }

    std::optional<uint16_t> free_tag()
    {
        for (unsigned i = 0; i <= UINT16_MAX; ++i) {
            uint16_t tag = next_private_tag_--;
            if (tag != kNoTag && tag_free(tag)) return tag;
        }
        return {};
    }

    void forget(Request req, uint32_t delivered = 0)
    {
        if (req->cache_reply && req->type == Tstat && !--pending_stats_) stats_drained_.notify_all();
        release_deferred(req);
        req->write_guard.reset();
        if (req->file && req->base->reads.complete(req->read, req->tag, delivered) && req->verified_end)
            schedule_file_ahead(req);
        if (req->flushed) {
            auto pin = flush_pins_.find(req->flushed->tag);
            if (--pin->second == 0) {
                flush_pins_.erase(pin);
                req->flushed->flushing = false;
            }
        }
        if (req->client_tag) clients_.erase(*req->client_tag);
        pending_.erase(req->tag);
    }

    void pin_flush(const Request& flush, const Request& old)
    {
        flush->flushed = old;
        old->flushing = true;
        ++flush_pins_[old->tag];
    }

    void finish(const Request& req, const Frame& reply)
    {
        if (current(req)) {
            uint16_t tag = *req->client_tag;
            bool oversized = msize_ < upstream_msize_ && reply.bytes.size() > msize_;
            if (oversized)
                send(client_.get(), make_rerror(tag, "reply too large"));
            else if (msize_ < upstream_msize_ && (reply.type == Ropen || reply.type == Rcreate) &&
                     parse_iounit(reply) > msize_ - kIoHeaderSize)
                send(client_.get(), make_open_reply(reply.type, tag, parse_response_qid(reply),
                                                    msize_ - kIoHeaderSize));
            else if (reply.tag == tag) send(client_.get(), reply);
            else send(client_.get(), retag_frame(reply, tag));
            trace_wait("client", client_.get(), tag, type_name(oversized ? Rerror : reply.type), req->received,
                       "slow", req->type == Tread ? req->read.offset : UINT64_MAX);
            uint32_t delivered = req->file && reply.type == Rread && !oversized && !stopped_
                               ? std::min(req->read.count, read_le32(reply.bytes.data() + 7)) : 0;
            forget(req, delivered);
        }
    }

    std::shared_ptr<FidInfo> fid(uint32_t id) const
    {
        auto it = fids_.find(id);
        return it == fids_.end() ? nullptr : it->second;
    }

    bool track(const std::shared_ptr<FidInfo>& f) const
    {
        return f && f->path && !f->path->empty() && f->attachment &&
               f->attachment->replayable && f->path->substr(0, f->path->find('/')) != ".p9-proxy-meta";
    }

    static p9proxy::CacheKey metadata_key(const FidInfo& f)
    {
        return {f.attachment->export_id, f.attachment->scope, *f.path, f.qid};
    }

    bool metadata_scope(const std::shared_ptr<FidInfo>& f) const
    {
        return server_.cache_enabled() && f && f->path &&
               f->attachment->replayable && (f->qid.type == 0 || f->qid.type == QTDIR);
    }

    bool disk_metadata(const std::shared_ptr<FidInfo>& f) const
    {
        return server_.stat_expiry() && metadata_scope(f);
    }

    void maybe_probe(const FidInfo& file, const p9proxy::MetadataImage& image,
                     p9proxy::MetadataKind kind, uint64_t epoch, bool force = false)
    {
        if (!force && !image.previous_run && metadata_fresh(image.observed, image.modified, epoch)) return;
        auto key = metadata_key(file);
        if (kind == p9proxy::MetadataKind::Stat && image.listed && options_.metadata_readahead) {
            key.path = p9proxy::parent_path(key.path);
            key.qid = {};
            kind = p9proxy::MetadataKind::Directory;
        }
        scanner_.request(target_.get(), file.attachment, std::move(key), kind, upstream_msize_,
                         std::min(options_.metadata_readahead, kListingByteLimit), epoch,
                         force ? p9proxy::MetadataCheck::Changed : p9proxy::MetadataCheck::IfDue);
    }

    void prefetch_parent(const std::shared_ptr<FidInfo>& file, uint64_t epoch)
    {
        if (!disk_metadata(file) || file->qid.type != 0 || !track(file)) return;
        // A direct file lookup can be the first hint of a directory visit.
        // Share the normal directory scanner across siblings and attachments.
        auto key = metadata_key(*file);
        key.path = p9proxy::parent_path(key.path);
        prefetch_lookup_directory(file->attachment, std::move(key), epoch);
    }

    void prefetch_lookup_directory(const std::shared_ptr<const p9proxy::Attachment>& attachment,
                                   p9proxy::CacheKey key, uint64_t epoch)
    {
        if (!attachment->checked_listings || options_.metadata_readahead < kMaxDirectoryRecord) return;
        key.qid = {};
        scanner_.request(target_.get(), attachment, std::move(key), p9proxy::MetadataKind::Directory,
                         upstream_msize_, std::min(options_.metadata_readahead, kListingByteLimit),
                         epoch, p9proxy::MetadataCheck::Parent);
    }

    void browse_siblings(const std::shared_ptr<FidInfo>& file)
    {
        if (!options_.cache_directory_opens || !disk_metadata(file) || !file->access ||
            !file->attachment->checked_listings || file->opened || file->qid.type != QTDIR ||
            file->path->empty() || options_.metadata_readahead < kMaxDirectoryRecord) return;
        auto& access = *file->access;
        if (access.known(*file->path, file->qid, BrowseAccess::Opened) ||
            *file->path == access.previous_directory) return;
        auto now = p9proxy::now_seconds();
        auto parent = p9proxy::parent_path(*file->path);
        // A single directory visit shouldn't load a tree. Two sibling
        // listing requests in a burst predict a file manager counting children.
        bool burst = now >= access.previous_visit && now - access.previous_visit <= 2 &&
                     p9proxy::parent_path(access.previous_directory) == parent;
        access.previous_directory = *file->path;
        access.previous_visit = now;
        if (!burst) return;
        auto key = metadata_key(*file);
        key.path = std::move(parent);
        key.qid = {};
        scanner_.request(target_.get(), file->attachment, std::move(key), p9proxy::MetadataKind::Directory,
                         upstream_msize_, options_.metadata_readahead * options_.metadata_depth,
                         server_.listing_epoch(), p9proxy::MetadataCheck::Browse);
    }

    void probe_cached_directory(const p9proxy::CacheKey& key,
                                const std::shared_ptr<const p9proxy::Attachment>& attachment)
    {
        try {
            auto kind = p9proxy::MetadataKind::Directory;
            auto epoch = server_.listing_epoch();
            std::optional<int64_t> observation;
            if (server_.cache().metadata_probe_due(key, kind, server_.stat_expiry(), true, false, observation))
                scanner_.request(target_.get(), attachment, key, kind, upstream_msize_,
                                 std::min(options_.metadata_readahead, kListingByteLimit), epoch);
        } catch (const std::exception& ex) { cache_failed(ex); }
    }

    void probe_directory_clone(const std::shared_ptr<FidInfo>& file)
    {
        // Check the saved listing while the clone and open are on the wire.
        if (disk_metadata(file) && !file->opened && file->qid.type == QTDIR &&
            options_.metadata_readahead && file->attachment->checked_listings)
            probe_cached_directory(metadata_key(*file), file->attachment);
    }

    std::optional<p9proxy::MetadataImage> stored_stat(const std::shared_ptr<FidInfo>& file, size_t limit)
    {
        if (!disk_metadata(file)) return {};
        try {
            auto epoch = server_.listing_epoch();
            auto image = server_.cache().metadata(metadata_key(*file), p9proxy::MetadataKind::Stat, limit);
            if (!image || image->stat.qid.path != file->qid.path || image->stat.qid.type != file->qid.type) return {};
            // A directory open can see the new revision before the scan of its
            // parent publishes the new stat. Keep that revision for child walks.
            bool older_revision = file->qid.version != image->stat.qid.version &&
                                  image->observed <= file->qid_observed;
            if (older_revision && file->qid.type != QTDIR) return {};
            if (!older_revision) {
                file->qid = image->stat.qid;
                file->qid_observed = std::max(file->qid_observed, image->observed);
            }
            if (!image->listed) prefetch_parent(file, epoch);
            maybe_probe(*file, *image, p9proxy::MetadataKind::Stat, epoch, older_revision);
            server_.sqlite_metadata_hit();
            return image;
        } catch (const std::exception& ex) { cache_failed(ex); return {}; }
    }

    bool disk_stat(const std::shared_ptr<FidInfo>& file, Frame& reply, uint16_t tag)
    {
        if (msize_ < 9) return false;
        if (disk_metadata(file) && listed_stat(file, &reply, tag, true)) return true;
        auto image = stored_stat(file, std::min<uint32_t>(UINT16_MAX, msize_ - 9));
        if (!image) return false;
        reply = make_rstat(tag, image->bytes);
        return true;
    }

    bool reply_from_saved_stat(const Request& req)
    {
        auto saved = req->base->last_stat.lock();
        if (!saved || !same_qid(saved->stat.qid, req->base->qid) ||
            !metadata_fresh(saved->observed, saved->stat.mtime, saved->epoch)) return false;
        server_.stat_cache_hit();
        finish(req, saved->reply);
        return true;
    }

    void validate_read(const Request& req)
    {
        if (server_.cache().writing(req->file->key)) {
            forward_read(req);
            return;
        }
        req->stage = Stage::Validating;
        req->listing_epoch = server_.listing_epoch();
        req->metadata_observed = p9proxy::now_seconds();
        send(target_.get(), make_tstat(req->tag, req->fid));
    }

    bool reserve_deferred(const Request& req, const Frame& frame)
    {
        if (deferred_count_ >= 1024 || (deferred_bytes_ &&
            deferred_bytes_ + frame.bytes.size() > kDefaultMaxFrameSize)) return false;
        req->deferred_bytes = frame.bytes.size();
        deferred_bytes_ += req->deferred_bytes;
        ++deferred_count_;
        return true;
    }

    void release_deferred(const Request& req)
    {
        if (!req->deferred_bytes) return;
        deferred_bytes_ -= req->deferred_bytes;
        req->deferred_bytes = 0;
        --deferred_count_;
    }

    void schedule_cache(const Request& req, Frame frame)
    {
        req->deferred = std::move(frame);
        cache_work_.push_back(req);
        if (!cache_worker_.joinable()) cache_worker_ = std::thread([this] { cache_loop(); });
        cache_ready_.notify_one();
    }

    void resume_after_write(const std::shared_ptr<FidInfo>& base)
    {
        // Preserve wire order on the writing fid. The next write can start
        // as soon as the first has been sent, before its Rwrite arrives.
        base->preparing_write = false;
        while (!base->preparing_write && !base->after_write.empty()) {
            auto next = base->after_write.front().lock();
            base->after_write.pop_front();
            if (!next || !current(next)) continue;
            auto frame = std::move(*next->deferred);
            forget(next);
            dispatch(std::move(frame), next->received);
        }
    }

    void prepare_write(const Request& req, const Frame& frame, std::unique_lock<std::mutex>& lock)
    {
        auto key = metadata_key(*req->base);
        // Overlapping writes on this same open fid share a single durable
        // invalidation. Each keeps its own reference until its upstream reply.
        auto guard = req->type == Twrite ? req->base->active_write.lock() : nullptr;
        std::string error;
        lock.unlock();
        try {
            Activity activity("write invalidation", key.path);
            if (!guard) guard = server_.cache().begin_write(key);
            to_target_.wait_for_space();
        } catch (const std::exception& ex) {
            error = ex.what();
        }
        lock.lock();
        if (!current(req) || stopped_) return;
        if (!guard) {
            // A disabled in-memory cache cannot protect the next process
            // from reusing the old mirror. Fail before contacting the origin.
            log_line("write invalidation failed for " + key.path + ": " + error);
            finish(req, make_rerror(req->tag, "cache invalidation failed"));
        } else if (fid(req->fid) != req->base) {
            finish(req, make_rerror(req->tag, "fid was retired"));
        } else {
            if (req->type == Twrite) req->base->active_write = guard;
            req->write_guard = std::move(guard);
            req->stage = Stage::Forwarded;
            send(target_.get(), frame);
        }
        resume_after_write(req->base);
    }

    // SQLite waits must not occupy either socket pump. Only the short
    // dispatch and completion steps run under the connection mutex.
    void cache_loop()
    {
        try {
            std::unique_lock lock(mutex_);
            for (;;) {
                cache_ready_.wait(lock, [&] { return closing_ || !cache_work_.empty(); });
                if (closing_) return;
                auto req = std::move(cache_work_.front());
                cache_work_.pop_front();
                if (!current(req)) continue;
                auto frame = std::move(*req->deferred);
                req->deferred.reset();
                release_deferred(req);
                if (req->stage == Stage::PreparingWrite) prepare_write(req, frame, lock);
                else response(frame, lock);
                flush_metadata_reads();
            }
        } catch (const std::exception& ex) {
            log_line("cache worker " + peer_ + ": " + ex.what());
            stop();
        }
    }

    void dispatch(Frame frame, Clock::time_point arrival)
    {
        if (frame.type == Tversion) reset_pending();
        auto req = std::make_shared<Pending>();
        req->received = arrival;
        req->type = frame.type;
        req->client_tag = frame.tag;
        if (clients_.count(frame.tag)) {
            stop();
            return;
        }
        if (!tag_free(frame.tag)) {
            auto tag = free_tag();
            if (!tag) {
                send(client_.get(), make_rerror(frame.tag, "all upstream tags in use"));
                return;
            }
            frame = retag_frame(std::move(frame), *tag);
        }
        req->tag = frame.tag;
        pending_.emplace(req->tag, req);
        clients_.emplace(*req->client_tag, req);
        if (frame.type == Tversion) {
            auto version = parse_tversion(frame);
            req->msize = version.msize;
            // This link can carry a full page even for a mount with small frames.
            // Rversion on the client link must still honor the client's own offer.
            uint32_t offer = version.msize;
            if (options_.split_reads && version.version == "9P2000" && offer > kIoHeaderSize) {
                uint32_t ahead = std::min<size_t>(kMaxDirectoryRecord, options_.metadata_readahead);
                offer = std::max(offer, ahead + kIoHeaderSize);
            }
            req->upstream_msize = std::min<size_t>(offer, options_.max_frame_size);
            if (req->upstream_msize != version.msize)
                frame = retag_frame(make_tversion(req->upstream_msize, version.version), req->tag);
        } else if (msize_ < upstream_msize_ && frame.bytes.size() > msize_) {
            finish(req, make_rerror(req->tag, "frame too large"));
            return;
        }
        if (frame.type == Tflush) {
            auto old = clients_.find(parse_tflush_oldtag(frame));
            if (old != clients_.end() && old->second != req) {
                auto prior = old->second;
                if (prior->stage == Stage::OpeningDirectory) {
                    // No upstream tag exists. Detach the in-progress stream
                    // before allowing this fid and client tag to be reused.
                    auto& name = *prior->base->cached_name;
                    name.opening = false;
                    prior->base->directory.reset();
                    directory_opens_.erase(std::remove(directory_opens_.begin(), directory_opens_.end(), prior),
                                           directory_opens_.end());
                    forget(prior);
                    finish(req, make_rflush(req->tag));
                    resume_waiters(std::move(name.waiting));
                    return;
                }
                if (prior->stage == Stage::PreparingWrite || prior->stage == Stage::WaitingForWrite ||
                    (prior->cache_reply && (prior->stage == Stage::Forwarded || prior->stage == Stage::Validating))) {
                    // Nothing remains outstanding upstream. Don't flush a
                    // tag which may be reused as soon as we send Rflush.
                    if (prior->stage == Stage::WaitingForWrite)
                        prior->base->after_write.remove_if([&](const auto& weak) { return weak.lock() == prior; });
                    else
                        cache_work_.erase(std::remove(cache_work_.begin(), cache_work_.end(), prior), cache_work_.end());
                    forget(prior);
                    finish(req, make_rflush(req->tag));
                    if (prior->stage == Stage::PreparingWrite) resume_after_write(prior->base);
                    return;
                }
                if (old->second->stage == Stage::WaitingForProof || old->second->stage == Stage::WaitingForNumber) {
                    if (auto probe = old->second->waiting_probe.lock()) {
                        auto& waiting = old->second->stage == Stage::WaitingForProof ?
                                        probe->probe->lookups : probe->probe->allocations;
                        remove_waiter(waiting, old->second);
                    }
                    forget(old->second);
                    finish(req, make_rflush(req->tag));
                    return;
                }
                if (old->second->stage == Stage::WaitingForFid) {
                    auto file = old->second->waiting_on.lock();
                    if (file && file->cached_name) {
                        auto& waiting = file->cached_name->waiting;
                        remove_waiter(waiting, old->second);
                    }
                    forget(old->second);
                    finish(req, make_rflush(req->tag));
                    return;
                }
                if (old->second->stage == Stage::Bulk || old->second->stage == Stage::LocalRead ||
                    old->second->stage == Stage::DirectoryQueued) {
                    if (old->second->stage == Stage::LocalRead) {
                        old->second->cancelled = true;
                        local_reads_.erase(std::remove(local_reads_.begin(), local_reads_.end(), old->second),
                                           local_reads_.end());
                        if (auto job = old->second->waiting_for_ahead.lock())
                            remove_waiter(job->readers, old->second);
                    } else if (old->second->stage == Stage::Bulk) cancel_bulk(old->second);
                    else {
                        auto& waiting = old->second->base->directory->waiting;
                        waiting.erase(std::remove_if(waiting.begin(), waiting.end(), [&](const auto& item) {
                            return item.lock() == old->second;
                        }), waiting.end());
                    }
                    forget(old->second);
                    finish(req, make_rflush(frame.tag));
                    return;
                }
                pin_flush(req, old->second);
                frame = make_tflush(req->tag, old->second->tag);
            } else if (plain_ && options_.split_reads) {
                // This client tag may be in use upstream for speculative metadata.
                finish(req, make_rflush(req->tag));
                return;
            }
        }
        if (plain_ && options_.split_reads) {
            req->listing_epoch = server_.listing_epoch();
            switch (frame.type) {
            case Tauth: req->fid = parse_single_fid_request(frame); break;
            case Tattach:
                req->attach = parse_tattach(frame);
                req->fid = req->attach.fid;
                break;
            case Twalk: {
                auto walk = parse_twalk(frame);
                req->fid = walk.fid;
                req->newfid = walk.newfid;
                req->names = std::move(walk.names);
                if (msize_ < upstream_msize_ && 9 + 13 * req->names.size() > msize_) {
                    // A successful oversized Rwalk would already have changed the target's fid.
                    finish(req, make_rerror(req->tag, "walk too long"));
                    return;
                }
                break;
            }
            case Topen: req->mode = parse_topen_mode(frame, req->fid); break;
            case Tcreate: req->name = parse_tcreate_name(frame, req->fid, req->mode); break;
            case Tread:
                req->read = parse_tread(frame);
                req->fid = req->read.fid;
                break;
            case Tstat: case Twstat: case Twrite: case Tclunk: case Tremove:
                req->fid = parse_single_fid_request(frame);
                break;
            default: break;
            }
            req->base = fid(req->fid);
            if (req->base && req->base->preparing_write && frame.type != Tflush) {
                if (!reserve_deferred(req, frame)) {
                    // Even an error retires these fids. If we cannot send
                    // the operation in order, close both ends together.
                    if (frame.type == Tclunk || frame.type == Tremove) {
                        stop();
                        return;
                    }
                    finish(req, make_rerror(req->tag, "cache request queue full"));
                    return;
                }
                req->stage = Stage::WaitingForWrite;
                req->deferred = retag_frame(std::move(frame), *req->client_tag);
                req->base->after_write.emplace_back(req);
                return;
            }
            if (frame.type == Twalk && req->names.empty() && req->fid != req->newfid)
                probe_directory_clone(req->base);
            if (frame.type == Topen && req->mode == 0) browse_siblings(req->base);
            if (options_.lookup_cache && handle_cached_name(req, frame)) return;
            if (frame.type == Tattach) probe_listing_support(req);
            if (frame.type == Tread && msize_ < upstream_msize_) {
                uint32_t limit = msize_ - 11;
                if (req->base && req->base->client_iounit) limit = std::min(limit, req->base->client_iounit);
                if (req->read.count > limit) {
                    req->read.count = limit;
                    frame = make_tread(req->tag, req->fid, req->read.offset, limit);
                }
            }
            if ((frame.type == Tclunk || frame.type == Tremove) && req->base && req->base->directory)
                retire_directory(req->base);
            req->mutates = frame.type == Twrite || frame.type == Twstat || frame.type == Tremove ||
                           frame.type == Tcreate || (frame.type == Topen && (req->mode & 0x10)) ||
                           (frame.type == Tclunk && req->base && req->base->remove_on_close);
            if (req->mutates) server_.expire_listings();
            if (req->mutates && req->base && req->base->path && !server_.cache().root().empty() &&
                (frame.type == Twrite || ((frame.type == Twstat || frame.type == Topen) &&
                                          !(req->base->qid.type & QTDIR)))) {
                if (!reserve_deferred(req, frame)) {
                    finish(req, make_rerror(req->tag, "cache request queue full"));
                    return;
                }
                req->base->preparing_write = true;
                req->stage = Stage::PreparingWrite;
                schedule_cache(req, std::move(frame));
                return;
            }
            if ((frame.type == Tread || frame.type == Tstat) && req->base && req->base->path &&
                server_.cache().writing(req->base->attachment->export_id, req->base->qid.path)) {
                // Use the original fid. A concurrent read may observe old
                // bytes from the origin, but must never republish them.
                send(target_.get(), frame);
                return;
            }
            if (frame.type == Topen && req->base && (req->base->qid.type & QTDIR)) {
                req->metadata_observed = p9proxy::now_seconds();
                req->listing_epoch = server_.listing_epoch();
            }
            if (frame.type == Tstat) {
                Frame listed;
                if (disk_stat(req->base, listed, req->tag) || listed_stat(req->base, &listed, req->tag)) {
                    server_.stat_cache_hit();
                    finish(req, listed);
                    return;
                }
                auto base = req->base;
                if (metadata_scope(base) || (base && base->attachment->replayable && base->qid.version &&
                    (base->qid.type == 0 || base->qid.type == QTDIR) && server_.stat_expiry())) {
                    if (reply_from_saved_stat(req)) return;
                    req->metadata_observed = p9proxy::now_seconds();
                    req->listing_epoch = server_.listing_epoch();
                }
            }
            if (frame.type == Tstat && server_.cache_enabled() && track(req->base)) {
                try {
                    req->epoch = server_.cache().epoch();
                    if (server_.cache().writing(req->base->attachment->export_id, req->base->qid.path)) {
                        req->metadata_observed = req->epoch = 0;
                    }
                } catch (const std::exception& ex) {
                    cache_failed(ex);
                }
            }
            if (frame.type == Tcreate && req->base && req->base->path && server_.cache_enabled() &&
                valid_remote_component(req->name)) {
                try {
                    server_.cache().forget_metadata(child_key(*req->base, req->name), server_.listing_epoch());
                } catch (const std::exception& ex) { cache_failed(ex); }
            } else if (req->mutates) modified(req->base);
            if (frame.type == Tread && req->base && req->base->directory) {
                req->stage = Stage::DirectoryQueued;
                req->base->directory->waiting.emplace_back(req);
                run_directory_queue(req->base);
                return;
            }
            if (frame.type == Tread && req->base && import_failed(req)) return;
            if (frame.type == Tread && req->base && req->base->open && !req->base->open->detached) {
                req->file = req->base->open;
                req->msize = msize_;
                req->upstream_msize = upstream_msize_;
                if (server_.cache_enabled() && req->read.count && req->base->reads.begin(req->read, req->tag)) {
                    cancel_file_ahead(req->file);
                    const auto& status = req->base->import_status;
                    if (status && status->valid && !status->complete)
                        scanner_.seek_import(req->file->key, req->read.offset, req->read.count);
                }
                if (!server_.cache_enabled() && req->base->uncached_file_type) {
                    enqueue(req, {0, 0, *req->base->uncached_file_type});
                    return;
                }
                try {
                    auto listed = listed_stat(req->base);
                    const auto& hint = req->base->read_hint;
                    auto now = p9proxy::now_seconds();
                    auto expiry = server_.stat_expiry();
                    if (server_.cache_enabled() && hint &&
                        (p9proxy::metadata_fresh(hint->validated, std::max<uint64_t>(hint->stat.mtime, hint->changed), expiry, now) ||
                         (expiry && hint->stat.qid.version && req->base->last_read_stat_check == now)) &&
                        (!listed || same_file_revision(*listed, hint->stat))) {
                        server_.stat_cache_hit();
                        enqueue(req, *hint);
                        return;
                    }
                    auto lookup = server_.cache_enabled() ? server_.lookup(req->file->key) : p9proxy::CacheLookup{};
                    req->epoch = lookup.epoch;
                    if (server_.cache().writing(req->file->key)) {
                        forward_read(req);
                        return;
                    }
                    if (req->listing_epoch != server_.listing_epoch()) listed.reset();
                    if (lookup.file && !same_qid(lookup.file->stat.qid, req->base->qid)) {
                        // A fill may have committed a different revision
                        // after the open checked the last committed ranges.
                        validate_read(req);
                        return;
                    }
                    auto persisted = stored_stat(req->base, UINT16_MAX);
                    if (persisted) listed = persisted->stat;
                    if (lookup.file && (!listed || same_file_revision(*listed, lookup.file->stat))) {
                        if (!persisted && disk_metadata(req->base))
                            scanner_.request(target_.get(), req->file->attachment, req->file->key,
                                             p9proxy::MetadataKind::Stat, upstream_msize_, 0, server_.listing_epoch());
                        // Schedule at most one expired lookup per second on this fid,
                        // even before its first disk read finishes. The buffer token
                        // or CacheManager::read still checks the generation on every hit.
                        req->base->last_read_stat_check = now;
                        enqueue(req, *lookup.file);
                    } else if (listed && listed->length && is_regular_flat_file(*listed) &&
                               (!lookup.indexed || (persisted && listed->qid.version))) {
                        req->fill_from_listing = server_.cache_enabled();
                        server_.stat_cache_hit();
                        enqueue(req, {0, 0, *listed});
                    } else {
                        validate_read(req);
                    }
                    return;
                } catch (const std::exception& ex) {
                    cache_failed(ex);
                }
            }
        }
        send(target_.get(), frame);
    }

    // A directory read already carries each child's complete Rstat payload.
    // Match the name as well as the QID so aliases keep their own stat names.
    struct ListingMatch {
        const DirectoryPage& page;
        const ListedStat& entry;
        uint64_t observed, epoch;
        bool checked, complete;
    };

    bool metadata_fresh(uint64_t observed, uint64_t modified, uint64_t epoch) const
    {
        return epoch == server_.listing_epoch() &&
               p9proxy::metadata_fresh(observed, std::max(modified, server_.last_listing_change()),
                                       server_.stat_expiry(), p9proxy::now_seconds());
    }

    static bool changes_directory_fid(const Request& req)
    {
        return req->type == Tclunk || req->type == Tremove || req->type == Topen ||
               req->type == Tcreate || (req->type == Twalk && req->fid == req->newfid);
    }

    bool cacheable_walk(const Request& req) const
    {
        const auto& parent = req->base;
        return req->names.size() <= kMaxWalkElements &&
               req->newfid != req->fid && req->newfid != UINT32_MAX &&
               std::all_of(req->names.begin(), req->names.end(), [](const auto& name) {
                   return name.size() <= 255 && valid_remote_component(name);
               }) &&
               parent && parent->path && !parent->opened &&
               parent->attachment->replayable && parent->qid.version &&
               (parent->qid.type == QTDIR ||
                (parent->qid.type == 0 && parent->cached_name && req->names.empty())) &&
               server_.stat_expiry() && (!req->names.empty() ||
                   (disk_metadata(parent) && options_.metadata_readahead && parent->attachment->checked_listings));
    }

    static WalkKey walk_key(const FidInfo& parent, const std::string& name)
    {
        return {parent.attachment, *parent.path, name};
    }

    p9proxy::CacheKey child_key(const FidInfo& parent, const std::string& name, Qid qid = {}) const
    {
        auto key = metadata_key(parent);
        key.path = key.path.empty() ? name : key.path + "/" + name;
        key.qid = qid;
        return key;
    }

    std::optional<Qid> disk_walk(const FidInfo& parent, const std::string& name, bool directory_prefix = false)
    {
        if (server_.cache_enabled()) {
            try {
                auto key = child_key(parent, name);
                auto proof = server_.cache().walk_proof(key, parent.qid, server_.stat_expiry(), directory_prefix);
                if (!proof) return {};
                if (!proof->fresh || proof->direct_stat) {
                    if (!server_.stat_expiry() || !parent.access || !parent.attachment->checked_listings) return {};
                    auto directory = metadata_key(parent);
                    auto budget = std::min(options_.metadata_readahead, kListingByteLimit);
                    auto epoch = server_.listing_epoch();
                    // A matching checked stamp renews the positive proofs
                    // for this attachment while SQLite waits to save it.
                    if (!proof->fresh && proof->listing_observation &&
                        scanner_.directory_confirmed(directory, parent.attachment, *proof->listing_observation, epoch))
                        return proof->qid;
                    // A complete standalone listing also checked every child walk.
                    // Require the matching SQLite proof above even on this attachment.
                    if (!parent.access->known(key.path, proof->qid, BrowseAccess::Walked) &&
                        !(proof->listed && parent.access->known(*parent.path, parent.qid, BrowseAccess::Listed))) {
                        if (!proof->fresh && proof->listing_observation && budget >= kMaxDirectoryRecord)
                            scanner_.request(target_.get(), parent.attachment, std::move(directory),
                                             p9proxy::MetadataKind::Directory, upstream_msize_, budget, epoch);
                        return {};
                    }
                    if (proof->fresh) return proof->qid;
                    key.qid = proof->qid;
                    // A checked parent scan verifies all its listed names together.
                    scanner_.request(target_.get(), parent.attachment, proof->listed ? std::move(directory) : key,
                                     proof->listed ? p9proxy::MetadataKind::Directory : p9proxy::MetadataKind::Stat,
                                     upstream_msize_, budget, epoch);
                }
                return proof->qid;
            } catch (const std::exception& ex) { cache_failed(ex); }
        }
        return {};
    }

    struct WalkEntry { Listing& list; const ListedStat& entry; };

    std::optional<WalkEntry> walk_entry(const FidInfo& parent, const std::string& name)
    {
        auto epoch = server_.listing_epoch();
        for (auto& list : listings_) {
            if (list.epoch != epoch || list.attachment != parent.attachment || list.parent != *parent.path)
                continue;
            auto it = list.page->entries.find(name);
            if (it == list.page->entries.end()) continue;
            if (!same_qid(list.directory, parent.qid)) return {};
            return WalkEntry{list, it->second};
        }
        return {};
    }

    std::optional<WalkProof> known_walk(const FidInfo& parent, const std::string& name)
    {
        if (auto entry = walk_entry(parent, name)) {
            auto known = entry->list.verified_walks.find(entry->entry.offset);
            if (known != entry->list.verified_walks.end())
                return WalkProof{parent.qid, entry->entry.stat.qid, known->second, entry->list.epoch};
            const auto& qid = entry->entry.stat.qid;
            if ((entry->list.live_checked() || entry->list.checked()) && parent.attachment->checked_listings &&
                qid.version && (qid.type == 0 || qid.type == QTDIR))
                return WalkProof{parent.qid, qid, entry->list.observed, entry->list.epoch};
        }
        auto it = walks_.find(walk_key(parent, name));
        if (it != walks_.end() && same_qid(it->second.directory, parent.qid)) return it->second;
        return {};
    }

    template<typename Save>
    void persist_cache(std::unique_lock<std::mutex>& lock, Save save)
    {
        lock.unlock();
        try { save(); }
        catch (const std::exception& ex) {
            lock.lock();
            cache_failed(ex);
            return;
        }
        lock.lock();
    }

    void forget_obsolete_metadata(const p9proxy::CacheKey& key, uint64_t epoch, std::unique_lock<std::mutex>& lock)
    {
        persist_cache(lock, [&] {
            Activity invalidation("metadata invalidation", key.path);
            server_.cache().forget_metadata(key, epoch);
        });
    }

    void revoke_walk(const Request& req, const std::vector<Qid>& prefix = {})
    {
        if (prefix.size() >= req->names.size() || req->listing_epoch != server_.listing_epoch()) return;
        bool revoked = false;
        FidInfo parent;
        parent.attachment = req->base->attachment;
        parent.path = apply_walk_path(*req->base->path, req->names, prefix.size());
        if (!parent.path) return;
        parent.qid = prefix.empty() ? req->base->qid : prefix.back();
        const auto& name = req->names[prefix.size()];
        for (auto& list : listings_) {
            if (list.epoch != req->listing_epoch || list.attachment != parent.attachment ||
                list.parent != *parent.path || !same_qid(list.directory, parent.qid)) continue;
            auto it = list.page->entries.find(name);
            if (it != list.page->entries.end() && (list.verified_walks.erase(it->second.offset) ||
                list.live_checked() || list.checked())) revoked = true;
        }
        auto it = walks_.find(walk_key(parent, name));
        if (it != walks_.end() && it->second.epoch == req->listing_epoch && it->second.observed &&
            same_qid(it->second.directory, parent.qid)) {
            it->second.observed = 0;
            revoked = true;
        }
        if (server_.cache_enabled())
            scanner_.revoke_walk(child_key(parent, name), parent.attachment->checked_listings, revoked);
        else if (revoked) server_.expire_listings();
    }

    static void remove_waiter(std::deque<std::weak_ptr<Pending>>& waiting, const Request& req)
    {
        waiting.erase(std::remove_if(waiting.begin(), waiting.end(), [&](const auto& weak) {
            return weak.lock() == req;
        }), waiting.end());
    }

    void resume_waiters(std::deque<std::weak_ptr<Pending>> waiting)
    {
        for (const auto& weak : waiting) {
            auto req = weak.lock();
            if (!req || !current(req)) continue;
            Frame original = std::move(*req->deferred);
            forget(req);
            dispatch(std::move(original), req->received);
        }
    }

    void defer_to_probe(const Request& req, Frame& frame, const Request& probe, Stage why)
    {
        req->stage = why;
        req->deferred = retag_frame(std::move(frame), *req->client_tag);
        req->waiting_probe = probe;
        auto& waiting = why == Stage::WaitingForProof ? probe->probe->lookups : probe->probe->allocations;
        waiting.emplace_back(req);
    }

    bool private_fid_request(const Request& req, Frame& frame)
    {
        if (probes_.empty()) return false;
        if ((req->type == Tattach && probes_.count(req->attach.afid)) ||
            (req->type != Tattach && req->type != Tauth && probes_.count(req->fid))) {
            finish(req, make_rerror(req->tag, "unknown fid"));
            return true;
        }
        if (req->type == Tattach || req->type == Tauth || req->type == Twalk) {
            auto found = probes_.find(req->type == Twalk ? req->newfid : req->fid);
            if (found != probes_.end()) {
                defer_to_probe(req, frame, found->second, Stage::WaitingForNumber);
                return true;
            }
        }
        return false;
    }

    // Use the demand walk's actual unopened parent on the original attachment.
    // A saved name is also a useful hint for probing an expired disk listing.
    // Only a successful upstream walk establishes search permission.
    void queue_sibling_walks(const Request& req)
    {
        auto parent = req->base;
        if (!options_.metadata_readahead || walk_ahead_.size() >= kWalkAheadLimit) return;
        for (const auto& list : listings_) {
            if (list.attachment != parent->attachment || list.parent != *parent->path ||
                list.epoch != server_.listing_epoch() || !same_qid(list.directory, parent->qid)) continue;
            const auto& entries = list.page->entries;
            auto current_name = entries.find(req->names.front());
            if (current_name == entries.end()) continue;
            size_t offset = current_name->second.offset;
            const bool covered = parent->probe_from <= parent->probe_to ?
                offset >= parent->probe_from && offset <= parent->probe_to :
                offset >= parent->probe_from || offset <= parent->probe_to;
            if ((!list.from_disk && !metadata_fresh(list.observed, current_name->second.stat.mtime, list.epoch)) ||
                (parent->probe_page.lock() == list.page && covered))
                return;
            // Start after the demand entry and wrap in directory wire order.
            std::vector<const std::pair<const std::string, ListedStat>*> following;
            for (const auto& item : entries) {
                if (item.second.offset != offset) following.push_back(&item);
            }
            std::sort(following.begin(), following.end(), [offset](auto a, auto b) {
                return std::make_pair(a->second.offset < offset, a->second.offset) <
                       std::make_pair(b->second.offset < offset, b->second.offset);
            });
            parent->probe_page = list.page;
            parent->probe_from = parent->probe_to = offset;
            for (auto item : following) {
                const auto& stat = item->second.stat;
                parent->probe_to = item->second.offset;
                if (!stat.qid.version || (stat.qid.type != 0 && stat.qid.type != QTDIR) ||
                    item->first.size() > 255 || !valid_remote_component(item->first)) continue;
                walk_ahead_.push_back({req->fid, parent, item->first, stat, list.observed, list.epoch, list.from_disk});
                if (walk_ahead_.size() == kWalkAheadLimit) break;
            }
            return;
        }
    }

    uint32_t free_probe_fid()
    {
        for (;;) {
            uint32_t id = next_probe_fid_--;
            if (id == UINT32_MAX || fid(id) || auth_fids_.count(id) || probes_.count(id)) continue;
            bool used = std::any_of(pending_.begin(), pending_.end(), [id](const auto& item) {
                const auto& req = item.second;
                return req->fid == id || (req->type == Twalk && req->newfid == id) ||
                       (req->type == Tattach && req->attach.afid == id);
            });
            if (!used) return id;
        }
    }

    Request register_probe(uint16_t tag, uint32_t newfid, Stage stage, const std::shared_ptr<FidInfo>& base)
    {
        auto probe = std::make_shared<Pending>();
        probe->tag = tag;
        probe->stage = stage;
        probe->base = base;
        probe->newfid = newfid;
        probe->probe = std::make_unique<ProbeWaiters>();
        pending_.emplace(tag, probe);
        probes_.emplace(newfid, probe);
        return probe;
    }

    void probe_listing_support(const Request& req)
    {
        auto attach = req->attach;
        if (!options_.lookup_cache || !options_.metadata_readahead || !server_.cache_enabled() ||
            !server_.stat_expiry() || attach.afid != UINT32_MAX ||
            attach.uname.find('\0') != std::string::npos || attach.aname.find('\0') != std::string::npos) return;
        attach.aname = p9proxy::directory_stamp_aname(attach.aname, "", true);
        if (attach.aname.size() > UINT16_MAX || 19 + attach.uname.size() + attach.aname.size() > upstream_msize_)
            return;
        auto tag = free_tag();
        if (!tag) return;
        auto probe = register_probe(*tag, free_probe_fid(), Stage::ProbeListingSupport, {});
        req->attaching = std::make_shared<p9proxy::Attachment>();
        probe->attaching = req->attaching;
        auto packet = make_tattach(*tag, probe->newfid, attach);
        queue_metadata(packet);
    }

    void issue_sibling_walks()
    {
        if (walk_ahead_.empty()) return;
        auto looking = std::count_if(probes_.begin(), probes_.end(), [](const auto& item) {
            return item.second->stage == Stage::ProbeWalk;
        });
        // Let the next walks overlap the clunks of the previous batch.
        while (!walk_ahead_.empty() && looking < options_.metadata_depth &&
               probes_.size() < 2 * options_.metadata_depth) {
            auto candidate = std::move(walk_ahead_.front());
            walk_ahead_.pop_front();
            auto parent = candidate.parent.lock();
            if (!parent || parent->opened || fid(candidate.parent_id) != parent ||
                candidate.epoch != server_.listing_epoch() || !server_.stat_expiry() ||
                (!candidate.from_disk && !metadata_fresh(candidate.observed, candidate.stat.mtime, candidate.epoch)))
                continue;
            auto known = known_walk(*parent, candidate.name);
            if (known && same_qid(known->child, candidate.stat.qid) &&
                metadata_fresh(known->observed, candidate.stat.mtime, known->epoch)) continue;
            auto persisted = disk_walk(*parent, candidate.name);
            if (persisted && same_qid(*persisted, candidate.stat.qid)) continue;
            bool in_flight = std::any_of(pending_.begin(), pending_.end(), [&](const auto& item) {
                const auto& p = item.second;
                return p->type == Twalk && p->base == parent && p->names.size() == 1 &&
                       p->names.front() == candidate.name;
            });
            if (in_flight) continue;
            auto tag = free_tag();
            if (!tag) return;
            auto probe = register_probe(*tag, free_probe_fid(), Stage::ProbeWalk, parent);
            probe->type = Twalk;
            probe->fid = candidate.parent_id;
            probe->names.push_back(std::move(candidate.name));
            probe->metadata_observed = p9proxy::now_seconds();
            probe->listing_epoch = candidate.epoch;
            probe->probe->expected = candidate.stat.qid;
            ++looking;
            server_.walk_readahead_request();
            auto packet = make_twalk(*tag, probe->fid, probe->newfid, probe->names);
            queue_metadata(packet);
        }
    }

    void probe_reply(const Request& probe, const Frame& frame, std::unique_lock<std::mutex>& lock)
    {
        if (probe->stage == Stage::ProbeListingSupport && frame.type == Rattach) {
            probe->attaching->checked_listings = same_qid(parse_response_qid(frame), p9proxy::walk_checked_stamp);
            probe->stage = Stage::ProbeClunk;
            send(target_.get(), make_tclunk(probe->tag, probe->newfid));
            resume_waiters(std::move(probe->probe->lookups));
            return;
        }
        if (probe->stage == Stage::ProbeWalk) {
            Qid actual{};
            if (frame.type == Rwalk && parse_rwalk_count(frame, &actual) == 1) {
                probe->stage = Stage::ProbeClunk;
                if (same_qid(actual, probe->probe->expected)) remember_walk(probe, {actual});
                else if (probe->listing_epoch == server_.listing_epoch()) {
                    if (server_.cache_enabled()) {
                        auto key = child_key(*probe->base, probe->names.front(), probe->probe->expected);
                        forget_obsolete_metadata(key, probe->listing_epoch, lock);
                    }
                    server_.expire_listings();
                }
                if (!current(probe)) return;
                auto clunk = make_tclunk(probe->tag, probe->newfid);
                queue_metadata(clunk);
                resume_waiters(std::move(probe->probe->lookups));
                return;
            }
            // A denied or partial lookup supersedes an older success, even
            // if the operator subsequently raises the expiry limit.
            revoke_walk(probe);
        }
        probes_.erase(probe->newfid);
        forget(probe);
        resume_waiters(std::move(probe->probe->lookups));
        resume_waiters(std::move(probe->probe->allocations));
    }

    void remember_walk(const Request& req, const std::vector<Qid>& qids)
    {
        if (!req->metadata_observed || req->listing_epoch != server_.listing_epoch() ||
            fid(req->fid) != req->base || qids.size() > req->names.size() || qids.empty()) return;
        auto parent = std::make_shared<FidInfo>();
        parent->attachment = req->base->attachment;
        parent->path = req->base->path;
        parent->qid = req->base->qid;
        std::vector<p9proxy::CacheKey> children;
        for (size_t i = 0; i < qids.size(); ++i) {
            const auto& child = qids[i];
            if (!child.version || (child.type != 0 && child.type != QTDIR) || parent->qid.type != QTDIR) break;
            const auto& name = req->names[i];
            if (auto entry = walk_entry(*parent, name)) {
                if (same_qid(entry->entry.stat.qid, child))
                    entry->list.verified_walks[entry->entry.offset] = req->metadata_observed;
            }
            auto key = walk_key(*parent, name);
            if (!walks_.count(key)) {
                if (walk_order_.size() == kWalkProofLimit) {
                    walks_.erase(walk_order_.front());
                    walk_order_.pop_front();
                }
                walk_order_.push_back(key);
            }
            walks_[key] = {parent->qid, child, req->metadata_observed, req->listing_epoch};
            children.push_back(child_key(*parent, name, child));
            if (req->base->access) req->base->access->remember(children.back().path, child, BrowseAccess::Walked);
            parent->path = children.back().path;
            parent->qid = child;
            if (i + 1 < req->names.size()) {
                observe_walked_qid(parent, req->listing_epoch);
                if (!current(req) || req->listing_epoch != server_.listing_epoch()) return;
            }
        }
        if (disk_metadata(req->base)) {
            auto root = req->base->qid;
            auto observed = req->metadata_observed;
            auto epoch = req->listing_epoch;
            scanner_.publish([root, children = std::move(children), observed, epoch](p9proxy::CacheManager& cache) {
                cache.save_walk(root, children, observed, epoch);
            });
        }
    }

    // The standalone server checked each name before sending a live page.
    // Replay positive evidence on this attachment while refreshing it.
    bool active_listing(Listing& list, const FidInfo& file)
    {
        if (!file.access || !server_.cache_enabled() || !server_.stat_expiry() ||
            list.epoch != server_.listing_epoch()) return false;
        if (!list.live_checked() &&
            (!list.checked() || !file.access->known(list.parent, list.directory, BrowseAccess::Listed))) return false;
        auto now = p9proxy::now_seconds();
        if (list.last_probe != now) {
            auto key = metadata_key(file);
            key.path = list.parent;
            key.qid = list.directory;
            scanner_.request(target_.get(), list.attachment, std::move(key), p9proxy::MetadataKind::Directory,
                             upstream_msize_, std::min(options_.metadata_readahead, kListingByteLimit), list.epoch);
            list.last_probe = now;
        }
        return true;
    }

    void check_sibling_listings(const FidInfo& directory, uint64_t epoch, size_t budget)
    {
        if (directory.path->empty()) return;
        auto parent = p9proxy::parent_path(*directory.path);
        auto name = directory.path->substr(parent.empty() ? 0 : parent.size() + 1);
        for (auto& list : listings_) {
            if (list.epoch != epoch || list.attachment != directory.attachment || list.parent != parent) continue;
            if (!list.checked() || list.checking_siblings) return;
            auto self = list.page->entries.find(name);
            if (self == list.page->entries.end() || !same_qid(self->second.stat.qid, directory.qid)) return;
            // A serial file manager often checks the same names in each
            // child. Start two windows of existing snapshots now.
            list.checking_siblings = true;
            unsigned remaining = 2 * options_.metadata_depth;
            for (const auto& [child, entry] : list.page->entries) {
                if (child == name || entry.stat.qid.type != QTDIR || !entry.stat.qid.version) continue;
                auto key = metadata_key(directory);
                key.path = parent.empty() ? child : parent + "/" + child;
                key.qid = entry.stat.qid;
                scanner_.request(target_.get(), list.attachment, std::move(key), p9proxy::MetadataKind::Directory,
                                 upstream_msize_, budget, epoch, p9proxy::MetadataCheck::CachedNames);
                if (!--remaining) break;
            }
            return;
        }
    }

    bool missing_in_listing(const FidInfo& parent, const std::string& name, uint64_t epoch)
    {
        if (!parent.attachment->checked_listings || !server_.cache_enabled()) return false;
        const auto ttl = std::min(server_.stat_expiry(), p9proxy::kNegativeWalkExpiry);
        for (const auto& list : listings_) {
            if (list.epoch != epoch || list.attachment != parent.attachment || list.parent != *parent.path)
                continue;
            // Only the newest image can establish absence. A short read or a
            // partial page says nothing about names later in the directory.
            if ((!list.checked_complete && !list.from_disk) || !same_qid(list.directory, parent.qid) ||
                list.page->entries.count(name)) return false;
            if (list.checked() &&
                p9proxy::metadata_fresh(list.observed, list.modified, ttl, p9proxy::now_seconds())) return true;
            break;
        }
        // Lookups can happen before readdir, or after a background stamp
        // renewed the listing. Check the current indexed snapshot directly.
        try {
            auto key = metadata_key(parent);
            auto budget = std::min(options_.metadata_readahead, kListingByteLimit);
            auto absence = server_.cache().cached_absence(key, child_key(parent, name), budget, ttl);
            if (absence == p9proxy::CachedAbsence::Confirmed) return true;
            if (absence == p9proxy::CachedAbsence::Expired) {
                scanner_.request(target_.get(), parent.attachment, std::move(key), p9proxy::MetadataKind::Directory,
                                 upstream_msize_, budget, epoch, p9proxy::MetadataCheck::CachedNames);
                check_sibling_listings(parent, epoch, budget);
            }
        } catch (const std::exception& ex) { cache_failed(ex); }
        return false;
    }

    // The checked standalone server executes frames in socket order. Use a
    // private fid so a failed or cancelled walk can never clunk a client fid.
    // Each message has its own tag and all three leave in one write.
    bool pipeline_lookup(const Request& req, const std::shared_ptr<FidInfo>& file,
                         const std::shared_ptr<FidInfo>& anchor)
    {
        if (probes_.size() >= 2 * options_.metadata_depth) return false;
        auto stat_tag = free_tag();
        if (!stat_tag) return false;
        auto stat = std::make_shared<Pending>();
        stat->tag = *stat_tag;
        stat->stage = Stage::LookupStat;
        stat->base = file;
        stat->fid = req->newfid;
        stat->probe = std::make_unique<ProbeWaiters>();
        pending_.emplace(stat->tag, stat);
        auto clunk_tag = free_tag();
        if (!clunk_tag) {
            forget(stat);
            return false;
        }
        auto& name = *file->cached_name;
        auto temporary = free_probe_fid();
        register_probe(*clunk_tag, temporary, Stage::LookupClunk, anchor);
        name.pending_stat = stat;
        req->lookup = file;
        req->metadata_observed = stat->metadata_observed = name.checked_at;
        req->listing_epoch = stat->listing_epoch = name.epoch;
        server_.upstream_walk();
        queue_metadata(make_twalk(req->tag, name.parent_id, temporary, name.names));
        queue_metadata(make_tstat(*stat_tag, temporary));
        queue_metadata(make_tclunk(*clunk_tag, temporary));
        return true;
    }

    bool try_cached_walk(const Request& req)
    {
        if (fid(req->newfid) || auth_fids_.count(req->newfid) || 9 + 13 * req->names.size() > msize_) return false;
        auto parent = req->base;
        auto anchor = parent;
        uint32_t anchor_id = req->fid;
        std::vector<std::string> names;
        if (parent->cached_name) {
            const auto& prefix = *parent->cached_name;
            if (prefix.binding || prefix.stale || prefix.names.size() + req->names.size() > kMaxWalkElements)
                return false;
            anchor = prefix.parent.lock();
            anchor_id = prefix.parent_id;
            if (!anchor || fid(anchor_id) != anchor || anchor->opened) return false;
            names = prefix.names;
        }
        const size_t prefix_size = names.size();
        names.insert(names.end(), req->names.begin(), req->names.end());
        size_t wire_size = 17;
        for (const auto& part : names) wire_size += 2 + part.size();
        if (wire_size > upstream_msize_ || 9 + 13 * names.size() > upstream_msize_) return false;
        auto file = std::make_shared<FidInfo>();
        file->attachment = anchor->attachment;
        file->access = anchor->access;
        file->path = anchor->path;
        file->qid = anchor->qid;
        if (req->names.empty()) {
            file->qid_observed = parent->qid_observed;
            file->last_stat = parent->last_stat;
        }
        const auto epoch = server_.listing_epoch();
        const auto now = p9proxy::now_seconds();
        std::vector<Qid> qids;
        // A zero-name file walk clones the same local identity. Opening
        // either fid still binds and checks the complete path independently.
        // Directory prefixes can also be reused within a single burst.
        if (prefix_size && parent->attachment->checked_listings && disk_metadata(parent) &&
            ((req->names.empty() && parent->qid.type == 0) ||
             (parent->cached_name->epoch == epoch && parent->cached_name->checked_at == now)) &&
            same_qid(parent->qid, parent->cached_name->qids.back())) {
            qids = parent->cached_name->qids;
            file->qid = parent->qid;
            file->path = parent->path;
        }
        bool missing = false, lookup = false;
        for (size_t i = qids.size(); i < names.size(); ++i) {
            const auto& component = names[i];
            if (file->qid.type != QTDIR || !file->qid.version) return false;
            if (scanner_.walk_revoking(file->attachment->scope, *file->path, component)) return false;
            auto proof = known_walk(*file, component);
            auto entry = walk_entry(*file, component);
            auto live = walks_.find(walk_key(*file, component));
            auto conflicts_with_walk = [&](const Qid& qid) {
                if (live == walks_.end() || !live->second.observed || !same_qid(live->second.directory, file->qid))
                    return false;
                const auto& child = live->second.child;
                // An authoritative replacement can invalidate the local
                // epoch before the disk copy is withdrawn. Still refuse
                // to reuse a proof of the preceding object.
                return child.path != qid.path || child.type != qid.type ||
                       (live->second.epoch == epoch && child.version != qid.version);
            };
            if (!entry && !proof && i == prefix_size && req->names.size() == 1 &&
                missing_in_listing(*file, component, epoch)) {
                missing = true;
                break;
            }
            if (entry && proof && !conflicts_with_walk(proof->child) &&
                proof->epoch == epoch && same_qid(proof->child, entry->entry.stat.qid) &&
                (metadata_fresh(std::min(proof->observed, entry->list.observed),
                                std::max<uint64_t>(entry->list.modified, entry->entry.stat.mtime), epoch) ||
                 active_listing(entry->list, *file))) {
                file->qid = proof->child;
            } else {
                bool directory_prefix = qids.size() + 1 < names.size();
                auto persisted = disk_walk(*file, component, directory_prefix);
                if (persisted && conflicts_with_walk(*persisted)) persisted.reset();
                if (!persisted && proof && !conflicts_with_walk(proof->child) && disk_metadata(file) && file->access &&
                    file->attachment->checked_listings && (!directory_prefix || proof->child.type == QTDIR)) {
                    // The same attachment can reuse a recently observed
                    // directory while its walk and stat await persistence.
                    auto path = child_key(*file, component).path;
                    auto saved = std::find_if(saved_stats_.rbegin(), saved_stats_.rend(), [&](const auto& stat) {
                        return stat->attachment == file->attachment && stat->path == path &&
                               same_qid(stat->stat.qid, proof->child) &&
                               metadata_fresh(stat->observed, stat->stat.mtime, stat->epoch);
                    });
                    if (metadata_fresh(proof->observed, proof->observed, proof->epoch) &&
                        (directory_prefix || saved != saved_stats_.rend())) {
                        persisted = proof->child;
                        if (saved != saved_stats_.rend() && !directory_prefix) file->last_stat = *saved;
                    }
                }
                if (!persisted) {
                    // A new attachment still needs authoritative evidence.
                    // Overlap the other expired directories with this walk.
                    if (entry && entry->list.checked())
                        check_sibling_listings(*file, epoch, std::min(options_.metadata_readahead, kListingByteLimit));
                    // Include the verified virtual prefix and let the server
                    // resolve all client components, including any partial walk.
                    if (i >= prefix_size && !req->names.empty() &&
                        parent->attachment->checked_listings && disk_metadata(parent)) {
                        qids.resize(prefix_size);
                        lookup = true;
                        break;
                    }
                    return false;
                }
                file->qid = *persisted;
            }
            if (qids.size() < prefix_size && !same_qid(file->qid, parent->cached_name->qids[qids.size()]))
                return false;
            if (!file->path->empty()) *file->path += '/';
            *file->path += component;
            if (file->access) file->access->remember(*file->path, file->qid, BrowseAccess::Walked);
            qids.push_back(file->qid);
        }
        if (epoch != server_.listing_epoch()) return false;
        for (const auto& item : pending_) {
            const auto& other = item.second;
            if (other == req) continue;
            if ((other->type == Twalk && other->newfid == req->newfid) ||
                ((other->type == Tauth || other->type == Tattach) && other->fid == req->newfid) ||
                ((other->fid == req->fid || other->fid == anchor_id) && changes_directory_fid(other))) return false;
        }
        if (missing) {
            server_.negative_walk_hit();
            finish(req, make_rerror(req->tag, "walk failed"));
            return true;
        }
        auto& name = file->cached_name.emplace();
        name.epoch = epoch;
        name.checked_at = now;
        name.parent_id = anchor_id;
        name.parent = anchor;
        name.names = std::move(names);
        name.qids = std::move(qids);
        if (req->names.empty() && parent->cached_name) name.pending_stat = parent->cached_name->pending_stat;
        if (lookup) {
            file->path = apply_walk_path(*parent->path, req->names, req->names.size());
            if (file->path && options_.metadata_readahead >= kMaxDirectoryRecord) {
                auto key = metadata_key(*file);
                key.qid = {};
                probe_cached_directory(key, file->attachment);
            }
            if (!pipeline_lookup(req, file, anchor)) return false;
            // A child miss under an already cached directory hints that
            // its listing will be useful. Start the scan while the demand
            // lookup is still on the wire.
            if (parent->cached_name && req->names.size() == 1)
                prefetch_lookup_directory(parent->attachment, metadata_key(*parent), epoch);
            return true;
        }
        std::vector<Qid> reply(name.qids.begin() + prefix_size, name.qids.end());
        anchor->cached_children.insert(req->newfid);
        fids_[req->newfid] = file;
        if (!req->names.empty()) server_.walk_cache_hit();
        finish(req, make_rwalk(req->tag, reply));
        return true;
    }

    bool start_binding(uint32_t id, const std::shared_ptr<FidInfo>& file)
    {
        auto& name = *file->cached_name;
        // A parent clunk or in-place walk must also wait for a child's
        // local open before deciding whether to bind it as an open fid.
        if (name.opening || name.binding) return true;
        auto parent = name.parent.lock();
        if (!parent || fid(name.parent_id) != parent || parent->opened) {
            if (parent) parent->cached_children.erase(id);
            name.stale = true;
            return false;
        }
        auto tag = free_tag();
        if (!tag) return false;
        auto bind = std::make_shared<Pending>();
        bind->tag = *tag;
        bind->stage = Stage::BindFid;
        bind->fid = id;
        bind->base = file;
        pending_.emplace(*tag, bind);
        name.binding = true;
        send(target_.get(), make_twalk(*tag, name.parent_id, id, name.names));
        return true;
    }

    void wait_for_binding(const Request& req, Frame& frame, const std::shared_ptr<FidInfo>& file)
    {
        req->stage = Stage::WaitingForFid;
        req->deferred = retag_frame(std::move(frame), *req->client_tag);
        req->waiting_on = file;
        file->cached_name->waiting.emplace_back(req);
    }

    void lookup_reply(const Request& req, const Frame& frame, std::unique_lock<std::mutex>& lock)
    {
        // The private stat and clunk have independent tags and drain even if
        // the client flushes this walk or immediately reuses its fid number.
        if (req->flushing) return;
        auto& name = *req->lookup->cached_name;
        const auto& prefix = name.qids;
        std::vector<Qid> walked;
        if (frame.type == Rwalk) parse_rwalk_count(frame, nullptr, &walked);
        if (walked.size() > name.names.size()) throw std::runtime_error("invalid upstream walk response");
        if (walked.size() >= prefix.size() && std::equal(prefix.begin(), prefix.end(), walked.begin(), same_qid)) {
            if (walked.size() == prefix.size()) {
                server_.upstream_walk_failure();
                auto reply = frame.type == Rerror ? frame : make_rerror(req->tag, "walk failed");
                update_fids(req, reply, lock);
                finish(req, reply);
                return;
            }
            std::vector<Qid> result(walked.begin() + prefix.size(), walked.end());
            if (walked.size() == name.names.size()) {
                auto anchor = name.parent.lock();
                if (!anchor || fid(name.parent_id) != anchor || anchor->opened || fid(req->newfid)) {
                    finish(req, make_rerror(req->tag, "stale cached fid"));
                    return;
                }
                name.qids = std::move(walked);
                anchor->cached_children.insert(req->newfid);
            }
            // A short Rwalk reports only the client's successful components
            // and installs no fid, exactly like an ordinary partial walk.
            auto reply = make_rwalk(req->tag, result);
            update_fids(req, reply, lock);
            finish(req, reply);
            return;
        }
        // Let the normal binding path distinguish a revision bump from a
        // replacement, just as it does before opening a cached file.
        if (walked.size() < name.names.size()) server_.upstream_walk_failure();
        req->lookup.reset();
        auto file = req->base;
        auto original = make_twalk(req->tag, req->fid, req->newfid, req->names);
        if (fid(req->fid) != file || file->opened) finish(req, make_rerror(req->tag, "stale cached fid"));
        else if (!file->cached_name) send(target_.get(), original);
        else if (!file->cached_name->stale && start_binding(req->fid, file)) wait_for_binding(req, original, file);
        else finish(req, make_rerror(req->tag, "stale cached fid"));
    }

    bool try_cached_directory_open(const Request& req, const Frame& frame)
    {
        auto& file = req->base;
        if (req->mode != 0 || file->opened || !options_.cache_directory_opens || msize_ <= kIoHeaderSize ||
            !disk_metadata(file) || file->qid.type != QTDIR || !file->qid.version || !file->attachment->checked_listings)
            return false;
        req->metadata_observed = p9proxy::now_seconds();
        req->listing_epoch = server_.listing_epoch();
        if (options_.database != "sqlite") return cached_directory_open(req);
        if (!reserve_deferred(req, frame)) return false;
        req->stage = Stage::OpeningDirectory;
        file->cached_name->opening = true;
        directory_opens_.push_back(req);
        if (open_workers_.size() < options_.metadata_depth &&
            open_workers_.size() < active_opens_ + directory_opens_.size())
            open_workers_.emplace_back([this] { directory_open_loop(); });
        open_ready_.notify_one();
        return true;
    }

    bool cached_directory_open(const Request& req, std::unique_lock<std::mutex>* lock = nullptr)
    {
        const auto& file = req->base;
        auto unit = msize_ - kIoHeaderSize;
        open_directory_stream(req, unit, DirectoryStart::CachedOpen, lock);
        if (!current(req)) return false;
        if (!file->directory->local_page) {
            file->directory.reset();
            return false;
        }
        file->opened = true;
        file->client_iounit = unit;
        if (file->access) file->access->remember(*file->path, file->qid, BrowseAccess::Opened);
        server_.directory_open_cache_hit();
        finish(req, make_ropen(req->tag, file->qid, unit));
        return true;
    }

    void directory_open_loop()
    {
        try {
            while (to_client_.wait_for_space()) {
                std::unique_lock lock(mutex_);
                open_ready_.wait(lock, [&] { return closing_ || !directory_opens_.empty(); });
                if (closing_ || stopped_) return;
                auto req = directory_opens_.front();
                directory_opens_.pop_front();
                ++active_opens_;
                auto started = Clock::now();
                bool hit = cached_directory_open(req, &lock);
                --active_opens_;
                if (!hit && !current(req)) continue; // Flushed or reset while reading.
                trace_wait("client", client_.get(), *req->client_tag, "directory-cache", started);
                auto& name = *req->base->cached_name;
                name.opening = false;
                auto waiting = std::move(name.waiting);
                if (!hit) {
                    // Bind the original open first. Requests for the same
                    // fid will then join its normal upstream wait queue.
                    auto frame = make_topen(req->tag, req->fid, req->mode);
                    bind_cached_name(req, frame);
                }
                resume_waiters(std::move(waiting));
                flush_metadata_reads();
            }
        } catch (const std::exception& ex) {
            log_line("directory open worker " + peer_ + ": " + ex.what());
            stop();
        }
    }

    void preconnect_for_open(const Request& req)
    {
        // Overlap the first bulk handshake with the authoritative walk
        // and open. An indexed file may need no network data at all.
        auto file = req->base;
        if (!workers_.empty() || req->type != Topen || req->mode != 0 || file->qid.type != 0 ||
            !options_.bulk.reuse || !options_.bulk.connections || !file->attachment->checked_listings ||
            !disk_metadata(file) || !server_.readahead()) return;
        auto msize = bulk_msize(upstream_msize_);
        workers_.emplace_back([this, attachment = file->attachment, key = metadata_key(*file), msize] {
            try {
                if (!server_.cache().indexed(key)) bulk_.preconnect(attachment, msize);
            } catch (const std::exception&) {} // Demand can establish a fresh connection.
            bulk_loop();
        });
    }

    bool cacheable_clone_after_probe(const Request& req)
    {
        const auto& file = req->base;
        if (req->fid == req->newfid || !disk_metadata(file)) return false;
        if (file->cached_name) return !file->cached_name->binding && !file->cached_name->stale;
        try {
            std::optional<int64_t> observation;
            server_.cache().metadata_probe_due(metadata_key(*file), p9proxy::MetadataKind::Directory,
                                               server_.stat_expiry(), true, false, observation);
            return observation.has_value();
        } catch (const std::exception& ex) { cache_failed(ex); return false; }
    }

    bool cacheable_miss_after_probe(const Request& req)
    {
        const auto& file = req->base;
        if (req->names.size() != 1 || !cacheable_walk(req) || !disk_metadata(file) ||
            fid(req->newfid) || auth_fids_.count(req->newfid)) return false;
        try {
            const auto ttl = std::min(server_.stat_expiry(), p9proxy::kNegativeWalkExpiry);
            const auto budget = std::min(options_.metadata_readahead, kListingByteLimit);
            return server_.cache().cached_absence(metadata_key(*file), child_key(*file, req->names.front()),
                                                  budget, ttl) == p9proxy::CachedAbsence::Confirmed;
        } catch (const std::exception& ex) { cache_failed(ex); return false; }
    }

    bool handle_cached_name(const Request& req, Frame& frame)
    {
        auto file = req->base;
        if (req->type == Tflush || req->type == Tversion) return false;
        if (private_fid_request(req, frame)) return true;
        if (req->type == Tauth || req->type == Tattach || req->type == Twalk) {
            auto destination = req->type == Twalk ? fid(req->newfid) : file;
            if (destination && destination->cached_name && (req->type != Twalk || req->newfid != req->fid)) {
                finish(req, make_rerror(req->tag, "fid already in use"));
                return true;
            }
            if (req->type == Tattach && req->attach.afid != UINT32_MAX) {
                auto auth = fid(req->attach.afid);
                if (auth && auth->cached_name) {
                    finish(req, make_rerror(req->tag, "not an authentication fid"));
                    return true;
                }
            }
            if (req->type != Twalk) return false;
        }
        if (!file) return false;
        // The ordinary attach and capability probe went out together. If
        // a clone or an indexed miss arrives between the replies, give the
        // capability probe a chance to authorize using the saved listing.
        if (!file->opened && file->qid.type == QTDIR && file->qid.version &&
            !file->attachment->checked_listings && req->type == Twalk) {
            for (const auto& item : probes_) {
                const auto& probe = item.second;
                if (probe->stage == Stage::ProbeListingSupport && probe->attaching == file->attachment) {
                    if (req->names.empty() ? options_.cache_directory_opens && cacheable_clone_after_probe(req)
                                           : cacheable_miss_after_probe(req)) {
                        defer_to_probe(req, frame, probe, Stage::WaitingForProof);
                        return true;
                    }
                    break;
                }
            }
        }
        if (file->cached_name) {
            auto& name = *file->cached_name;
            if (name.opening) {
                if (!reserve_deferred(req, frame)) {
                    if (req->type == Tclunk || req->type == Tremove) stop();
                    else finish(req, make_rerror(req->tag, "cache request queue full"));
                    return true;
                }
                wait_for_binding(req, frame, file);
                return true;
            }
            if (!name.binding && req->type == Tclunk) {
                if (auto parent = name.parent.lock()) parent->cached_children.erase(req->fid);
                fids_.erase(req->fid);
                finish(req, make_rclunk(req->tag));
                return true;
            }
            if (req->type == Tstat) {
                if (auto stat = name.pending_stat.lock(); stat && current(stat)) {
                    defer_to_probe(req, frame, stat, Stage::WaitingForProof);
                    return true;
                }
            }
            Frame reply;
            if (!name.binding && !name.stale && req->type == Tstat && reply_from_saved_stat(req)) return true;
            if (!name.binding && !name.stale && req->type == Tstat &&
                (disk_stat(file, reply, req->tag) || listed_stat(file, &reply, req->tag))) {
                server_.stat_cache_hit();
                finish(req, reply);
                return true;
            }
            if (!name.binding && !name.stale && req->type == Twalk && cacheable_walk(req) && try_cached_walk(req))
                return true;
            if (!name.binding && !name.stale && req->type == Topen && try_cached_directory_open(req, frame)) return true;
            if (file->opened && req->type == Tread && file->directory && file->directory->local_page)
                return false; // The ordinary directory reader owns this pinned snapshot.
            bind_cached_name(req, frame);
            return true;
        }
        if (changes_directory_fid(req)) {
            // A pending lookup will add a virtual child to this anchor.
            // Keep it usable until the lookup has published or failed.
            for (const auto& item : probes_) {
                const auto& probe = item.second;
                if (probe->stage == Stage::LookupClunk && probe->base == file) {
                    defer_to_probe(req, frame, probe, Stage::WaitingForProof);
                    return true;
                }
            }
        }
        if (changes_directory_fid(req) && !file->cached_children.empty()) {
            // Pin children before their parent is opened, moved in place or clunked.
            // Independent binds proceed together on the original attachment.
            std::shared_ptr<FidInfo> first;
            unsigned issued = 0;
            for (auto it = file->cached_children.begin(); it != file->cached_children.end();) {
                auto id = *it++;
                auto child = fid(id);
                if (child && start_binding(id, child)) {
                    if (!first) first = child;
                    if (++issued == options_.metadata_depth) break;
                }
            }
            if (first) {
                wait_for_binding(req, frame, first);
                return true;
            }
            if (!file->cached_children.empty()) {
                finish(req, make_rerror(req->tag, "all upstream tags in use"));
                return true;
            }
        }
        if (req->type != Twalk || !cacheable_walk(req)) return false;
        // An incomplete cached chain must retain the target's partial-walk
        // semantics. Sibling probes below operate on one name from a real fid.
        bool single = req->names.size() == 1;
        bool checked = file->attachment->checked_listings;
        // A verified directory page already covers its siblings. An older
        // SQLite snapshot may still need the ordinary walk pipeline on a miss.
        if (single && !checked) queue_sibling_walks(req);
        if (try_cached_walk(req)) return true;
        if (single) {
            // One pending checked scan covers every sibling. The demand walk
            // can still proceed while that scan is on the wire.
            if (checked && !scanner_.checking_directory(metadata_key(*file))) queue_sibling_walks(req);
            for (const auto& item : probes_) {
                const auto& probe = item.second;
                if (probe->stage == Stage::ProbeWalk && probe->base == file &&
                    probe->names == req->names && probe->listing_epoch == server_.listing_epoch()) {
                    defer_to_probe(req, frame, probe, Stage::WaitingForProof);
                    return true;
                }
            }
        }
        req->metadata_observed = p9proxy::now_seconds();
        req->listing_epoch = server_.listing_epoch();
        return false;
    }

    void bind_cached_name(const Request& req, Frame& frame)
    {
        const auto& file = req->base;
        auto& name = *file->cached_name;
        if (!name.stale && start_binding(req->fid, file)) {
            preconnect_for_open(req);
            wait_for_binding(req, frame, file);
        } else {
            if (req->type == Tremove) {
                if (auto parent = name.parent.lock()) parent->cached_children.erase(req->fid);
                fids_.erase(req->fid);
            }
            if (name.failure) finish(req, *name.failure);
            else finish(req, make_rerror(req->tag, name.stale ? "stale cached fid" : "all upstream tags in use"));
        }
    }

    void binding_reply(const Request& bind, const Frame& frame, std::unique_lock<std::mutex>& lock)
    {
        auto file = bind->base;
        auto& name = *file->cached_name;
        bool bound = false;
        if (bind->stage == Stage::BindFid) {
            std::vector<Qid> walked;
            if (frame.type == Rwalk) parse_rwalk_count(frame, nullptr, &walked);
            if (walked.size() > name.qids.size()) throw std::runtime_error("invalid upstream walk response");
            if (frame.type == Rwalk && walked.size() < name.qids.size()) server_.upstream_walk_failure();
            auto mismatch = std::mismatch(name.qids.begin(), name.qids.end(), walked.begin(), walked.end(),
                                          [](const Qid& a, const Qid& b) {
                                              return a.type == b.type && a.path == b.path;
                                          });
            if (mismatch.first != name.qids.end()) {
                // Withdraw the first replaced or missing component, including a
                // replaced directory that still leads to the very same leaf inode.
                auto key = metadata_key(*file);
                key.qid = *mismatch.first;
                for (auto it = std::next(mismatch.first); it != name.qids.end(); ++it)
                    key.path = p9proxy::parent_path(key.path);
                if (mismatch.second != walked.end()) persist_cache(lock, [&] { modified(key); });
                else if (server_.cache_enabled()) {
                    // A missing or denied component withdraws the pathname proof.
                    // It gives no evidence that bytes of its descendants changed.
                    forget_obsolete_metadata(key, server_.listing_epoch(), lock);
                }
                server_.expire_listings();
                if (!current(bind)) return;
                if (walked.size() == name.qids.size()) {
                    // Only a complete walk installed the replacement fid.
                    bind->stage = Stage::DiscardFid;
                    send(target_.get(), make_tclunk(bind->tag, bind->fid));
                    return;
                }
                if (frame.type == Rerror && frame.bytes.size() <= 512) name.failure = frame;
            } else if (frame.type == Rwalk) {
                // An empty clone has no returned QID. Its upstream parent is pinned.
                bound = true;
            } else if (frame.type == Rerror && frame.bytes.size() <= 512) {
                name.failure = frame;
            }
            if (bound && !walked.empty()) {
                const auto& actual = walked.back();
                if (actual.version != file->qid.version) {
                    // A directory revision can change when a sibling is added.
                    // Its children keep their own independently verified revisions.
                    if (!(actual.type & QTDIR) && file->path) {
                        auto key = metadata_key(*file);
                        persist_cache(lock, [&] { modified(key); });
                        if (!current(bind)) return;
                    }
                    server_.expire_listings();
                    file->qid = actual;
                    if (actual.type & QTDIR) observe_listed_qid(file, server_.listing_epoch(), lock);
                    if (!current(bind)) return;
                }
                file->qid_observed = p9proxy::now_seconds();
            }
            if (bound && file->opened) {
                bind->stage = Stage::BindDirectoryOpen;
                send(target_.get(), make_topen(bind->tag, bind->fid, 0));
                return;
            }
        } else if (bind->stage == Stage::BindDirectoryOpen) {
            if (frame.type == Ropen) {
                auto actual = parse_response_qid(frame);
                bound = actual.type == file->qid.type && actual.path == file->qid.path;
            }
            if (!bound) {
                if (frame.type == Rerror) forget_directory_access(file, lock);
                if (!current(bind)) return;
                if (frame.type == Rerror && frame.bytes.size() <= 512) name.failure = frame;
                bind->stage = Stage::DiscardFid;
                send(target_.get(), make_tclunk(bind->tag, bind->fid));
                return;
            }
        }
        auto waiting = std::move(name.waiting);
        if (auto parent = name.parent.lock()) parent->cached_children.erase(bind->fid);
        if (bound) file->cached_name.reset();
        else {
            name.binding = false;
            name.stale = true;
        }
        forget(bind);
        resume_waiters(std::move(waiting));
    }

    std::optional<ListingMatch> find_listed(const std::shared_ptr<FidInfo>& f, bool allow_replay = false)
    {
        if (listings_.empty() || !track(f)) return {};
        const auto slash = f->path->rfind('/');
        const std::string parent = slash == std::string::npos ? "" : f->path->substr(0, slash);
        const std::string name = f->path->substr(slash == std::string::npos ? 0 : slash + 1);
        const auto epoch = server_.listing_epoch();
        for (auto& list : listings_) {
            if (list.attachment != f->attachment || list.parent != parent || list.epoch != epoch) continue;
            auto it = list.page->entries.find(name);
            if (it == list.page->entries.end()) continue;
            const auto& entry = it->second;
            if (!metadata_fresh(list.observed, std::max<uint64_t>(list.modified, entry.stat.mtime), list.epoch) &&
                !(allow_replay && active_listing(list, *f)))
                return {};
            return ListingMatch{*list.page, entry, list.observed, list.epoch,
                                list.live_checked() || list.checked(), list.checked_complete || list.eof_count};
        }
        return {};
    }

    void observe_listed_qid(const std::shared_ptr<FidInfo>& f, uint64_t epoch, std::unique_lock<std::mutex>& lock)
    {
        if (epoch != server_.listing_epoch()) return;
        if (metadata_scope(f)) {
            try {
                auto key = metadata_key(*f);
                std::optional<p9proxy::MetadataImage> prior;
                persist_cache(lock, [&] {
                    Activity activity("stat cache read", key.path);
                    prior = server_.cache().metadata(key, p9proxy::MetadataKind::Stat, UINT16_MAX);
                });
                if (epoch != server_.listing_epoch() || !same_qid(key.qid, f->qid)) return;
                if (!prior || !prior->listed) prefetch_parent(f, epoch);
                if (prior && !same_qid(prior->stat.qid, f->qid)) {
                    if (f->qid.type == QTDIR && prior->stat.qid.type == QTDIR && prior->stat.qid.path == f->qid.path)
                        maybe_probe(*f, *prior, p9proxy::MetadataKind::Stat, epoch, true);
                    else {
                        key.qid = prior->stat.qid;
                        forget_obsolete_metadata(key, epoch, lock);
                    }
                }
            } catch (const std::exception& ex) { cache_failed(ex); }
        }
        expire_conflicting_listed_qid(f);
    }

    void observe_walked_qid(const std::shared_ptr<FidInfo>& file, uint64_t epoch)
    {
        if (epoch != server_.listing_epoch()) return;
        expire_conflicting_listed_qid(file);
        if (!metadata_scope(file)) return;
        epoch = server_.listing_epoch();
        prefetch_parent(file, epoch);
        scanner_.request(target_.get(), file->attachment, metadata_key(*file), p9proxy::MetadataKind::Stat,
                         upstream_msize_, std::min(options_.metadata_readahead, kListingByteLimit), epoch,
                         p9proxy::MetadataCheck::WalkObservation);
    }

    void expire_conflicting_listed_qid(const std::shared_ptr<FidInfo>& f)
    {
        auto match = find_listed(f);
        auto saved = f->last_stat.lock();
        if ((match && !same_qid(match->entry.stat.qid, f->qid)) ||
            (saved && saved->epoch == server_.listing_epoch() && !same_qid(saved->stat.qid, f->qid)))
            server_.expire_listings();
    }

    std::optional<StatInfo> listed_stat(const std::shared_ptr<FidInfo>& f,
                                        Frame* reply = nullptr, uint16_t tag = 0, bool checked_only = false)
    {
        auto match = find_listed(f, checked_only);
        if (!match || (checked_only && !match->checked) || !f->qid.version ||
            !same_qid(match->entry.stat.qid, f->qid)) return {};
        const auto& entry = match->entry;
        if (reply) {
            if (entry.size > UINT16_MAX || entry.size + 9 > msize_) return {};
            auto start = match->page.bytes.begin() + entry.offset;
            DirectoryPage record;
            record.bytes.assign(start, start + entry.size);
            *reply = make_rstat(tag, record.bytes);
            // A partial or oversized listing can still seed the attributes a
            // client actually requested, using the original page's observation.
            if (match->checked) server_.listing_stat_hit();
            if (!match->complete && disk_metadata(f) && record.parse()) {
                scanner_.publish([key = metadata_key(*f), record = std::move(record), observed = match->observed,
                                  mtime = entry.stat.mtime, epoch = match->epoch](p9proxy::CacheManager& cache) {
                    cache.save_metadata(key, p9proxy::MetadataKind::Stat, record, observed, mtime, 0, epoch);
                });
            }
        }
        return entry.stat;
    }

    void keep_page(Listing list)
    {
        size_t size = list.page->bytes.size();
        if (list.checked_complete || list.eof_count) {
            // The complete image replaces its individual pages, including
            // any older image of this directory on the same attachment.
            for (auto it = listings_.begin(); it != listings_.end();) {
                if (it->attachment == list.attachment && it->parent == list.parent) {
                    listing_bytes_ -= it->page->bytes.size();
                    it = listings_.erase(it);
                } else ++it;
            }
        }
        while (!listings_.empty() && (listing_bytes_ + size > kListingByteLimit ||
                                      listings_.size() >= kListingPageLimit)) {
            listing_bytes_ -= listings_.back().page->bytes.size();
            listings_.pop_back();
        }
        listings_.push_front(std::move(list));
        listing_bytes_ += size;
    }

    void remember_page(const std::shared_ptr<FidInfo>& base, const std::shared_ptr<DirectoryPage>& page)
    {
        auto& dir = *base->directory;
        if (!base->path || !base->attachment->replayable || !server_.stat_expiry() ||
            dir.epoch != server_.listing_epoch() || page->bytes.empty()) return;
        size_t offset = dir.fetched_offset - page->bytes.size();
        if (dir.scan && disk_metadata(base)) {
            // The client can consume and evict many small pages before EOF.
            // Keep a bounded copy of the wire stream until it can be committed.
            if (!offset) dir.capture = std::make_shared<DirectoryPage>();
            if (dir.capture && dir.capture->bytes.size() == offset &&
                reserve_directory_image(base->directory, dir.fetched_offset))
                dir.capture->bytes.insert(dir.capture->bytes.end(), page->bytes.begin(), page->bytes.end());
            else dir.capture.reset();
        }
        keep_page({base->attachment, *base->path, dir.opened, dir.epoch, dir.scan, offset, page, base->qid, {}});
    }

    bool remember_stat(const Request& req, const Frame& frame, std::unique_lock<std::mutex>& lock)
    {
        if (!req->metadata_observed || !req->base || fid(req->fid) != req->base ||
            frame.bytes.size() < 11 ||
            read_le16(frame.bytes.data() + 7) + 9u != frame.bytes.size())
            return false;
        DirectoryPage record;
        record.bytes.assign(frame.bytes.begin() + 9, frame.bytes.end());
        if (!record.parse() || record.entries.size() != 1) return false;
        const auto stat = record.entries.begin()->second.stat;
        const bool lookup_stat = req->stage == Stage::LookupStat;
        if (lookup_stat &&
            (!same_qid(stat.qid, req->base->qid) || !req->base->cached_name ||
             record.entries.begin()->first != req->base->cached_name->names.back())) return false;
        if (req->listing_epoch != server_.listing_epoch())
            return lookup_stat && frame.bytes.size() <= msize_ && stat.qid.version;
        if (metadata_scope(req->base) && stat.qid.path == req->base->qid.path &&
            stat.qid.type == req->base->qid.type) {
            try {
                auto key = metadata_key(*req->base);
                key.qid = stat.qid;
                auto prior = !lookup_stat && stat.qid.type == QTDIR ?
                    server_.cache().metadata(key, p9proxy::MetadataKind::Stat, UINT16_MAX) : std::nullopt;
                bool can_defer = lookup_stat || (stat.qid.type == QTDIR && (!prior ||
                    same_stat_records_except_atime(prior->bytes, record.bytes.data(), record.bytes.size())));
                auto save = [key = std::move(key), record = std::move(record), observed = req->metadata_observed,
                             mtime = stat.mtime, epoch = req->listing_epoch](p9proxy::CacheManager& cache) {
                    cache.save_metadata(key, p9proxy::MetadataKind::Stat, record, observed, mtime, 0, epoch);
                };
                if (can_defer) scanner_.publish(std::move(save));
                else {
                    // Keep a changed observation ordered with queued older writes.
                    persist_cache(lock, [&] { scanner_.publish(std::move(save), true); });
                    if (!current(req) || req->flushing || fid(req->fid) != req->base) return false;
                }
                req->base->qid = stat.qid;
                req->base->qid_observed = req->metadata_observed;
            } catch (const std::exception& ex) { cache_failed(ex); }
        }
        if (frame.bytes.size() > msize_ || !stat.qid.version || !same_qid(stat.qid, req->base->qid)) return false;
        if (metadata_fresh(req->metadata_observed, stat.mtime, req->listing_epoch)) {
            auto saved = std::make_shared<FidStat>(FidStat{frame, stat, req->metadata_observed, req->listing_epoch,
                                                          req->base->attachment, req->base->path});
            req->base->last_stat = saved;
            if (saved_stats_.size() == kListingPageLimit) saved_stats_.pop_front();
            saved_stats_.push_back(std::move(saved));
        }
        return true;
    }

    uint32_t directory_limit(const DirectoryStream& dir) const
    {
        // Match the iounit advertised in Ropen and enforced on Tread. When
        // all prefetch slots are busy a full client read is also the largest
        // EOF probe this fid can issue. A smaller tail read still cannot prove EOF.
        if (!dir.iounit) return msize_ - 11;
        auto limit = msize_ < upstream_msize_ ? msize_ - kIoHeaderSize : msize_ - 11;
        return std::min(limit, dir.iounit);
    }

    uint32_t eof_probe_size(const DirectoryStream& dir) const
    {
        // An empty reply to a tiny read can also mean the next stat did not fit.
        return std::min(directory_limit(dir), kMaxDirectoryRecord);
    }

    bool cacheable_directory(const std::shared_ptr<FidInfo>& base) const
    {
        return base->path && base->attachment->replayable && base->qid.type == QTDIR &&
               (base->qid.version || server_.cache_enabled()) && options_.metadata_readahead && server_.stat_expiry();
    }

    void remember_directory(const Request& req)
    {
        const auto& base = req->base;
        auto& dir = *base->directory;
        if (!dir.scan || !base->path || dir.epoch != server_.listing_epoch() ||
            req->upstream_count < eof_probe_size(dir) || req->read.offset > options_.metadata_readahead) return;
        DirectorySnapshot snapshot{base->attachment, *base->path, base->qid, dir.opened,
                                   dir.epoch, 0, 0, req->upstream_count, {}};
        if (auto stat = listed_stat(base)) snapshot.modified = stat->mtime;
        auto saved = base->last_stat.lock();
        if (saved && same_qid(saved->stat.qid, base->qid) &&
            metadata_fresh(saved->observed, saved->stat.mtime, saved->epoch))
            snapshot.modified = std::max<uint64_t>(snapshot.modified, saved->stat.mtime);
        if (disk_metadata(base)) {
            auto records = std::move(dir.capture);
            if (!records && !req->read.offset) records = std::make_shared<DirectoryPage>();
            if (!records || records->bytes.size() != req->read.offset || !records->parse()) return;
            if (records->entries.empty() && !snapshot.modified) snapshot.modified = dir.opened;
            auto source = base->attachment->checked_listings ? p9proxy::MetadataSource::WalkCheckedDirectory
                                                             : p9proxy::MetadataSource::Fid;
            std::shared_ptr<std::atomic<bool>> publication;
            if ((dir.client_started || !dir.waiting.empty()) && base->access &&
                source == p9proxy::MetadataSource::WalkCheckedDirectory) {
                publication = std::make_shared<std::atomic<bool>>(false);
                base->access->remember(*base->path, base->qid, BrowseAccess::Listed, publication);
            }
            auto save = [key = metadata_key(*base), records, observed = dir.opened, modified = snapshot.modified,
                         count = req->upstream_count, epoch = dir.epoch, source, publication](p9proxy::CacheManager& cache) {
                Activity activity("directory cache write", key.path);
                bool saved = cache.save_metadata(key, p9proxy::MetadataKind::Directory, *records, observed,
                                                 modified, count, epoch, source);
                if (publication) *publication = saved;
            };
            dir.scan = 0;
            if (publication) {
                for (const auto& item : records->entries)
                    snapshot.modified = std::max<uint64_t>(snapshot.modified, item.second.stat.mtime);
                keep_page({base->attachment, *base->path, dir.opened, dir.epoch,
                           0, 0, records, base->qid, {}, false, req->upstream_count >= kMaxDirectoryRecord,
                           snapshot.modified, false, 0, publication, req->upstream_count});
            }
            scanner_.publish(std::move(save));
            return;
        }
        for (auto it = listings_.rbegin(); it != listings_.rend(); ++it) {
            if (it->scan != dir.scan) continue;
            if (it->offset != snapshot.bytes) return;
            for (const auto& item : it->page->entries) {
                if (!item.second.stat.qid.version) return;
                snapshot.modified = std::max<uint64_t>(snapshot.modified, item.second.stat.mtime);
            }
            snapshot.pages.emplace_back(it->page);
            snapshot.bytes += it->page->bytes.size();
        }
        if (!snapshot.modified) snapshot.modified = dir.opened;
        if (snapshot.bytes != req->read.offset) return;
        if (!metadata_fresh(dir.opened, snapshot.modified, dir.epoch)) return;
        auto existing = std::find_if(snapshots_.begin(), snapshots_.end(), [&](const auto& old) {
            return old.attachment == base->attachment && old.path == *base->path;
        });
        if (existing != snapshots_.end()) {
            if (existing->observed > dir.opened) return;
            snapshots_.erase(existing);
        }
        if (snapshots_.size() == kListingPageLimit) snapshots_.pop_back();
        snapshots_.push_front(std::move(snapshot));
        dir.scan = 0;
    }

    void open_directory_stream(const Request& req, uint32_t unit, DirectoryStart source,
                               std::unique_lock<std::mutex>* response_lock = nullptr)
    {
        auto dir = std::make_shared<DirectoryStream>();
        dir->fid = req->fid;
        dir->opened = req->metadata_observed;
        dir->epoch = req->listing_epoch;
        dir->iounit = unit;
        req->base->directory = std::move(dir);
        start_directory(req->base, source, response_lock);
    }

    void replay_pending_directory(const std::shared_ptr<FidInfo>& base, uint64_t epoch)
    {
        if (epoch != server_.listing_epoch() || !base->access ||
            !base->access->known(*base->path, base->qid, BrowseAccess::Opened)) return;
        auto saved = std::find_if(listings_.begin(), listings_.end(), [&](const auto& listing) {
            return listing.epoch == epoch && listing.attachment == base->attachment && listing.parent == *base->path;
        });
        if (saved == listings_.end() || !saved->live_checked() || saved->eof_count < eof_probe_size(*base->directory) ||
            !same_qid(saved->directory, base->qid) ||
            !reserve_directory_image(base->directory, saved->page->bytes.size())) return;
        auto& dir = *base->directory;
        dir.local_page = saved->page;
        dir.buffered = dir.fetched_offset = saved->page->bytes.size();
        if (dir.buffered) dir.pages.push_back(saved->page);
        dir.scan = 0;
        dir.epoch = epoch;
        dir.replay_observed = saved->observed;
        dir.replay_modified = saved->modified;
        dir.disk_replay = dir.paused = true;
        dir.empty_count = UINT32_MAX;
    }

    void start_directory(const std::shared_ptr<FidInfo>& base, DirectoryStart source,
                         std::unique_lock<std::mutex>* response_lock = nullptr)
    {
        auto stream = base->directory;
        auto& dir = *stream;
        if (!cacheable_directory(base)) return;
        dir.scan = ++next_scan_;
        if (disk_metadata(base)) {
            try {
                auto key = metadata_key(*base);
                auto epoch = server_.listing_epoch();
                const auto eof = eof_probe_size(dir);
                const bool verify = base->attachment->checked_listings;
                std::optional<p9proxy::MetadataImage> image;
                std::shared_ptr<DirectoryPage> page;
                bool complete = false, checked = false;
                // Work only on private data while the connection is unlocked.
                // A flush can detach this stream and reuse the fid immediately.
                auto load = [&] {
                    auto& cache = server_.cache();
                    image = cache.metadata(key, p9proxy::MetadataKind::Directory,
                                           std::min(options_.metadata_readahead, kListingByteLimit));
                    if (!image || image->eof_count < eof) return;
                    auto qid = image->stat.qid;
                    if (qid.path != key.qid.path || qid.type != key.qid.type) return;
                    if (source == DirectoryStart::CachedOpen && (!image->opened || qid.version != key.qid.version)) return;
                    auto records = std::make_shared<DirectoryPage>();
                    records->bytes = std::move(image->bytes);
                    if (!records->parse()) return;
                    // Check the saved proofs once for the whole page, without
                    // holding up unrelated fids or renewing the scan time.
                    complete = verify && image->eof_count >= kMaxDirectoryRecord && same_qid(key.qid, qid);
                    checked = complete && image->checked && cache.verified_listing(key, *records, image->observed);
                    page = std::move(records);
                };
                if (response_lock) {
                    persist_cache(*response_lock, [&] {
                        Activity activity("directory cache read", key.path);
                        load();
                    });
                    if (fid(dir.fid) != base || base->directory != stream || !same_qid(key.qid, base->qid) ||
                        !disk_metadata(base)) return;
                } else load();
                if (!image) {
                    if (source == DirectoryStart::CachedOpen) replay_pending_directory(base, epoch);
                    return;
                }
                const auto qid = image->stat.qid;
                if (qid.path != base->qid.path || qid.type != base->qid.type) {
                    if (source == DirectoryStart::UpstreamOpen && response_lock && dir.epoch == epoch) {
                        key.qid = qid;
                        forget_obsolete_metadata(key, epoch, *response_lock);
                        // Only our own invalidation may advance the epoch of this open.
                        if (server_.listing_epoch() == dir.epoch + 1) ++dir.epoch;
                    }
                    return;
                }
                if (!page) return;
                if (source == DirectoryStart::CachedOpen) {
                    if (!metadata_fresh(image->opened, image->modified, epoch) &&
                        !(base->access && base->access->known(key.path, qid, BrowseAccess::Opened))) return;
                    if (epoch != server_.listing_epoch() ||
                        !reserve_directory_image(base->directory, page->bytes.size())) return;
                    dir.local_page = page;
                } else if (!page->bytes.empty() && !reserve_directory_window(base->directory)) return;
                dir.scan = 0;
                dir.epoch = epoch;
                dir.buffered = dir.fetched_offset = page->bytes.size();
                if (!page->bytes.empty()) dir.pages.emplace_back(page);
                if (complete || !page->bytes.empty()) {
                    keep_page({base->attachment, *base->path, image->observed, dir.epoch,
                               0, 0, page, qid, {}, true, checked, checked ? image->modified : 0});
                }
                dir.replay_observed = image->observed;
                dir.replay_modified = image->modified;
                dir.disk_replay = dir.paused = true;
                dir.empty_count = UINT32_MAX;
                const bool fresh = metadata_fresh(image->observed, image->modified, epoch);
                // A new attachment may inherit fresh evidence. Merely replaying
                // an old image after a remote open must not grant expired walks.
                if (fresh && base->access && base->attachment->checked_listings && same_qid(base->qid, qid))
                    base->access->remember(key.path, qid, BrowseAccess::Listed);
                if (source == DirectoryStart::CachedOpen && !image->previous_run && fresh) {
                    if (image->observed < dir.opened)
                        scanner_.request(target_.get(), base->attachment, std::move(key), p9proxy::MetadataKind::Directory,
                                         upstream_msize_, std::min(options_.metadata_readahead, kListingByteLimit),
                                         epoch, p9proxy::MetadataCheck::DirectoryRevision);
                } else {
                    maybe_probe(*base, *image, p9proxy::MetadataKind::Directory, dir.epoch,
                                source == DirectoryStart::UpstreamOpen && qid.version != base->qid.version);
                }
                server_.sqlite_metadata_hit();
            } catch (const std::exception& ex) { cache_failed(ex); }
            return;
        }
        for (const auto& snapshot : snapshots_) {
            if (snapshot.attachment != base->attachment || snapshot.path != *base->path) continue;
            if (!same_qid(snapshot.qid, base->qid)) {
                if (snapshot.epoch == dir.epoch && dir.epoch == server_.listing_epoch()) {
                    server_.expire_listings();
                    // Any concurrent invalidation still makes this scan ineligible.
                    ++dir.epoch;
                }
                return;
            }
            if (snapshot.epoch != dir.epoch ||
                !metadata_fresh(snapshot.observed, snapshot.modified, snapshot.epoch) ||
                snapshot.eof_count < eof_probe_size(dir)) return;
            std::deque<std::shared_ptr<const DirectoryPage>> pages;
            for (const auto& weak : snapshot.pages) {
                auto page = weak.lock();
                if (!page) return;
                pages.push_back(std::move(page));
            }
            if (!pages.empty() && !reserve_directory_window(base->directory)) return;
            dir.pages = std::move(pages);
            dir.buffered = dir.fetched_offset = snapshot.bytes;
            dir.replay_observed = snapshot.observed;
            dir.replay_modified = snapshot.modified;
            dir.empty_count = UINT32_MAX;
            dir.paused = true;
            return;
        }
    }

    void serve_directory_page(const Request& req)
    {
        auto& dir = *req->base->directory;
        auto limit = std::min(req->read.count, directory_limit(dir));
        std::vector<unsigned char> bytes;
        while (!dir.pages.empty() && bytes.size() < limit) {
            const auto& page = *dir.pages.front();
            size_t end = page.prefix_end(dir.consumed, limit - bytes.size());
            if (end == dir.consumed) break;
            bytes.insert(bytes.end(), page.bytes.begin() + dir.consumed, page.bytes.begin() + end);
            dir.consumed = end;
            if (end != page.bytes.size()) break;
            dir.pages.pop_front();
            dir.consumed = 0;
        }
        if (bytes.empty()) {
            const auto& page = *dir.pages.front();
            size_t next_size = 2u + read_le16(page.bytes.data() + dir.consumed);
            if (dir.next_offset && next_size <= dir.largest_read) {
                // A short read can leave too little space at the end of the
                // client's buffer. Preserve the record for its next full read.
                finish(req, make_rread(req->tag, {}));
                return;
            }
            finish(req, make_rerror(req->tag, "directory entry exceeds read count"));
            return;
        }
        dir.buffered -= bytes.size();
        dir.next_offset += bytes.size();
        server_.add_client_read(bytes.size());
        finish(req, make_rread(req->tag, bytes));
    }

    // A cached open needs no speculative network slot. Charge complete images
    // and in-progress captures by their actual wire size so many small child
    // directories can fit in the same bounded memory budget.
    bool reserve_directory_image(const std::shared_ptr<DirectoryStream>& dir, size_t bytes)
    {
        const auto limit = std::min(options_.metadata_readahead, kListingByteLimit);
        if (bytes > limit) return false;
        size_t used = bytes;
        auto available = image_slots_.end();
        for (auto it = image_slots_.begin(); it != image_slots_.end(); ++it) {
            auto owner = it->lock();
            if (owner == dir) available = it;
            else if (owner && owner->local_page) used += owner->local_page->bytes.size();
            else if (owner && owner->capture) used += owner->capture->bytes.size();
            else if (available == image_slots_.end()) available = it;
        }
        if (available == image_slots_.end() || used > limit * options_.metadata_depth) return false;
        *available = dir;
        return true;
    }

    // A slot owns at most one metadata window, including the page in flight.
    bool reserve_directory_window(const std::shared_ptr<DirectoryStream>& dir)
    {
        auto available = directory_slots_.end();
        for (auto it = directory_slots_.begin(); it != directory_slots_.end(); ++it) {
            auto owner = it->lock();
            if (owner == dir) return true;
            if (!owner || (!owner->busy && !owner->buffered && !owner->local_page)) available = it;
        }
        if (available == directory_slots_.end()) return false;
        *available = dir;
        return true;
    }

    uint32_t metadata_page_size(const DirectoryStream& dir) const
    {
        // Include the two-byte length field of even the largest possible stat.
        auto limit = std::min(upstream_msize_ - 11, kMaxDirectoryRecord);
        if (dir.iounit) limit = std::min(limit, dir.iounit);
        return std::min<size_t>(options_.metadata_readahead, limit);
    }

    void prefetch_directory(const std::shared_ptr<FidInfo>& base)
    {
        auto& dir = *base->directory;
        auto count = metadata_page_size(dir);
        if (!count || fid(dir.fid) != base || dir.busy || dir.paused || dir.retiring ||
            dir.empty_count || dir.read_error || dir.buffered > options_.metadata_readahead - count)
            return;
        if (!reserve_directory_window(base->directory)) {
            metadata_backlog_[dir.fid] = base;
            return;
        }
        metadata_backlog_.erase(dir.fid);
        auto tag = free_tag();
        if (!tag) return;
        auto req = std::make_shared<Pending>();
        req->tag = *tag;
        req->stage = Stage::Prefetch;
        req->base = base;
        req->fid = dir.fid;
        req->read = {dir.fid, dir.fetched_offset, count};
        req->upstream_count = count;
        pending_.emplace(*tag, req);
        dir.busy = true;
        dir.prefetch = req;
        auto packet = make_tread(*tag, dir.fid, dir.fetched_offset, count);
        server_.directory_upstream_read();
        queue_metadata(packet);
    }

    void flush_metadata_reads()
    {
        // Promote already-open directories when a window becomes available.
        // Submit the ready tagged reads together after handling foreground traffic.
        while (!metadata_backlog_.empty()) {
            auto it = metadata_backlog_.begin();
            auto base = it->second;
            if (!reserve_directory_window(base->directory)) break;
            metadata_backlog_.erase(it);
            prefetch_directory(base);
        }
        issue_sibling_walks();
        if (!metadata_writes_.empty()) {
            if (!send_bytes(target_.get(), metadata_writes_)) stop();
            metadata_writes_.clear();
        }
    }

    void retire_directory(const std::shared_ptr<FidInfo>& base)
    {
        auto& dir = *base->directory;
        dir.retiring = true;
        metadata_backlog_.erase(dir.fid);
        auto read = dir.prefetch.lock();
        if (read && current(read) && !read->flushing) {
            auto tag = free_tag();
            if (tag) {
                auto flush = std::make_shared<Pending>();
                flush->tag = *tag;
                flush->stage = Stage::PrefetchFlush;
                pin_flush(flush, read);
                pending_.emplace(*tag, flush);
                send(target_.get(), make_tflush(*tag, read->tag));
            }
        }
        run_directory_queue(base);
    }

    void rewind_directory(const std::shared_ptr<FidInfo>& base)
    {
        auto& dir = *base->directory;
        if (dir.local_page) {
            dir.pages.clear();
            if (!dir.local_page->bytes.empty()) dir.pages.push_back(dir.local_page);
            dir.buffered = dir.local_page->bytes.size();
            dir.next_offset = dir.consumed = dir.largest_read = 0;
            dir.eof_delivered = false;
            return;
        }
        // A new authoritative scan supersedes any image of this open's age.
        snapshots_.erase(std::remove_if(snapshots_.begin(), snapshots_.end(), [&](const auto& image) {
            return image.attachment == base->attachment && base->path && image.path == *base->path &&
                   image.observed <= dir.opened;
        }), snapshots_.end());
        dir.pages.clear();
        dir.capture.reset();
        dir.buffered = dir.consumed = 0;
        dir.next_offset = dir.fetched_offset = 0;
        dir.empty_count.reset();
        dir.read_error.reset();
        dir.paused = false;
        dir.replay_observed = dir.eof_observed = 0;
        dir.eof_delivered = false;
        dir.disk_replay = false;
        dir.largest_read = 0;
        // Keep the observation time of the original upstream open.
        dir.scan = cacheable_directory(base) ? ++next_scan_ : 0;
        if (disk_metadata(base)) start_directory(base, DirectoryStart::Rewind);
    }

    // Buffered pages can be delivered while the following page is in flight.
    // Each independent directory advances on its own tagged RPC.
    void run_directory_queue(const std::shared_ptr<FidInfo>& base)
    {
        auto& dir = *base->directory;
        while (!dir.waiting.empty()) {
            auto req = dir.waiting.front().lock();
            if (!req || !current(req)) {
                dir.waiting.pop_front();
                continue;
            }
            if (fid(req->fid) != base) {
                dir.waiting.pop_front();
                finish(req, make_rerror(req->tag, "directory fid was retired"));
                continue;
            }
            if (dir.retiring) return;
            if (dir.busy && dir.prefetch.expired()) return;
            if (!req->directory_prepared) {
                bool expired_replay = dir.replay_observed && !dir.client_started &&
                    (dir.epoch != server_.listing_epoch() ||
                     (!dir.disk_replay && !metadata_fresh(dir.replay_observed, dir.replay_modified, dir.epoch)));
                if (!req->read.offset && (dir.client_started || expired_replay)) {
                    if (dir.busy) return;
                    rewind_directory(base);
                } else if (req->read.offset != dir.next_offset) {
                    dir.waiting.pop_front();
                    finish(req, make_rerror(req->tag, "invalid directory offset"));
                    continue;
                }
                req->directory_prepared = true;
                if (req->read.count && !dir.client_started) {
                    dir.client_started = true;
                    if (dir.replay_observed) server_.directory_cache_hit();
                    if (dir.disk_replay && disk_metadata(base) &&
                        !metadata_fresh(dir.replay_observed, dir.replay_modified, dir.epoch))
                        scanner_.request(target_.get(), base->attachment, metadata_key(*base),
                                         p9proxy::MetadataKind::Directory, upstream_msize_,
                                         std::min(options_.metadata_readahead, kListingByteLimit), dir.epoch);
                }
            }
            auto count = std::min(req->read.count, directory_limit(dir));
            dir.largest_read = std::max(dir.largest_read, count);
            if (!req->read.count) {
                finish(req, make_rread(req->tag, {}));
            } else if (!dir.pages.empty()) {
                serve_directory_page(req);
            } else if (dir.read_error) {
                finish(req, retag_frame(*dir.read_error, req->tag));
            } else if (dir.empty_count && count <= *dir.empty_count &&
                       (!dir.eof_delivered || dir.replay_observed ||
                        (options_.metadata_readahead &&
                         metadata_fresh(dir.eof_observed, dir.eof_observed, dir.epoch)))) {
                dir.eof_delivered = true;
                dir.paused = true;
                finish(req, make_rread(req->tag, {}));
            } else {
                if (dir.busy) return;
                dir.empty_count.reset();
                auto ahead = metadata_page_size(dir);
                if (ahead > count && reserve_directory_window(base->directory)) count = ahead;
                req->upstream_count = count;
                req->stage = Stage::DirectoryRead;
                dir.busy = true;
                dir.waiting.pop_front();
                server_.directory_upstream_read();
                send(target_.get(), make_tread(req->tag, req->fid, req->read.offset, count));
                return;
            }
            dir.waiting.pop_front();
        }
        prefetch_directory(base);
    }

    void directory_reply(const Request& req, const Frame& frame)
    {
        auto stream = req->base->directory;
        auto& dir = *stream;
        bool speculative = req->stage == Stage::Prefetch;
        dir.busy = false;
        if (speculative) {
            dir.prefetch.reset();
            forget(req);
        }
        if (fid(req->fid) != req->base) {
            if (!speculative) finish(req, make_rerror(req->tag, "directory fid was retired"));
            return;
        }
        if (frame.type != Rread) {
            dir.paused = true;
            // A failed speculative read can be retried at the same offset on demand.
            if (!speculative) finish(req, frame);
        } else {
            auto page = std::make_shared<DirectoryPage>();
            page->bytes = parse_rread_data(frame);
            size_t size = page->bytes.size();
            server_.add_server_read(size);
            if (size > req->upstream_count || size > UINT64_MAX - req->read.offset) {
                dir.read_error = make_rerror(req->tag, "invalid upstream directory read size");
            } else if (!size) {
                dir.empty_count = req->upstream_count >= eof_probe_size(dir) ? UINT32_MAX : req->upstream_count;
                dir.eof_observed = p9proxy::now_seconds();
                dir.eof_delivered = !speculative;
                remember_directory(req);
                if (!speculative) {
                    dir.paused = true;
                    finish(req, frame);
                }
            } else {
                dir.fetched_offset = req->read.offset + size;
                bool buffer = speculative || size > req->read.count;
                bool parsed = size <= kListingByteLimit && page->parse();
                if (parsed) remember_page(req->base, page);
                if (!buffer) {
                    dir.next_offset = dir.fetched_offset;
                    dir.paused = !parsed;
                    server_.add_client_read(size);
                    finish(req, frame);
                } else if (parsed) {
                    dir.pages.emplace_back(std::move(page));
                    dir.buffered += size;
                    dir.paused = false;
                    if (!speculative) serve_directory_page(req);
                } else {
                    dir.read_error = make_rerror(req->tag, "invalid upstream directory entries");
                }
            }
            if (dir.read_error && !speculative) finish(req, *dir.read_error);
        }
        run_directory_queue(req->base);
    }

    void cancel_bulk(const Request& req)
    {
        req->cancelled = true;
        bulk_.wake();
        queue_.erase(std::remove(queue_.begin(), queue_.end(), req), queue_.end());
    }

    bool import_failed(const Request& req)
    {
        const auto& status = req->base->import_status;
        if (!status || status->valid || status->complete) return false;
        if (status->mismatch) finish(req, make_rerror(req->tag, "Input/output error"));
        else forward_read(req); // A changed source can invalidate even the previously verified prefix.
        return true;
    }

    void finish_local_read(const Request& req, const unsigned char* bytes, size_t count, uint64_t verified_end)
    {
        server_.cache_hit();
        server_.add_cache_read(count);
        server_.add_client_read(count);
        req->verified_end = verified_end;
        finish(req, make_rread(req->tag, bytes, count));
    }

    bool try_local_buffer(const Request& req)
    {
        auto found = std::find_if(local_windows_.begin(), local_windows_.end(), [&](const auto& window) {
            return req->file == window.file.lock();
        });
        if (found == local_windows_.end()) return false;
        const auto& window = *found;
        if (req->read.offset < window.offset ||
            req->cached->generation != window.generation || !window.valid || !*window.valid ||
            !server_.cache_enabled()) return false;
        const uint64_t pos = req->read.offset - window.offset;
        const auto count = read_count(req);
        if (pos > window.bytes.size() || count > window.bytes.size() - pos) return false;
        std::rotate(local_windows_.begin(), found, std::next(found));
        server_.local_buffer_hit();
        finish_local_read(req, local_windows_.front().bytes.data() + pos, count, local_windows_.front().verified_end);
        return true;
    }

    bool try_queued_buffer(const Request& req)
    {
        auto queued = server_.cache().read_queued(*req->cached, req->read.offset, read_count(req));
        if (!queued.data || !*queued.valid || !server_.cache_enabled()) return false;
        finish_local_read(req, queued.data->data(), queued.data->size(), queued.verified_end);
        return true;
    }

    void enqueue(const Request& req, const p9proxy::CachedFile& cached)
    {
        req->cached = cached;
        if (cached.id) {
            req->base->read_hint = cached;
            if (try_local_buffer(req) || try_queued_buffer(req)) return;
            req->stage = Stage::LocalRead;
            local_reads_.push_back(req);
            if (!local_worker_.joinable()) local_worker_ = std::thread([this] { local_read_loop(); });
            local_ready_.notify_one();
            return;
        }
        enqueue_bulk(req);
    }

    void enqueue_bulk(const Request& req)
    {
        req->stage = Stage::Bulk;
        queue_.push_back(req);
        const size_t limit = options_.bulk.connections * options_.bulk.depth;
        if (workers_.size() < limit && workers_.size() < active_workers_ + queue_.size())
            workers_.emplace_back([this] { bulk_loop(); });
        ready_.notify_one();
    }

    void forward_read(const Request& req)
    {
        if (fid(req->fid) != req->base) {
            finish(req, make_rerror(req->tag, "fid was retired"));
            return;
        }
        req->cache_reply = false;
        req->stage = Stage::Forwarded;
        send(target_.get(), make_tread(req->tag, req->fid, req->read.offset, req->read.count));
    }

    void response(Frame& frame, std::unique_lock<std::mutex>& lock)
    {
        auto it = pending_.find(frame.tag);
        if (it == pending_.end()) return;
        auto req = it->second;
        req->activity.finish();
        if (frame.type == Rstat && !req->cache_reply && !req->flushing && server_.cache_enabled() &&
            (req->metadata_observed || req->epoch) &&
            (req->stage == Stage::Validating || (req->stage == Stage::Forwarded && req->type == Tstat)) &&
            reserve_deferred(req, frame)) {
            req->cache_reply = true;
            if (req->type == Tstat) ++pending_stats_;
            schedule_cache(req, std::move(frame));
            return;
        }
        if (req->lookup) {
            lookup_reply(req, frame, lock);
            return;
        }
        if (req->stage == Stage::LookupStat) {
            const bool valid = frame.type == Rstat && remember_stat(req, frame, lock);
            forget(req);
            if (valid) {
                for (const auto& weak : req->probe->lookups) {
                    const auto waiter = weak.lock();
                    if (waiter && current(waiter) && waiter->base == req->base && fid(waiter->fid) == req->base) {
                        server_.stat_cache_hit();
                        finish(waiter, frame);
                    }
                }
            }
            resume_waiters(std::move(req->probe->lookups));
            return;
        }
        if (req->stage == Stage::ProbeWalk || req->stage == Stage::ProbeClunk ||
            req->stage == Stage::ProbeListingSupport || req->stage == Stage::LookupClunk) {
            probe_reply(req, frame, lock);
            return;
        }
        if (frame.type == Rerror && (req->type == Twalk || req->stage == Stage::BindFid))
            server_.upstream_walk_failure();
        if (req->stage == Stage::BindFid || req->stage == Stage::BindDirectoryOpen || req->stage == Stage::DiscardFid) {
            binding_reply(req, frame, lock);
            return;
        }
        if (req->stage == Stage::DirectoryRead || req->stage == Stage::Prefetch) {
            directory_reply(req, frame);
            return;
        }
        if (req->stage == Stage::PrefetchFlush) {
            if (frame.type == Rflush && current(req->flushed)) {
                auto base = req->flushed->base;
                auto& dir = *base->directory;
                dir.busy = false;
                dir.prefetch.reset();
                forget(req->flushed);
                run_directory_queue(base);
            }
            forget(req);
            return;
        }
        if (req->stage == Stage::Validating) {
            if (req->flushing) return;  // Rflush retires the tag.
            if (frame.type == Rstat && fid(req->fid) == req->base) {
                auto stat = parse_rstat(frame);
                if (stat.qid.path == req->file->key.qid.path && is_regular_flat_file(stat) &&
                    stat.length > 0) {
                    // A competing validation can win. The data channel still verifies
                    // the object, but this read has no authority to publish ranges.
                    if (!server_.cache_enabled()) req->base->uncached_file_type = stat;
                    std::optional<p9proxy::CachedFile> cached;
                    persist_cache(lock, [&] {
                        Activity activity("stat validation", req->file->key.path);
                        cached = validate(req->file->key, stat, req->epoch);
                    });
                    if (!current(req) || req->flushing) return;
                    if (server_.cache_enabled()) remember_stat(req, frame, lock);
                    if (!current(req) || req->flushing) return;
                    enqueue(req, cached.value_or(p9proxy::CachedFile{0, 0, stat}));
                    return;
                }
                if (stat.qid.path == req->file->key.qid.path) {
                    persist_cache(lock, [&] { validate(req->file->key, stat, req->epoch); });
                    if (!current(req) || req->flushing) return;
                    if (server_.cache_enabled()) remember_stat(req, frame, lock);
                    if (!current(req) || req->flushing) return;
                } else {
                    auto key = req->file->key;
                    persist_cache(lock, [&] { modified(key); });
                    if (!current(req) || req->flushing) return;
                    req->base->open.reset();
                }
            }
            forward_read(req);
            return;
        }
        if (req->stage != Stage::Forwarded) return;
        std::shared_ptr<FidInfo> resume_dir;
        if (frame.type == Rflush && req->flushed && current(req->flushed)) {
            req->flushed->cancelled = true;
            if (req->flushed->mutates) {
                server_.expire_listings();
                if (!req->flushed->write_guard) modified(req->flushed->base);
            }
            if (req->flushed->stage == Stage::DirectoryRead) {
                resume_dir = req->flushed->base;
                resume_dir->directory->busy = false;
            }
            if ((req->flushed->type == Tclunk || req->flushed->type == Tremove) &&
                req->flushed->base && req->flushed->base->directory) {
                resume_dir = req->flushed->base;
                resume_dir->directory->retiring = false;
            }
            forget(req->flushed);
        }
        if (req->mutates) server_.expire_listings();
        if (req->type == Tversion && frame.type == Rversion) {
            auto version = parse_tversion(frame);
            plain_ = version.version == "9P2000";
            upstream_msize_ = std::min(version.msize, req->upstream_msize);
            msize_ = std::min(req->msize, upstream_msize_);
            if (options_.verbose)
                log_line(peer_ + " negotiated " + version.version + " client-msize=" +
                         std::to_string(msize_) + " upstream-msize=" + std::to_string(upstream_msize_));
            if (msize_ == version.msize) finish(req, frame);
            else finish(req, make_rversion(req->tag, msize_, version.version));
            return;
        }
        if (plain_ && options_.split_reads) update_fids(req, frame, lock);
        if (!current(req)) return;
        if ((req->type == Tclunk || req->type == Tremove) && req->base && req->base->directory) {
            resume_dir = req->base;
        }
        if (req->type == Tread && frame.type == Rread) {
            auto size = parse_rread_data(frame).size();
            server_.add_server_read(size);
            server_.add_client_read(size);
        }
        finish(req, frame);
        if (frame.type == Ropen && req->base && req->base->directory)
            prefetch_directory(req->base);
        if (resume_dir) run_directory_queue(resume_dir);
    }

    void cache_failed(const std::exception& ex)
    {
        if (server_.cache().disable())
            log_line(std::string("cache index unavailable, forwarding reads: ") + ex.what());
    }

    std::optional<p9proxy::CachedFile> validate(const p9proxy::CacheKey& key,
                                                const StatInfo& stat, uint64_t epoch,
                                                bool after_read = false)
    {
        if (server_.cache_enabled()) {
            try {
                return server_.cache().validate(key, stat, epoch, after_read);
            } catch (const std::exception& ex) {
                cache_failed(ex);
            }
        }
        return {};
    }

    void modified(const p9proxy::CacheKey& key)
    {
        if (!server_.cache_enabled()) return;
        try {
            server_.cache().modified(key);
        } catch (const std::exception& ex) {
            cache_failed(ex);
        }
    }

    void modified(const std::shared_ptr<FidInfo>& f)
    {
        if (f && f->path) modified(metadata_key(*f));
    }

    void observe_directory_open(const Request& req, const Qid& opened)
    {
        const auto& base = req->base;
        const auto old = base->qid;
        if (old.type != QTDIR || opened.type != QTDIR || old.path != opened.path || old.version == opened.version)
            return;
        // Linux opens a clone for readdir and walks the children from the
        // original unopened fid. Both are pinned to the same directory.
        for (const auto& item : fids_) {
            const auto& other = item.second;
            if (!other->opened && other->attachment == base->attachment &&
                same_qid(other->qid, old)) {
                other->qid = opened;
                other->qid_observed = req->metadata_observed;
            }
        }
        // Fence walks issued against the old revision. This open can seed a
        // new scan only if nothing else invalidated it in the meantime.
        server_.expire_listings();
        if (server_.listing_epoch() == req->listing_epoch + 1) ++req->listing_epoch;
    }

    void forget_directory_access(const std::shared_ptr<FidInfo>& directory, std::unique_lock<std::mutex>& lock)
    {
        if (metadata_scope(directory) && directory->qid.type == QTDIR) {
            auto key = metadata_key(*directory);
            persist_cache(lock, [&] { server_.cache().revoke_directory_open(key); });
        }
    }

    void update_fids(const Request& req, const Frame& frame, std::unique_lock<std::mutex>& lock)
    {
        auto base = req->base;
        if (req->type == Topen && req->mode == 0 && base && !base->opened && frame.type == Rerror) {
            forget_directory_access(base, lock);
            if (!current(req)) return;
        }
        if (req->type == Twalk && req->metadata_observed && frame.type != Rwalk) revoke_walk(req);
        if (base && msize_ < upstream_msize_ && (frame.type == Ropen || frame.type == Rcreate))
            base->client_iounit = std::min(parse_iounit(frame), msize_ - kIoHeaderSize);
        switch (frame.type) {
        case Rauth: auth_fids_.insert(req->fid); break;
        case Rattach: {
            auto a = req->attaching ? req->attaching : std::make_shared<p9proxy::Attachment>();
            a->request = req->attach;
            a->root = parse_response_qid(frame);
            a->replayable = req->attach.afid == UINT32_MAX &&
                            a->request.uname.find('\0') == std::string::npos &&
                            a->request.aname.find('\0') == std::string::npos;
            a->export_id = origin_ + '\0' + a->request.aname + '\0' + std::to_string(a->root.path);
            a->scope = a->export_id + '\0' + a->request.uname;
            auto f = std::make_shared<FidInfo>();
            f->attachment = a;
            if (a->replayable && server_.cache_enabled() && options_.lookup_cache && options_.metadata_readahead)
                f->access = std::make_shared<BrowseAccess>();
            f->path = "";
            f->qid = a->root;
            f->qid_observed = p9proxy::now_seconds();
            observe_listed_qid(f, req->listing_epoch, lock);
            if (current(req)) fids_[req->fid] = f;
            break;
        }
        case Rwalk: {
            if (!base) break;
            Qid final = base->qid;
            std::vector<Qid> walked;
            if (parse_rwalk_count(frame, &final, req->metadata_observed ? &walked : nullptr) != req->names.size()) {
                server_.upstream_walk_failure();
                remember_walk(req, walked);
                if (current(req) && req->metadata_observed) revoke_walk(req, walked);
                break;
            }
            auto f = req->lookup ? req->lookup : std::make_shared<FidInfo>();
            f->attachment = base->attachment;
            f->access = base->access;
            if (base->path) f->path = apply_walk_path(*base->path, req->names, req->names.size());
            f->qid = final;
            f->qid_observed = req->names.empty() ? base->qid_observed : p9proxy::now_seconds();
            if (req->names.empty()) f->last_stat = base->last_stat;
            if (!req->names.empty()) observe_walked_qid(f, req->listing_epoch);
            remember_walk(req, walked);
            fids_[req->newfid] = f;
            break;
        }
        case Ropen:
            if (base) {
                base->opened = true;
                const auto opened = parse_response_qid(frame);
                observe_directory_open(req, opened);
                base->qid = opened;
                base->qid_observed = opened.type == QTDIR ? req->metadata_observed : p9proxy::now_seconds();
                observe_listed_qid(base, req->listing_epoch, lock);
                if (!current(req)) return;
                base->remove_on_close = (req->mode & 0x40) != 0;
                if ((req->mode & 0x10) && base->path && !req->write_guard) {
                    auto key = metadata_key(*base);
                    persist_cache(lock, [&] { modified(key); });
                    if (!current(req)) return;
                }
                if ((base->qid.type & QTDIR) && req->mode == 0 && msize_ > 24) {
                    if (disk_metadata(base) && base->attachment->checked_listings) {
                        if (base->access) base->access->remember(*base->path, base->qid, BrowseAccess::Opened);
                        scanner_.publish([key = metadata_key(*base), observed = req->metadata_observed,
                                          epoch = req->listing_epoch](p9proxy::CacheManager& cache) {
                            cache.record_directory_open(key, observed, epoch);
                        });
                    }
                    open_directory_stream(req, parse_iounit(frame), DirectoryStart::UpstreamOpen, &lock);
                    if (!current(req)) return;
                }
                if (track(base) && (req->mode == 0 || req->mode == 3) &&
                    base->qid.type == 0 && msize_ > 24) {
                    p9proxy::CacheKey key{base->attachment->export_id, base->attachment->scope,
                                          *base->path, base->qid};
                    if (server_.cache_enabled()) {
                        persist_cache(lock, [&] {
                            Activity activity("open validation", key.path);
                            server_.cache().observe_open(key);
                        });
                        if (!current(req)) return;
                    }
                    base->open = std::make_shared<p9proxy::OpenFile>(
                        base->attachment, key, req->mode, parse_iounit(frame));
                }
            }
            break;
        case Rcreate:
            if (base) {
                base->opened = true;
                if (base->path) base->path = apply_walk_path(*base->path, {req->name}, 1);
                base->qid = parse_response_qid(frame);
                base->open.reset();
                base->remove_on_close = (req->mode & 0x40) != 0;
                modified(base);
            }
            break;
        case Rwrite: case Rwstat:
            if (!req->write_guard) modified(base);
            break;
        case Rstat:
            remember_stat(req, frame, lock);
            if (!current(req) || req->flushing) return;
            if (server_.cache_enabled() && track(base) && fid(req->fid) == base && req->epoch) {
                auto stat = parse_rstat(frame);
                if (base->qid.path != stat.qid.path) {
                    modified(base);
                    base->open.reset();
                } else if (stat.qid.type != QTDIR) {
                    p9proxy::CacheKey key{base->attachment->export_id, base->attachment->scope, *base->path, base->qid};
                    persist_cache(lock, [&] { validate(key, stat, req->epoch); });
                }
            }
            break;
        default: break;
        }
        // Both requests retire the fid even when the target returns Rerror.
        if (req->type == Tclunk || req->type == Tremove) {
            auth_fids_.erase(req->fid);
            if (frame.type == Rremove || (base && base->remove_on_close)) modified(base);
            if (base && base->open) {
                base->open->retired = true;
                auto window = std::find_if(local_windows_.begin(), local_windows_.end(), [&](const auto& slot) {
                    return slot.file.lock() == base->open;
                });
                if (window != local_windows_.end()) {
                    std::rotate(window, std::next(window), local_windows_.end());
                    local_windows_.back() = {};
                }
                cancel_file_ahead(base->open);
                if (!workers_.empty() || !ahead_workers_.empty()) {
                    retired_files_.push_back(base->open);
                    if (workers_.empty()) workers_.emplace_back([this] { bulk_loop(); });
                    ready_.notify_one();
                }
            }
            if (fid(req->fid) == base) fids_.erase(req->fid);
        }
    }

    void bulk_loop()
    {
        for (;;) {
            Request req;
            {
                std::unique_lock<std::mutex> lock(mutex_);
                ready_.wait(lock, [&] { return closing_ || !queue_.empty() || !retired_files_.empty(); });
                if (closing_) return;
                if (!retired_files_.empty()) {
                    auto file = retired_files_.front();
                    retired_files_.pop_front();
                    lock.unlock();
                    bulk_.retire(file);
                    continue;
                }
                req = queue_.front();
                queue_.pop_front();
                ++active_workers_;
            }
            std::optional<std::vector<unsigned char>> data;
            try {
                data = read_data(req);
            } catch (const std::exception& ex) {
                log_line(std::string("cache read fallback: ") + ex.what());
            }
            std::lock_guard<std::mutex> lock(mutex_);
            --active_workers_;
            if (!current(req) || req->cancelled || stopped_) continue;
            if (req->imported) {
                const auto& view = *req->imported;
                if (!view.status->valid || !server_.cache_enabled()) data.reset();
                else {
                    req->base->local_file = view.handle;
                    req->base->read_hint = view.file;
                    req->base->import_status = view.status;
                }
            }
            if (import_failed(req)) continue;
            if (!data) forward_read(req);
            else {
                server_.add_client_read(data->size());
                finish(req, make_rread(req->tag, *data));
            }
        }
    }

    uint32_t read_count(const Request& req) const
    {
        uint32_t count = std::min({req->read.count, req->msize - 11, req->upstream_msize - 11});
        if (req->file->control_iounit) count = std::min(count, req->file->control_iounit);
        if (req->cached->id || req->fill_from_listing) {
            uint64_t size = req->cached->stat.length;
            count = std::min<uint64_t>(count, size - std::min(size, req->read.offset));
        }
        return count;
    }

    void cancel_file_ahead(const std::shared_ptr<const p9proxy::OpenFile>& file = {})
    {
        for (auto it = ahead_.begin(); it != ahead_.end();) {
            auto job = *it++;
            if (!file || job->file == file) retire_file_ahead(job);
        }
    }

    void retire_file_ahead(const std::shared_ptr<FileReadAhead>& job)
    {
        job->cancelled = true;
        ahead_.remove(job);
        retry_ahead_readers(*job);
        ahead_ready_.notify_all();
        bulk_.wake();
    }

    // A waiting demand can use verified bytes as soon as they are queued.
    // Retry the usual cache and upstream paths when a fill failed or moved on.
    void retry_ahead_readers(FileReadAhead& job, uint64_t start = 0, uint64_t end = 0)
    {
        if (job.readers.empty()) return;
        for (auto it = job.readers.begin(); it != job.readers.end();) {
            if (auto req = it->lock(); req && current(req)) {
                auto offset = req->read.offset;
                if (!(start <= offset && offset < end) && job.covers(offset, server_.readahead())) {
                    ++it;
                    continue;
                }
                req->waiting_for_ahead.reset();
                req->activity.finish();
                trace_wait("client", client_.get(), *req->client_tag, "readahead", req->wait_started,
                           "slow", req->read.offset);
                server_.add_readahead_wait_us(std::chrono::duration_cast<std::chrono::microseconds>(
                    Clock::now() - req->wait_started).count());
                req->retried_ahead = true;
                it = job.readers.erase(it);
                if (!try_queued_buffer(req)) local_reads_.push_back(req);
                continue;
            }
            it = job.readers.erase(it);
        }
        local_ready_.notify_one();
    }

    bool wait_for_file_ahead(const Request& req, bool before_disk = false)
    {
        if (req->retried_ahead) return false;
        auto found = std::find_if(ahead_.begin(), ahead_.end(), [&](const auto& job) {
            return job->same_file(*req->cached) && job->fetching(req->read.offset);
        });
        if (found == ahead_.end() && !before_disk) {
            found = std::find_if(ahead_.begin(), ahead_.end(), [&](const auto& job) {
                return job->file == req->file && job->same_file(*req->cached) &&
                       job->covers(req->read.offset, server_.readahead());
            });
        }
        if (found == ahead_.end()) return false;
        if (before_disk) {
            // An unfilled range already on the wire can wait for its own
            // bytes without getting stuck behind another batch's disk sync.
            auto gap = server_.cache().next_gap(*req->cached, req->read.offset, req->read.offset + read_count(req));
            if (!gap || gap->offset != req->read.offset) return false;
        }
        const auto& job = *found;
        server_.readahead_wait();
        req->wait_started = Clock::now();
        req->activity.start("waiting for readahead", job->file->key.path, req->read.offset, req->read.count);
        if (job->readers.empty()) job->next_stall_check = req->wait_started + std::chrono::seconds(1);
        req->waiting_for_ahead = job;
        job->readers.emplace_back(req);
        ++job->reader_epoch;
        bulk_.wake();
        return true;
    }

    uint32_t bulk_msize(uint32_t upstream_msize) const
    {
        // A secondary negotiates independently of the client/control link.
        auto payload = std::min<size_t>(server_.readahead(), kBulkReadAheadPayload);
        return std::min<size_t>(options_.max_frame_size,
                std::max<size_t>(upstream_msize, payload + kIoHeaderSize));
    }

    // Called under the connection mutex after a verified demand reply.
    void schedule_file_ahead(const Request& req)
    {
        if (req->cancelled || req->file->retired || closing_ || stopped_) return;
        const auto& reads = req->base->reads;
        const auto& cached = *req->cached;
        uint64_t position = reads.position();
        if (position > cached.stat.length) return;
        auto cap = server_.readahead();
        uint64_t window = std::min(cached.stat.length - position, readahead_window(position - reads.start, cap));
        uint64_t offset = std::max(req->verified_end, position);
        auto found = std::find_if(ahead_.begin(), ahead_.end(), [&](const auto& job) {
            return job->file == req->file;
        });
        if (found != ahead_.end() && !(*found)->same_file(cached)) {
            auto old = *found;
            retire_file_ahead(old);
            found = ahead_.end();
        }
        if (found == ahead_.end()) {
            if (offset >= position + window) return;
            auto new_job = std::make_shared<FileReadAhead>();
            new_job->file = req->file;
            new_job->cached = cached;
            new_job->msize = bulk_msize(req->upstream_msize);
            auto unit = req->file->read_unit.load();
            new_job->block_size = unit ? std::min(kBulkReadAheadPayload, unit) : kBulkReadAheadPayload;
            new_job->batch_size = new_job->block_size * options_.bulk.ahead_depth();
            found = ahead_.insert(ahead_.end(), std::move(new_job));
        }
        auto& job = **found;
        job.offset = std::max(job.offset, offset);
        job.position = position;
        job.window = window;
        if (!job.ready(cap)) return;
        auto remaining = position + window - job.offset;
        auto batches = (remaining + job.batch_size - 1) / job.batch_size;
        // A second reservation can fetch while the first is being verified.
        auto limit = options_.bulk.connections * options_.bulk.ahead_batches();
        auto needed = std::min<uint64_t>(limit, job.in_flight.size() + batches + ahead_.size() - 1);
        // Start idle data sockets alongside the first real read-ahead.
        // A preview, a local hit or a short file needs no extra opens.
        if (!req->base->bulk_prepared && options_.bulk.reuse && options_.bulk.connections > 1 &&
            req->file->attachment->checked_listings && req->file->read_unit &&
            position - reads.start > req->read.count) {
            auto possible = std::min<uint64_t>(cap, cached.stat.length - position);
            if (possible > job.batch_size) {
                job.prepare_slots = std::min<uint64_t>(options_.bulk.connections,
                    (possible + job.batch_size - 1) / job.batch_size);
                needed = std::min<uint64_t>(limit, needed + job.prepare_slots);
                req->base->bulk_prepared = true;
            }
        }
        while (ahead_workers_.size() < needed)
            ahead_workers_.emplace_back([this] { file_ahead_loop(); });
        ahead_ready_.notify_all();
    }

    std::optional<uint64_t> fetch_ahead_batch(FileReadAhead& job, uint64_t offset, uint64_t end)
    {
        auto gap = server_.cache().next_gap(job.cached, offset, end, true);
        if (!gap) return end;
        if (job.cancelled) return {};
        uint32_t count = gap->end - gap->offset;
        if (!server_.cache().write_queue_has_room(count)) return {};
        bool changed = false;
        Activity transfer("readahead", job.file->key.path, gap->offset, count);
        size_t accounted = 0, queued = 0;
        auto publish = [&](const std::vector<unsigned char>& bytes) {
            if (bytes.size() > accounted) {
                server_.add_readahead_read(bytes.size() - accounted);
                accounted = bytes.size();
            }
            if (bytes.size() <= queued) return true;
            if (!server_.cache().queue_write(job.file->key, job.cached, gap->offset + queued,
                                             bytes.data() + queued, bytes.size() - queued)) return false;
            queued = bytes.size();
            return true;
        };
        // Release a checked prefix when a reader needs it. Remaining read
        // tags can continue independently of the cache writer.
        p9proxy::ReadAheadProgress progress{job.reader_epoch, [&](const auto& bytes) {
            auto stop = gap->offset + bytes.size();
            {
                std::lock_guard<std::mutex> lock(mutex_);
                if (job.cancelled || std::none_of(job.readers.begin(), job.readers.end(), [&](auto& reader) {
                        auto req = reader.lock();
                        return req && gap->offset <= req->read.offset && req->read.offset < stop;
                    })) return;
            }
            try {
                if (publish(bytes)) {
                    std::lock_guard<std::mutex> lock(mutex_);
                    if (!job.cancelled) retry_ahead_readers(job, gap->offset, stop);
                }
            } catch (const std::exception& ex) {
                log_line(std::string("cache prefix skipped: ") + ex.what());
            }
        }};
        auto data = bulk_.read(job.file, job.cached.stat, job.msize, gap->offset, count,
                               job.cancelled, p9proxy::BulkRead::ReadAhead, changed, &progress);
        if (changed) {
            server_.expire_listings();
            server_.cache().modified(job.file->key, job.cached.generation);
        }
        if (job.cancelled || !data || data->empty() || !publish(*data)) return {};
        return gap->offset + data->size();
    }

    uint64_t next_ahead_end(const FileReadAhead& job, uint64_t cap) const
    {
        auto end = std::min(job.end(cap), job.offset + job.batch_size);
        for (const auto& other : ahead_) {
            if (other.get() == &job || !other->same_file(job.cached)) continue;
            auto next = other->in_flight.upper_bound(job.offset);
            if (next != other->in_flight.begin() && std::prev(next)->second > job.offset) return job.offset;
            if (next != other->in_flight.end()) end = std::min(end, next->first);
        }
        return end;
    }

    void file_ahead_loop()
    {
        for (;;) {
            std::unique_lock<std::mutex> lock(mutex_);
            uint64_t cap;
            auto selected = ahead_.end();
            ahead_ready_.wait(lock, [&] {
                cap = server_.readahead();
                if (closing_) return true;
                selected = std::find_if(ahead_.begin(), ahead_.end(), [&](const auto& job) {
                    if (job->ready(cap)) return next_ahead_end(*job, cap) > job->offset;
                    return job->prepare_slots || job->in_flight.empty();
                });
                return selected != ahead_.end();
            });
            if (closing_) return;
            auto job = *selected;
            ahead_.splice(ahead_.end(), ahead_, selected);
            if (!job->ready(cap)) {
                if (job->prepare_slots && !job->in_flight.empty()) {
                    auto index = --job->prepare_slots;
                    lock.unlock();
                    bulk_.prepare(index, job->file, job->cached.stat, job->msize);
                    continue;
                }
                // The runtime limit was lowered before the first reservation.
                retire_file_ahead(job);
                continue;
            }
            auto cursor = job->offset;
            auto end = next_ahead_end(*job, cap);
            job->offset = end;
            job->in_flight.emplace(cursor, end);
            while (cursor < end) {
                lock.unlock();
                std::optional<uint64_t> next;
                try {
                    next = fetch_ahead_batch(*job, cursor, end);
                } catch (const std::exception& ex) {
                    log_line(std::string("file read-ahead stopped: ") + ex.what());
                }
                lock.lock();
                job->in_flight.erase(cursor);
                if (job->cancelled) break;
                if (!next) {
                    retire_file_ahead(job);
                    break;
                }
                // A smaller iounit or a short reply can split a reservation.
                // Release waiters on the verified prefix immediately.
                cursor = *next;
                if (cursor < end) job->in_flight.emplace(cursor, end);
                if (job->in_flight.empty() && !job->ready(server_.readahead())) {
                    retire_file_ahead(job);
                } else {
                    retry_ahead_readers(*job);
                }
                ahead_ready_.notify_all();
            }
        }
    }

    // Disk hits have a separate queue so a seek to cached data can complete
    // even while every network worker is waiting on an upstream fill.
    Clock::time_point check_ahead_stalls()
    {
        auto deadline = Clock::time_point::max();
        if (options_.bulk.connections < 2) return deadline;
        auto now = Clock::now();
        for (auto& job : ahead_) {
            if (job->readers.empty()) continue;
            if (now >= job->next_stall_check) {
                job->next_stall_check = now + std::chrono::seconds(1);
                for (auto& reader : job->readers) {
                    auto req = reader.lock();
                    if (!req || now - req->wait_started < std::chrono::seconds(1)) continue;
                    if (bulk_.retry_stalled(job->file, req->read.offset)) {
                        server_.readahead_stall_retry();
                        break;
                    }
                }
            }
            deadline = std::min(deadline, job->next_stall_check);
        }
        return deadline;
    }

    void local_read_loop()
    {
        for (;;) {
            std::unique_lock<std::mutex> lock(mutex_);
            // Only arm a timer when an actual reader has joined a pending
            // range. Reuse the disk worker, leaving idle connections asleep.
            while (!closing_) {
                auto deadline = check_ahead_stalls();
                if (!local_reads_.empty()) break;
                if (deadline == Clock::time_point::max()) local_ready_.wait(lock);
                else local_ready_.wait_until(lock, deadline);
            }
            if (closing_) return;
            auto req = local_reads_.front();
            local_reads_.pop_front();
            // An earlier read may have filled the window while this tag was
            // queued. Recheck before issuing another overlapping pread.
            if (try_local_buffer(req) || try_queued_buffer(req)) continue;
            try {
                if (wait_for_file_ahead(req, true)) continue;
            } catch (const std::exception& ex) {
                cache_failed(ex);
            }
            const auto wanted = read_count(req);
            auto handle = req->base->local_file;
            uint64_t window = wanted;
            auto run = req->base->reads.including(req->read, req->tag, wanted);
            if (wanted && run > wanted)
                window = std::max(window, readahead_window(run, std::min<uint64_t>(kLocalReadWindow, server_.readahead())));
            lock.unlock();
            p9proxy::LocalRead local;
            try {
                Activity read("local read", req->file->key.path, req->read.offset, window);
                auto started = Clock::now();
                local = server_.cache().read(req->file->key, *req->cached, req->read.offset, wanted, window, handle);
                trace_wait("client", client_.get(), *req->client_tag, "cache-read", started, "slow", req->read.offset);
            } catch (const std::exception& ex) {
                cache_failed(ex);
            }
            lock.lock();
            if (!current(req) || req->cancelled || stopped_) continue;
            if (import_failed(req)) continue;
            if (local.valid && (!*local.valid || !server_.cache_enabled())) local = {};
            // A queued hit or a hole does not revoke the pinned disk ranges.
            if (req->base->local_file == handle && (local.handle || !local.same_generation))
                req->base->local_file = std::move(local.handle);
            if (local.data) {
                auto count = std::min<size_t>(wanted, local.data->size());
                if (local.data->size() > count && !req->file->retired) {
                    auto slot = std::find_if(local_windows_.begin(), local_windows_.end(), [&](const auto& window) {
                        return req->file == window.file.lock();
                    });
                    if (slot == local_windows_.end()) slot = std::prev(slot);
                    std::rotate(local_windows_.begin(), slot, std::next(slot));
                    local_windows_.front() = {req->file, local.valid, req->cached->generation, req->read.offset,
                                              local.verified_end, std::move(*local.data)};
                    finish_local_read(req, local_windows_.front().bytes.data(), wanted, local.verified_end);
                } else {
                    finish_local_read(req, local.data->data(), count, local.verified_end);
                }
            } else if (!local.same_generation) {
                req->base->read_hint.reset();
                if (fid(req->fid) == req->base && server_.cache_enabled()) {
                    try {
                        req->epoch = server_.cache().epoch();
                        validate_read(req);
                    } catch (const std::exception& ex) {
                        cache_failed(ex);
                        forward_read(req);
                    }
                } else forward_read(req);
            } else if (local.block_failed) {
                // The published candidate cannot supply this block. Avoid
                // checking it twice or fetching speculative bytes over it.
                req->block_failed = true;
                enqueue_bulk(req);
            } else if (local.writer_busy) {
                req->cache_writer_busy = true;
                enqueue_bulk(req);
            } else if (!wait_for_file_ahead(req)) {
                if (!ahead_.empty() && options_.bulk.depth == 1) cancel_file_ahead();
                enqueue_bulk(req);
            }
        }
    }

    std::optional<std::vector<unsigned char>> read_data(const Request& req)
    {
        const auto& file = *req->cached;
        if (!file.stat.length || !is_regular_flat_file(file.stat)) return {};
        const auto offset = req->read.offset;
        const bool fill = file.id || req->fill_from_listing;
        auto wanted = read_count(req);
        // If this snapshot expired due to an intervening mutation, only the
        // original fid can authoritatively answer an apparent EOF.
        if (!wanted) return {};
        if (file.id && !req->block_failed) {
            auto queued = server_.cache().read_queued(file, offset, wanted);
            if (queued.data && *queued.valid && server_.cache_enabled()) {
                server_.cache_hit();
                server_.add_cache_read(queued.data->size());
                req->verified_end = queued.verified_end;
                return std::move(queued.data);
            }
        }
        auto msize = fill ? bulk_msize(req->upstream_msize) : req->upstream_msize;
        bool can_fill = fill && !req->block_failed && !req->cache_writer_busy;
        if (can_fill && file.stat.qid.version && server_.cache_enabled()) {
            auto imported = scanner_.import_file(target_.get(), req->file, file, req->epoch,
                                                  msize, offset, wanted, req->cancelled);
            if (imported) {
                auto local = server_.cache().read(req->file->key, imported->file, offset, wanted, 0, imported->handle);
                if (local.data) {
                    server_.cache_hit();
                    server_.add_cache_read(local.data->size());
                    req->cached = imported->file;
                    req->verified_end = local.verified_end;
                    if (imported->handle) req->imported = std::make_unique<p9proxy::ImportRead>(std::move(*imported));
                    return std::move(local.data);
                }
                if (!local.same_generation) return {};
            }
            if (req->cancelled) return {};
        }
        uint32_t count = wanted;
        if (can_fill) {
            // The client reply fits its control fid. Extra bytes for the cache
            // travel on a separately opened bulk fid with its own limits.
            uint32_t limit = std::min<uint64_t>(msize - 11, file.stat.length - offset);
            std::lock_guard<std::mutex> lock(mutex_);
            auto sequential = req->base->reads.including(req->read, req->tag, wanted);
            count += std::min<uint64_t>(limit - wanted, readahead_window(sequential, server_.readahead()));
        }
        if (file.id && can_fill) {
            // A queued seek can become a hit while another fill completes.
            auto gap = server_.cache().next_gap(file, offset, offset + count);
            if (gap && gap->offset == offset) {
                count = gap->end - offset;
            } else {
                auto local = server_.cache().read(req->file->key, file, offset, wanted);
                if (local.data) {
                    server_.cache_hit();
                    server_.add_cache_read(local.data->size());
                    req->verified_end = local.verified_end;
                    return std::move(local.data);
                }
                if (!local.same_generation) return {};
                if (local.block_failed || local.writer_busy) {
                    can_fill = false;
                    count = wanted;
                }
            }
        }
        if (server_.cache_enabled()) server_.cache_miss();
        bool changed = false;
        auto kind = fill ? p9proxy::BulkRead::Fill : p9proxy::BulkRead::Direct;
        Activity transfer("download", req->file->key.path, offset, count);
        auto data = bulk_.read(req->file, file.stat, msize, offset, count, req->cancelled, kind, changed);
        if (changed && server_.cache_enabled() && !req->cancelled) {
            server_.expire_listings();
            try {
                auto key = req->file->key;
                key.qid = file.stat.qid;
                server_.cache().modified(key, file.generation);
            } catch (const std::exception& ex) {
                cache_failed(ex);
            }
        }
        if (!data) return {};
        server_.add_server_read(data->size());
        if (!req->cancelled && can_fill) {
            try {
                // A listing can start a fill. Only the matching post-read stat
                // on the open bulk fid may establish its disk-cache generation.
                auto indexed = req->fill_from_listing ? validate(req->file->key, file.stat, req->epoch, true)
                                                      : req->cached;
                if (indexed && server_.cache().queue_write(req->file->key, *indexed, offset,
                                                          data->data(), data->size())) {
                    req->cached = *indexed;
                    req->verified_end = offset + data->size();
                }
            } catch (const std::exception& ex) {
                log_line(std::string("cache fill skipped: ") + ex.what());
            }
        }
        data->resize(std::min<size_t>(wanted, data->size()));
        return data;
    }

    UniqueFd client_, target_;
    SocketWatch client_watch_{client_.get()}, target_watch_{target_.get()};
    Options options_;
    p9proxy::ProxyServer& server_;
    p9proxy::MetadataScanner& scanner_;
    std::string peer_, origin_;
    p9proxy::BulkPool bulk_;
    Output to_client_, to_target_;
    std::atomic<bool> stopped_{false};
    std::mutex mutex_;
    std::condition_variable cache_ready_, stats_drained_;
    size_t pending_stats_ = 0;
    std::deque<Request> cache_work_;
    std::thread cache_worker_;
    std::condition_variable open_ready_;
    std::deque<Request> directory_opens_;
    std::vector<std::thread> open_workers_;
    size_t active_opens_ = 0;
    size_t deferred_bytes_ = 0, deferred_count_ = 0;
    std::condition_variable ready_;
    std::condition_variable local_ready_;
    std::deque<Request> local_reads_;
    std::array<LocalWindow, 4> local_windows_;
    std::thread local_worker_;
    std::condition_variable ahead_ready_;
    std::list<std::shared_ptr<FileReadAhead>> ahead_;
    std::vector<std::thread> ahead_workers_;
    bool closing_ = false, plain_ = false;
    uint32_t msize_ = 0, upstream_msize_ = 0;
    std::map<uint32_t, std::shared_ptr<FidInfo>> fids_;
    std::vector<std::weak_ptr<DirectoryStream>> directory_slots_;
    std::array<std::weak_ptr<DirectoryStream>, kListingPageLimit> image_slots_;
    std::map<uint32_t, std::shared_ptr<FidInfo>> metadata_backlog_;
    std::vector<unsigned char> metadata_writes_;
    std::deque<Listing> listings_;
    std::deque<DirectorySnapshot> snapshots_;
    std::deque<std::shared_ptr<const FidStat>> saved_stats_;
    std::map<WalkKey, WalkProof> walks_;
    std::deque<WalkKey> walk_order_;
    std::set<uint32_t> auth_fids_;
    std::deque<WalkCandidate> walk_ahead_;
    std::map<uint32_t, Request> probes_;
    uint32_t next_probe_fid_ = UINT32_MAX - 1;
    uint64_t next_scan_ = 0;
    size_t listing_bytes_ = 0;
    std::map<uint16_t, Request> pending_;
    std::map<uint16_t, Request> clients_;
    std::map<uint16_t, unsigned> flush_pins_;
    uint16_t next_private_tag_ = kNoTag - 1;
    std::deque<Request> queue_;
    std::deque<std::shared_ptr<const p9proxy::OpenFile>> retired_files_;
    std::vector<std::thread> workers_;
    size_t active_workers_ = 0;
};

Options parse_args(int argc, char** argv)
{
    Options options;
    std::vector<std::string> roots;
    bool explicit_connections = false;
    int opt = 0;
    int option_index = 0;
    static option long_options[] = {
        {"help", no_argument, nullptr, 'h'},
        {"monitor", no_argument, nullptr, 'm'},
        {"root", required_argument, nullptr, 1000},
        {"readahead", required_argument, nullptr, 1001},
        {"stat-expiry", required_argument, nullptr, 1002},
        {"standalone", no_argument, nullptr, 1003},
        {"data-connections", required_argument, nullptr, 1004},
        {"pipeline-depth", required_argument, nullptr, 1005},
        {"no-reuse-connections", no_argument, nullptr, 1006},
        {"reuse-connections", no_argument, nullptr, 1007},
        {"metadata-readahead", required_argument, nullptr, 1008},
        {"metadata-depth", required_argument, nullptr, 1009},
        {"no-lookup-cache", no_argument, nullptr, 1010},
        {"no-directory-open-cache", no_argument, nullptr, 1011},
        {"unix", required_argument, nullptr, 1012},
        {"atime", no_argument, nullptr, 1013},
        {"db", required_argument, nullptr, 1014},
        {"export", required_argument, nullptr, 1015},
        {nullptr, 0, nullptr, 0},
    };

    while ((opt = getopt_long(argc,
                              argv,
                              "hmp:vr:",
                              long_options,
                              &option_index)) != -1) {
        switch (opt) {
        case 'h':
            usage(argv[0], 0);
            break;
        case 'p':
            options.listen_port = optarg;
            if (!parse_listen_port(options.listen_port)) {
                std::cerr << "invalid listen port: " << options.listen_port
                          << '\n';
                std::exit(1);
            }
            break;
        case 'm':
            options.monitor = true;
            break;
        case 'v':
            options.verbose = true;
            break;
        case 'r':
        case 1001:
            if (!parse_size_arg(optarg, options.readahead)) {
                std::cerr << "invalid readahead size: " << optarg << '\n';
                std::exit(1);
            }
            break;
        case 1000:
            roots.emplace_back(optarg);
            break;
        case 1015:
            options.exports.emplace_back(optarg);
            break;
        case 1002:
            if (!parse_duration_arg(optarg, options.stat_expiry)) {
                std::cerr << "invalid stat expiry: " << optarg << '\n';
                std::exit(1);
            }
            break;
        case 1004:
        case 1005:
        case 1009: {
            std::string value(optarg);
            if (!parse_listen_port(value) || value.find_first_not_of("0123456789") != std::string::npos)
                usage(argv[0], 1);
            unsigned n = std::stoul(value);
            if ((!n && opt != 1004) || n > 64) usage(argv[0], 1);
            if (opt == 1004) {
                options.bulk.connections = n;
                explicit_connections = true;
            } else if (opt == 1005) options.bulk.depth = n;
            else options.metadata_depth = n;
            break;
        }
        case 1006:
        case 1007:
            options.bulk.reuse = opt == 1007;
            break;
        case 1003:
            options.standalone = true;
            break;
        case 1008:
            if (!parse_size_arg(optarg, options.metadata_readahead)) usage(argv[0], 1);
            break;
        case 1010:
            options.lookup_cache = false;
            break;
        case 1011:
            options.cache_directory_opens = false;
            break;
        case 1012:
            options.unix_socket = optarg;
            if (options.unix_socket.empty()) usage(argv[0], 1);
            break;
        case 1014:
            options.database = optarg;
            break;
        case 1013:
            options.track_atime = true;
            break;
        default:
            usage(argv[0], 1);
        }
    }

    if (options.listen_port.empty() == options.unix_socket.empty()) {
        usage(argv[0], 1);
    }

    if (optind < argc) {
        if (options.standalone) {
            std::cerr << "--standalone does not use a target endpoint\n";
            std::exit(1);
        }
        try {
            options.target = parse_endpoint(argv[optind]);
        } catch (const std::exception& ex) {
            std::cerr << "invalid target: " << ex.what() << '\n';
            std::exit(1);
        }
        ++optind;
    }

    if (optind != argc) {
        usage(argv[0], 1);
    }

    if (options.standalone) {
        for (const auto& root : roots) options.exports.push_back("/:" + root);
        if (options.exports.empty()) {
            std::cerr << "--standalone requires --root <path> or --export <name>:<path>\n";
            std::exit(1);
        }
    } else if (!options.exports.empty()) {
        std::cerr << "--export requires --standalone\n";
        std::exit(1);
    } else if (!roots.empty()) {
        options.cache_root = std::move(roots.back());
    }

    // A previously valid --pipeline-depth alone must still fit the tag budget.
    if (!explicit_connections)
        options.bulk.connections = std::min(options.bulk.connections, 64u / options.bulk.depth);
    if (options.bulk.connections * options.bulk.depth > 64) {
        std::cerr << "data connections times pipeline depth must be at most 64\n";
        std::exit(1);
    }
    if (options.metadata_readahead > (64 * 1024 * 1024) / options.metadata_depth) {
        std::cerr << "metadata windows exceed 64 MiB per client\n";
        std::exit(1);
    }
    options.split_reads = !options.standalone && options.bulk.connections != 0;
    return options;
}

void command_loop(p9proxy::ProxyServer& server)
{
    using namespace p9proxy::console;
    bool quit = run(server.cache(), [&](const std::string& line) {
        std::istringstream input(line);
        std::string command;
        input >> command;
        if (command.empty()) return;

        if (command == "quit") {
            std::string extra;
            if (input >> extra) log_line("usage: quit");
            else request_quit();
        } else if (command == "stats" || command == "stat") {
            std::string path;
            if (std::getline(input >> std::ws, path))
                server.cache().print_coverage(std::cout, path_argument(path));
            else server.print_stats(std::cout);
            std::cout.flush();
        } else if (command == "list") {
            std::string what, extra;
            if (input >> what && what == "active" && !(input >> extra))
                std::cout << active() << std::flush;
            else log_line("usage: list active");
        } else if (command == "monitor") {
            std::string mode, extra;
            input >> mode;
            if (input >> extra) log_line("usage: monitor [on|off]");
            else monitor(mode);
        } else if (command == "rebind") {
            int64_t tree;
            std::string digest, path;
            if (!(input >> tree >> digest) || tree <= 0 || !std::getline(input, path) ||
                (path = path_argument(path)).empty()) {
                log_line("usage: rebind <tree-number> <source-sha256> <relative-path>");
                return;
            }
            try {
                server.cache().rebind(tree, path, digest);
                log_line("rebound " + path);
            } catch (const std::exception& ex) { log_line(std::string("rebind failed: ") + ex.what()); }
        } else if (command == "set") {
            std::string variable;
            std::string value;
            input >> variable >> value;
            if (variable == "readahead" || variable == "read-ahead") {
                std::size_t parsed = 0;
                if (!parse_size_arg(value, parsed)) {
                    log_line("usage: set readahead <size>");
                    return;
                }
                server.set_readahead(parsed);
                log_line("readahead set to " + std::to_string(parsed));
            } else if (variable == "stat-expiry" ||
                       variable == "stat_expiry") {
                uint64_t parsed = 0;
                if (!parse_duration_arg(value, parsed)) {
                    log_line("usage: set stat-expiry <duration>");
                    return;
                }
                server.set_stat_expiry(parsed);
                log_line("stat-expiry set to " + std::to_string(parsed));
            } else {
                log_line("unknown variable: " + variable);
            }
        } else if (command == "invalidate") {
            std::string raw, error;
            std::getline(input >> std::ws, raw);
            auto path = path_argument(raw);
            if (path.empty()) {
                log_line("usage: invalidate all|<path>");
                return;
            }
            // Only the unquoted keyword clears the entire index. A file
            // called "all" can be named as ./all or "all".
            bool ok = raw == "all" ? server.invalidate_all(error) : server.invalidate_path(path, error);
            log_line(ok ? "invalidated " + raw : "invalidate failed: " + error);
        } else if (command == "help") {
            log_line("commands: stats [path], list active, monitor [on|off], rebind <tree-number> <source-sha256> <path>, "
                     "set readahead <size>, set stat-expiry <duration>, invalidate all|<path>, quit");
        } else {
            log_line("unknown command: " + command);
        }
    });
    if (quit) SocketWatch::stop_all();
}

void handle_connection(UniqueFd client,
                       Endpoint target_endpoint,
                       Options options,
                       p9proxy::ProxyServer& server,
                       p9proxy::MetadataScanner& scanner,
                       std::shared_ptr<p9proxy::LocalFilesystemServer> local_server,
                       std::string peer)
{
    try {
        if (options.standalone) {
            if (!local_server) {
                throw std::runtime_error("standalone server is not configured");
            }
            local_server->serve_connection(client.release(),
                                           options.max_frame_size,
                                           server,
                                           options.verbose,
                                           peer);
            return;
        }

        UniqueFd target = connect_target(target_endpoint);
        ProxyConnection connection(std::move(client),
                                   std::move(target),
                                   std::move(options),
                                   server, scanner,
                                   peer);
        connection.run();
    } catch (const std::exception& ex) {
        log_line("connection from " + peer + " failed: " + ex.what());
    }
}

} // namespace

int main(int argc, char** argv)
{
    std::signal(SIGPIPE, SIG_IGN);
    std::setlocale(LC_CTYPE, "");
    // Worker diagnostics must not flush a monitor stream stalled on stdout.
    std::cerr.tie(nullptr);

    Options options = parse_args(argc, argv);

    try {
        if (options.database != "sqlite" && (!options.split_reads || options.cache_root.empty()))
            throw std::invalid_argument("server databases require --root and caching proxy mode");
        auto database = p9proxy::db::settings(options.database);
        std::shared_ptr<p9proxy::LocalFilesystemServer> local_server;
        if (options.standalone) {
            local_server = std::make_shared<p9proxy::LocalFilesystemServer>(options.exports);
            options.exports.clear();
        }

        p9proxy::ProxyServer server(options.split_reads ? options.cache_root : std::string(),
                                    options.readahead,
                                    options.stat_expiry, options.split_reads, options.track_atime, std::move(database));
        p9proxy::MetadataScanner scanner(server, options.metadata_depth, options.bulk.reuse);
        const bool unix_listener = !options.unix_socket.empty();
        UnixSocketPath socket_path;
        UniqueFd listener = unix_listener ? socket_path.listen_at(options.unix_socket)
                                          : create_listener(options.listen_port);
        SocketWatch listener_watch(listener.get());
        // Async futures join any remaining sessions before scanner and cache
        // destruction. Reap completed ones as new clients arrive.
        std::vector<std::future<void>> sessions;

        std::ostringstream banner;
        banner << "listening on " << (unix_listener ? "unix:" + options.unix_socket
                                                   : local_socket_name(listener.get()));
        if (options.standalone) {
            banner << " standalone " << local_server->description();
        } else {
            banner << " -> " << format_endpoint(options.target);
        }
        if (!options.standalone && server.cache_enabled()) {
            banner << " cache-root=" << options.cache_root << " db=" << server.cache().backend_name()
                   << " readahead=" << server.readahead()
                   << " stat-expiry=" << server.stat_expiry();
        }
        if (options.split_reads)
            banner << " data-connections=" << options.bulk.connections
                   << " pipeline-depth=" << options.bulk.depth
                   << " metadata-readahead=" << options.metadata_readahead
                   << " metadata-depth=" << options.metadata_depth
                   << " reuse=" << (options.bulk.reuse ? "on" : "off");
        log_line(banner.str());
        if (options.monitor) p9proxy::console::monitor("on");
        std::thread(command_loop, std::ref(server)).detach();

        for (;;) {
            if (unix_listener) {
                // FreeBSD can leave a listening Unix socket open after
                // shutdown. Check the quit state even with no clients.
                if (SocketWatch::stopping()) break;
                pollfd ready{listener.get(), POLLIN, 0};
                int result = poll(&ready, 1, 200);
                if (result == 0 || (result < 0 && errno == EINTR)) continue;
                if (result < 0) throw std::system_error(errno, std::generic_category(), "poll listener");
            }
            sockaddr_storage peer_addr {};
            socklen_t peer_len = sizeof(peer_addr);
            int client_fd = accept4(listener.get(), reinterpret_cast<sockaddr*>(&peer_addr), &peer_len, SOCK_CLOEXEC);
            if (client_fd == -1) {
                if (SocketWatch::stopping()) break;
                if (errno == EINTR || (unix_listener && (errno == EAGAIN || errno == EWOULDBLOCK))) {
                    continue;
                }
                throw std::runtime_error(std::string("accept: ") +
                                         std::strerror(errno));
            }

            std::string peer = unix_listener ? "unix:" + options.unix_socket
                : sockaddr_name(reinterpret_cast<sockaddr*>(&peer_addr), peer_len);
            UniqueFd client(client_fd);
            if (!unix_listener) set_tcp_nodelay(client_fd);
            sessions.erase(std::remove_if(sessions.begin(), sessions.end(), [](auto& task) {
                return task.wait_for(std::chrono::seconds(0)) == std::future_status::ready;
            }), sessions.end());
            sessions.emplace_back(std::async(std::launch::async, handle_connection,
                        std::move(client),
                        options.target,
                        options,
                        std::ref(server),
                        std::ref(scanner),
                        local_server,
                        peer));
        }
        return 0;
    } catch (const std::exception& ex) {
        log_line(std::string("fatal: ") + ex.what());
        return 1;
    }
}
