#include "localfs.h"
#include "console.h"
#include "dirstamp.h"
#include "fd.h"

#include "p9.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <climits>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fcntl.h>
#if defined(__FreeBSD__)
#include <sys/user.h>
#elif defined(__linux__) && __has_include(<linux/openat2.h>)
#include <linux/openat2.h>
#include <sys/syscall.h>
#endif
#include <map>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <sys/stat.h>
#include <sys/types.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace p9proxy {
namespace {

namespace fs = std::filesystem;

constexpr uint32_t kNoFid = 0xffffffffU;
constexpr size_t kDirectoryWorkers = 8;
// Linux v9fs maps this exact 9P2000 error string to EROFS.
constexpr char kReadOnlyError[] = "Read-only file system";
using Clock = std::chrono::steady_clock;

bool valid_path_component(const std::string& name)
{
    return !name.empty() && name != "." && name != ".." &&
           name.find('/') == std::string::npos &&
           name.find('\0') == std::string::npos;
}

bool is_read_only_open(uint8_t mode)
{
    uint8_t access = mode & 0x3;
    return !(mode & (0x10 | 0x40)) && (access == 0 || access == 3);
}

bool path_is_under_root(const fs::path& root, const fs::path& path)
{
    auto root_it = root.begin();
    auto path_it = path.begin();
    for (; root_it != root.end(); ++root_it, ++path_it) {
        if (path_it == path.end() || *root_it != *path_it) {
            return false;
        }
    }
    return true;
}

std::string syscall_error(const std::string& operation)
{
    return operation + ": " + std::strerror(errno);
}

struct stat stat_fd(int fd)
{
    struct stat st {};
    if (fstat(fd, &st) < 0) throw std::runtime_error(syscall_error("fstat"));
    return st;
}

UniqueFd duplicate(int fd)
{
    UniqueFd copy(fcntl(fd, F_DUPFD_CLOEXEC, 0));
    if (copy.get() < 0) throw std::runtime_error(syscall_error("duplicate standalone descriptor"));
    return copy;
}

struct Export {
    UniqueFd fd;
    uint64_t qid_mask = 0;
};

struct ExportTable {
    Export base;
    std::map<std::string, Export> named;
    uint64_t root_mask = 0;
};

// The client root has no selected export. It can have a backing directory
// (--root) or consist entirely of the configured names.
struct LocalObject {
    const Export* tree = nullptr;
    UniqueFd fd;

    LocalObject clone() const
    {
        return {tree, fd.get() < 0 ? UniqueFd{} : duplicate(fd.get())};
    }

    struct stat attributes() const
    {
        if (fd.get() >= 0) return stat_fd(fd.get());
        struct stat st {};
        st.st_mode = S_IFDIR | 0555;
        return st;
    }
};

uint64_t qid_path_from_stat(const struct stat& st)
{
    uint64_t dev = static_cast<uint64_t>(st.st_dev);
    uint64_t ino = static_cast<uint64_t>(st.st_ino);
    return ino ^ (dev + 0x9e3779b97f4a7c15ULL + (ino << 6) + (ino >> 2));
}

p9::Qid qid_from_stat(const struct stat& st, uint64_t mask)
{
    p9::Qid qid;
    qid.type = S_ISDIR(st.st_mode) ? p9::QTDIR : 0;
    // 9P mtime is in whole seconds. Preserve subsecond changes in qid.vers.
    uint32_t version = uint32_t(st.st_mtim.tv_sec);
    for (auto part : {st.st_mtim.tv_nsec, st.st_ctim.tv_sec, st.st_ctim.tv_nsec})
        version = (version * 16777619U) ^ uint32_t(part);
    qid.version = version ? version : 1;
    qid.path = qid_path_from_stat(st) ^ mask;
    return qid;
}

uint32_t mode_from_stat(const struct stat& st)
{
    uint32_t mode = static_cast<uint32_t>(st.st_mode & 0777);
    if (S_ISDIR(st.st_mode)) {
        mode |= p9::DMDIR;
    }
    return mode;
}

struct DirectoryData {
    std::vector<unsigned char> bytes;
    std::vector<std::size_t> entry_ends;
};

struct DirectoryRead {
    uint16_t tag;
    p9::ReadRequest request;
    Clock::time_point started;
};

struct OpenDirectory {
    OpenDirectory(LocalObject source, std::string name)
        : object(std::move(source)), path(std::move(name)) {}
    LocalObject object;
    std::string path;
    std::optional<DirectoryData> data;
    std::deque<DirectoryRead> waiting;
    bool loading = false;
    std::atomic<bool> retired{false};
};

struct FidState {
    std::vector<std::string> parts;
    LocalObject object;
    bool opened = false;
    UniqueFd fd;
    std::optional<std::string> stamp_path;
    p9::Qid stamp_qid{};
    std::string revision;
    std::vector<unsigned char> stamp;
    std::shared_ptr<OpenDirectory> directory;
};

class LocalConnection {
public:
    LocalConnection(int client_fd,
                    const ExportTable& exports,
                    std::size_t max_frame_size,
                    ProxyServer& server,
                    bool verbose,
                    std::string peer)
        : client_(client_fd),
          exports_(exports),
          max_frame_size_(max_frame_size),
          negotiated_msize_(max_frame_size),
          server_(server),
          verbose_(verbose),
          peer_(std::move(peer))
    {
    }

    ~LocalConnection()
    {
        shutdown(client_.get(), SHUT_RDWR);
        {
            std::lock_guard<std::mutex> lock(reply_mutex_);
            stopping_ = true;
            reset_directories();
        }
        directory_ready_.notify_all();
        for (auto& worker : directory_workers_) worker.join();
    }

    void run()
    {
        if (verbose_) {
            log("accepted standalone " + peer_);
        }

        for (;;) {
            p9::Frame frame;
            std::string error;
            p9::ReadStatus status =
                p9::read_frame(client_.get(), max_frame_size_, frame, error);
            if (status == p9::ReadStatus::Eof) {
                break;
            }
            if (status == p9::ReadStatus::Error) {
                log("standalone client read error: " + error);
                break;
            }

            if (verbose_) {
                log_frame("client->local", frame);
            }

            console::trace("client", client_.get(), frame);
            console::Activity activity;
            auto started = Clock::now();
            auto response = handle_frame(frame, activity);
            if (!response) continue;
            console::trace_wait("standalone", client_.get(), frame.tag, p9::type_name(frame.type), started);
            std::lock_guard<std::mutex> lock(reply_mutex_);
            if (!send_reply(*response)) break;
        }

        if (verbose_) {
            log("closed standalone " + peer_);
        }
    }

private:
    void log(const std::string& message)
    {
        console::log_line(message);
    }

    void log_frame(const std::string& direction, const p9::Frame& frame)
    {
        std::ostringstream message;
        message << direction << ' ' << p9::type_name(frame.type) << '('
                << static_cast<int>(frame.type) << ") tag=" << frame.tag
                << " size=" << frame.bytes.size();
        log(message.str());
    }

    bool send_reply(const p9::Frame& frame)
    {
        if (verbose_) log_frame("local->client", frame);
        auto sending = Clock::now();
        if (!p9::write_all(client_.get(), frame.bytes.data(), frame.bytes.size())) {
            log("standalone client write error: " + std::string(std::strerror(errno)));
            shutdown(client_.get(), SHUT_RDWR);
            return false;
        }
        console::trace_wait("standalone", client_.get(), frame.tag, "send", sending);
        return true;
    }

    std::optional<p9::Frame> handle_frame(const p9::Frame& frame, console::Activity& activity)
    {
        try {
            switch (frame.type) {
            case p9::Tversion:
                return handle_version(frame);
            case p9::Tauth:
                return p9::make_rerror(frame.tag, "authentication not required");
            case p9::Tattach:
                return handle_attach(frame);
            case p9::Twalk:
                return handle_walk(frame);
            case p9::Topen:
                return handle_open(frame);
            case p9::Tread:
                return handle_read(frame, activity);
            case p9::Tclunk:
                return handle_clunk(frame);
            case p9::Tstat:
                return handle_stat(frame);
            case p9::Tflush:
                return handle_flush(frame);
            case p9::Tcreate:
            case p9::Twrite:
            case p9::Tremove:
            case p9::Twstat:
                return p9::make_rerror(frame.tag, kReadOnlyError);
            default:
                return p9::make_rerror(frame.tag, "unsupported 9P request");
            }
        } catch (const std::exception& ex) {
            return p9::make_rerror(frame.tag, ex.what());
        }
    }

    p9::Frame handle_version(const p9::Frame& frame)
    {
        p9::VersionRequest request = p9::parse_tversion(frame);
        negotiated_msize_ =
            std::min<std::size_t>(max_frame_size_, request.msize);
        {
            std::lock_guard<std::mutex> lock(reply_mutex_);
            reset_directories();
        }
        fids_.clear();

        std::string version =
            request.version == "9P2000" ? request.version : "unknown";
        return p9::make_rversion(frame.tag,
                                 static_cast<uint32_t>(negotiated_msize_),
                                 version);
    }

    p9::Frame handle_attach(const p9::Frame& frame)
    {
        p9::AttachRequest request = p9::parse_tattach(frame);
        if (request.afid != kNoFid) {
            return p9::make_rerror(frame.tag, "authentication not supported");
        }
        if (fids_.count(request.fid) != 0) {
            return p9::make_rerror(frame.tag, "fid already in use");
        }

        FidState fid;
        fid.stamp_path = stamp_path(request.aname, fid.stamp_qid, fid.revision);
        if (fid.stamp_path) {
            for (const auto& part : fs::path(*fid.stamp_path))
                if (!valid_path_component(part.string())) throw std::runtime_error("invalid directory stamp path");
            auto response = p9::make_rattach(frame.tag, fid.stamp_qid);
            fids_[request.fid] = std::move(fid);
            return response;
        }
        fid.object = root();
        auto qid = object_qid(fid.object);
        fids_[request.fid] = std::move(fid);

        return p9::make_rattach(frame.tag, qid);
    }

    p9::Frame handle_walk(const p9::Frame& frame)
    {
        p9::WalkRequest request = p9::parse_twalk(frame);
        auto base = fids_.find(request.fid);
        if (base == fids_.end()) {
            return p9::make_rerror(frame.tag, "unknown fid");
        }
        if (request.newfid != request.fid &&
            fids_.count(request.newfid) != 0) {
            return p9::make_rerror(frame.tag, "newfid already in use");
        }

        FidState next;
        next.parts = base->second.parts;
        if (base->second.opened) return p9::make_rerror(frame.tag, "fid already open");
        if (base->second.stamp_path) {
            if (!request.names.empty()) return p9::make_rerror(frame.tag, "not a directory");
            next.stamp_path = base->second.stamp_path;
            next.stamp_qid = base->second.stamp_qid;
            next.revision = base->second.revision;
            fids_[request.newfid] = std::move(next);
            return p9::make_rwalk(frame.tag, {});
        }
        next.object = base->second.object.clone();

        std::vector<p9::Qid> qids;
        bool complete = true;
        for (const std::string& name : request.names) {
            try {
                if (name == "..") {
                    if (!next.parts.empty()) {
                        if (!S_ISDIR(next.object.attributes().st_mode)) {
                            complete = false;
                            break;
                        }
                        next.parts.pop_back();
                        // At either side of a mount boundary use the client
                        // parent, even if the child was a directory symlink.
                        if (next.parts.empty()) next.object = root();
                        else if (next.parts.size() == 1 && next.object.tree != &exports_.base)
                            next.object = resolve(next.parts.front());
                        else next.object = lookup(next.object, "..");
                    }
                } else if (name != ".") {
                    if (!valid_path_component(name)) {
                        complete = false;
                        break;
                    }
                    next.object = lookup(next.object, name);
                    next.parts.push_back(name);
                }
                qids.push_back(object_qid(next.object));
            } catch (const std::exception&) {
                complete = false;
                break;
            }
        }

        if (!complete && qids.empty()) {
            return p9::make_rerror(frame.tag, "walk failed");
        }
        if (complete) {
            fids_[request.newfid] = std::move(next);
        }
        return p9::make_rwalk(frame.tag, qids);
    }

    p9::Frame handle_open(const p9::Frame& frame)
    {
        uint32_t fid = 0;
        uint8_t mode = p9::parse_topen_mode(frame, fid);
        auto found = fids_.find(fid);
        if (found == fids_.end()) {
            return p9::make_rerror(frame.tag, "unknown fid");
        }
        if (found->second.opened) {
            return p9::make_rerror(frame.tag, "fid already open");
        }
        if (!is_read_only_open(mode)) {
            return p9::make_rerror(frame.tag, kReadOnlyError);
        }

        if (found->second.stamp_path) {
            auto& state = found->second;
            if (p9::same_qid(state.stamp_qid, block_stamp)) {
                auto source = resolve(*state.stamp_path);
                check_revision(state, source);
                source.fd = open_pinned(source.fd.get(), O_RDONLY);
                if (source.fd.get() < 0) throw std::runtime_error(syscall_error("open checksum source"));
                state.object = std::move(source);
            }
            found->second.opened = true;
            return p9::make_ropen(frame.tag, found->second.stamp_qid, iounit());
        }
        auto& object = found->second.object;
        struct stat st = object.attributes();
        if (S_ISDIR(st.st_mode)) {
            LocalObject dir{object.tree, {}};
            if (object.fd.get() >= 0) {
                dir.fd = open_pinned(object.fd.get(), O_RDONLY | O_DIRECTORY);
                if (dir.fd.get() < 0) throw std::runtime_error(syscall_error("open directory"));
            }
            found->second.directory = std::make_shared<OpenDirectory>(std::move(dir), path_for(found->second));
        } else if (S_ISREG(st.st_mode)) {
            auto fd = open_pinned(object.fd.get(), O_RDONLY);
            if (fd.get() < 0) {
                return p9::make_rerror(frame.tag, syscall_error("open"));
            }
            found->second.fd = std::move(fd);
        } else {
            return p9::make_rerror(frame.tag, "unsupported file type");
        }

        found->second.opened = true;
        return p9::make_ropen(frame.tag, qid_for(st, object.tree), iounit());
    }

    std::optional<p9::Frame> handle_read(const p9::Frame& frame, console::Activity& activity)
    {
        p9::ReadRequest request = p9::parse_tread(frame);
        auto found = fids_.find(request.fid);
        if (found == fids_.end()) {
            return p9::make_rerror(frame.tag, "unknown fid");
        }
        if (!found->second.opened) {
            return p9::make_rerror(frame.tag, "fid is not open");
        }

        auto& state = found->second;
        if (state.directory) return directory_read(frame.tag, request, state.directory);

        std::vector<unsigned char> data;
        if (state.stamp_path) {
            bool hashes = p9::same_qid(state.stamp_qid, block_stamp);
            activity.start(hashes ? "hash" : "directory check", *state.stamp_path);
            data = hashes ? read_hashes(state, request) : read_stamp(state, request);
        } else {
            activity.start("serve", path_for(state), request.offset, request.count);
            data = read_file(state, request.offset, request.count);
        }

        server_.add_client_read(data.size());
        return p9::make_rread(frame.tag, data);
    }

    static std::string path_for(const FidState& state)
    {
        std::string path;
        for (const auto& part : state.parts) {
            if (!path.empty()) path += '/';
            path += part;
        }
        return path;
    }

    p9::Frame directory_reply(const DirectoryRead& read, const DirectoryData& data)
    {
        auto bytes = read_directory(data, read.request.offset, read.request.count);
        server_.add_client_read(bytes.size());
        return p9::make_rread(read.tag, bytes);
    }

    std::optional<p9::Frame> directory_read(uint16_t tag, p9::ReadRequest request,
                                             const std::shared_ptr<OpenDirectory>& dir)
    {
        request.count = std::min<size_t>(request.count, max_read_payload());
        if (!request.count) return p9::make_rread(tag, {});
        DirectoryRead read{tag, request, Clock::now()};
        std::lock_guard<std::mutex> lock(reply_mutex_);
        if (dir->data) return directory_reply(read, *dir->data);
        if (!dir->loading) {
            if (directory_workers_.size() < kDirectoryWorkers &&
                directory_workers_.size() <= active_scans_ + directory_queue_.size())
                directory_workers_.emplace_back([this] { scan_directories(); });
            directory_queue_.push_back(dir);
            dir->loading = true;
            directory_ready_.notify_one();
        }
        dir->waiting.push_back(read);
        return {};
    }

    void scan_directories()
    {
        try {
            for (;;) {
                std::unique_lock<std::mutex> lock(reply_mutex_);
                directory_ready_.wait(lock, [&] { return stopping_ || !directory_queue_.empty(); });
                if (stopping_) return;
                auto dir = std::move(directory_queue_.front());
                directory_queue_.pop_front();
                if (dir->retired) continue;
                ++active_scans_;
                lock.unlock();

                std::optional<DirectoryData> data(std::in_place);
                std::string error;
                {
                    console::Activity scan("directory", dir->path);
                    try {
                        visit_directory(dir->object, [&](const auto& wire) {
                            if (dir->retired) throw std::runtime_error("directory fid retired");
                            data->bytes.insert(data->bytes.end(), wire.begin(), wire.end());
                            data->entry_ends.push_back(data->bytes.size());
                        });
                    } catch (const std::exception& ex) {
                        data.reset();
                        error = ex.what();
                    }
                }

                lock.lock();
                --active_scans_;
                dir->loading = false;
                if (stopping_ || dir->retired) continue;
                dir->data = std::move(data);
                // Finish and flush share the reply lock. A flushed tag cannot
                // receive a late reply, even if a later request reuses it.
                for (const auto& read : dir->waiting) {
                    console::trace_wait("standalone", client_.get(), read.tag, "Tread", read.started);
                    auto reply = dir->data ? directory_reply(read, *dir->data)
                                           : p9::make_rerror(read.tag, error);
                    if (!send_reply(reply)) return;
                }
                dir->waiting.clear();
            }
        } catch (const std::exception& ex) {
            shutdown(client_.get(), SHUT_RDWR);
            log(std::string("standalone directory worker: ") + ex.what());
        }
    }

    p9::Frame handle_flush(const p9::Frame& frame)
    {
        auto tag = p9::parse_tflush_oldtag(frame);
        std::lock_guard<std::mutex> lock(reply_mutex_);
        for (auto& [fid, state] : fids_) {
            if (!state.directory) continue;
            auto& waiting = state.directory->waiting;
            auto found = std::find_if(waiting.begin(), waiting.end(), [tag](const auto& read) { return read.tag == tag; });
            if (found != waiting.end()) {
                waiting.erase(found);
                break;
            }
        }
        return p9::make_rflush(frame.tag);
    }

    void reset_directories()
    {
        directory_queue_.clear();
        for (auto& [fid, state] : fids_) {
            if (!state.directory) continue;
            state.directory->retired = true;
            state.directory->waiting.clear();
        }
    }

    p9::Frame handle_clunk(const p9::Frame& frame)
    {
        uint32_t fid = p9::parse_single_fid_request(frame);
        auto found = fids_.find(fid);
        if (found != fids_.end() && found->second.directory) {
            std::lock_guard<std::mutex> lock(reply_mutex_);
            auto dir = found->second.directory;
            dir->retired = true;
            directory_queue_.erase(std::remove(directory_queue_.begin(), directory_queue_.end(), dir),
                                   directory_queue_.end());
            for (const auto& read : dir->waiting)
                if (!send_reply(p9::make_rerror(read.tag, "directory fid retired"))) break;
            dir->waiting.clear();
        }
        fids_.erase(fid);
        return p9::make_rclunk(frame.tag);
    }

    p9::Frame handle_stat(const p9::Frame& frame)
    {
        uint32_t fid = p9::parse_single_fid_request(frame);
        auto found = fids_.find(fid);
        if (found == fids_.end()) {
            return p9::make_rerror(frame.tag, "unknown fid");
        }

        p9::StatEntry stat;
        if (found->second.stamp_path) {
            stat.name = "/";
            stat.qid = found->second.stamp_qid;
            stat.mode = 0444;
            stat.length = stamp_size;
            if (p9::same_qid(stat.qid, block_stamp)) {
                auto object = resolve(*found->second.stamp_path);
                auto size = check_revision(found->second, object);
                stat.length = ((size + kHashBlock - 1) / kHashBlock) * stamp_size;
            }
        } else {
            const auto& object = found->second.object;
            stat = stat_entry_for(object.attributes(), object.tree, name_for(found->second));
        }
        return p9::make_rstat(frame.tag, p9::make_stat(stat));
    }

    static fs::path fd_path(int fd)
    {
#ifdef __FreeBSD__
        struct kinfo_file info {};
        if (fcntl(fd, F_KINFO, &info) < 0)
            throw std::runtime_error(syscall_error("resolve standalone descriptor"));
        if (info.kf_path[0] != '/')
            throw std::runtime_error("standalone descriptor has no path");
        return info.kf_path;
#else
        return fs::path("/proc/self/fd") / std::to_string(fd);
#endif
    }

    UniqueFd open_pinned(int fd, int flags) const
    {
#ifdef __FreeBSD__
        return UniqueFd(openat(fd, "", flags | O_EMPTY_PATH | O_CLOEXEC));
#else
        return UniqueFd(open_readonly_at(AT_FDCWD, fd_path(fd).c_str(), flags | O_CLOEXEC,
                                         server_.cache().track_atime()));
#endif
    }

    LocalObject root() const
    {
        int fd = exports_.base.fd.get();
        return {nullptr, fd < 0 ? UniqueFd{} : duplicate(fd)};
    }

    p9::Qid qid_for(const struct stat& st, const Export* tree) const
    {
        return qid_from_stat(st, tree ? tree->qid_mask : exports_.root_mask);
    }

    p9::Qid object_qid(const LocalObject& object) const
    {
        return qid_for(object.attributes(), object.tree);
    }

    // Walks supply one component. Stamp and checksum attachments supply a
    // validated root-relative path and must select the very same export.
    LocalObject resolve(const std::string& path) const
    {
        if (path.empty()) return root();
        if (!exports_.named.empty()) {
            auto slash = path.find('/');
            auto it = exports_.named.find(path.substr(0, slash));
            if (it != exports_.named.end()) {
                auto* tree = &it->second;
                int fd = tree->fd.get();
                if (slash == std::string::npos) return {tree, duplicate(fd)};
                return {tree, pin(fd, fd, path.substr(slash + 1))};
            }
        }
        int fd = exports_.base.fd.get();
        if (fd < 0) throw std::runtime_error("unknown export");
        return {&exports_.base, pin(fd, fd, path)};
    }

    LocalObject lookup(const LocalObject& parent, const std::string& name) const
    {
        if (!parent.tree) return resolve(name);
        return {parent.tree, pin(parent.tree->fd.get(), parent.fd.get(), name)};
    }

    UniqueFd pin(int root_fd, int dirfd, const fs::path& path) const
    {
        // Resolve ordinary in-tree symlinks, including absolute ones, then let
        // the kernel enforce confinement during the actual lookup.
        fs::path root = fs::canonical(fd_path(root_fd));
        fs::path canonical = fs::canonical(fd_path(dirfd) / path);
        if (!path_is_under_root(root, canonical))
            throw std::runtime_error("path escapes standalone root");
        auto relative = canonical.lexically_relative(root);
        UniqueFd pinned;
#ifdef __FreeBSD__
        pinned.reset(openat(root_fd, relative.c_str(), O_PATH | O_CLOEXEC | O_RESOLVE_BENEATH));
#else
#if defined(SYS_openat2) && defined(RESOLVE_BENEATH)
        open_how how{};
        how.flags = O_PATH | O_CLOEXEC;
        how.resolve = RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS;
        pinned.reset(syscall(SYS_openat2, root_fd, relative.c_str(), &how, sizeof(how)));
        if (pinned.get() < 0 && errno == ENOSYS)
#endif
        {
            // The canonical path contains no symlinks. Pin each component on
            // older kernels, rejecting any link substituted during the walk.
            pinned = duplicate(root_fd);
            for (const auto& part : relative) {
                pinned.reset(openat(pinned.get(), part.c_str(), O_PATH | O_NOFOLLOW | O_CLOEXEC));
                if (pinned.get() < 0 || S_ISLNK(stat_fd(pinned.get()).st_mode))
                    throw std::runtime_error("standalone path changed");
            }
        }
#endif
        if (pinned.get() < 0) throw std::runtime_error(syscall_error("walk"));
        return pinned;
    }

    std::string name_for(const FidState& fid) const
    {
        if (fid.parts.empty()) {
            return "";
        }
        return fid.parts.back();
    }

    p9::StatEntry stat_entry_for(const struct stat& st, const Export* tree,
                                 const std::string& name) const
    {
        p9::StatEntry entry;
        entry.qid = qid_for(st, tree);
        entry.mode = mode_from_stat(st);
        entry.atime = static_cast<uint32_t>(st.st_atime);
        entry.mtime = static_cast<uint32_t>(st.st_mtime);
        entry.length = S_ISDIR(st.st_mode) ? 0 : static_cast<uint64_t>(st.st_size);
        entry.name = name;
        entry.uid = std::to_string(static_cast<unsigned long long>(st.st_uid));
        entry.gid = std::to_string(static_cast<unsigned long long>(st.st_gid));
        entry.muid = "";
        return entry;
    }

    template<typename Visitor>
    void visit_directory(const LocalObject& dir, Visitor visit) const
    {
        if (!dir.tree) {
            for (const auto& [name, tree] : exports_.named)
                visit(p9::make_stat(stat_entry_for(stat_fd(tree.fd.get()), &tree, name)));
        }
        int dirfd = dir.fd.get();
        if (dirfd < 0) return;
        auto stream = read_directory_stream(dirfd, server_.cache().track_atime());
        if (!stream) throw std::runtime_error(syscall_error("read directory"));
        for (;;) {
            errno = 0;
            auto* entry = readdir(stream.get());
            if (!entry) {
                if (errno) throw std::runtime_error(syscall_error("read directory"));
                break;
            }
            std::string name = entry->d_name;
            if (name == "." || name == "..") continue;
            if (!dir.tree && exports_.named.count(name)) continue;
            // The attributes and QID attest a successful one-component walk
            // from this directory, including confinement and symlink resolution.
            LocalObject child;
            try { child = lookup(dir, name); }
            catch (const std::exception&) {
                struct stat st{};
                if (fstatat(dirfd, name.c_str(), &st, AT_SYMLINK_NOFOLLOW) < 0) {
                    if (errno == ENOENT) continue;
                } else if (S_ISLNK(st.st_mode)) {
                    continue;
                }
                throw;
            }
            visit(p9::make_stat(stat_entry_for(child.attributes(), child.tree, name)));
        }
    }

    uint64_t check_revision(const FidState& fid, const LocalObject& source) const
    {
        auto st = source.attributes();
        if (!S_ISREG(st.st_mode) || st.st_size < 0 ||
            file_revision({qid_for(st, source.tree), mode_from_stat(st), uint32_t(st.st_mtime), uint64_t(st.st_size)}) != fid.revision)
            throw std::runtime_error("checksum source changed");
        return st.st_size;
    }

    std::vector<unsigned char> read_hashes(const FidState& fid, const p9::ReadRequest& request) const
    {
        auto size = check_revision(fid, fid.object);
        auto bytes = ((size + kHashBlock - 1) / kHashBlock) * stamp_size;
        if (!request.count || request.offset >= bytes) return {};
        auto skip = request.offset % stamp_size;
        auto count = std::min<uint64_t>({request.count, max_read_payload(), bytes - request.offset,
                                         kHashBatch * stamp_size - skip});
        auto digests = hash_blocks(fid.object.fd.get(), size, request.offset / stamp_size,
                                   (skip + count + stamp_size - 1) / stamp_size);
        check_revision(fid, fid.object);
        check_revision(fid, resolve(*fid.stamp_path));
        return {digests.begin() + skip, digests.begin() + skip + count};
    }

    std::vector<unsigned char> read_stamp(FidState& fid, const p9::ReadRequest& request) const
    {
        if (!request.count || request.offset >= stamp_size) return {};
        if (!request.offset || fid.stamp.empty()) {
            auto dir = resolve(*fid.stamp_path);
            auto qid = object_qid(dir);
            if (qid.type != p9::QTDIR) throw std::runtime_error("not a directory");
            DirectoryDigest digest(qid);
            visit_directory(dir, [&](const auto& wire) { digest.add(wire); });
            if (!p9::same_qid(qid, object_qid(dir)))
                throw std::runtime_error("directory changed during stamp check");
            fid.stamp = digest.finish();
        }
        auto count = std::min<size_t>({request.count, max_read_payload(), fid.stamp.size() - request.offset});
        auto start = fid.stamp.begin() + request.offset;
        return {start, start + count};
    }

    static std::vector<unsigned char> read_directory(const DirectoryData& data, uint64_t offset, uint32_t count)
    {
        if (offset >= data.bytes.size()) {
            return {};
        }

        std::size_t start_offset = static_cast<std::size_t>(offset);
        const auto limit = start_offset + std::min<size_t>(count, data.bytes.size() - start_offset);
        const auto& ends = data.entry_ends;
        auto after = std::upper_bound(ends.begin(), ends.end(), limit);
        if (after == ends.begin() || *(after - 1) <= start_offset) {
            return {};
        }

        const unsigned char* start =
            data.bytes.data() + start_offset;
        return std::vector<unsigned char>(start, start + (*(after - 1) - start_offset));
    }

    std::vector<unsigned char> read_file(const FidState& fid,
                                         uint64_t offset,
                                         uint32_t count) const
    {
        std::size_t wanted =
            std::min<std::size_t>(count, max_read_payload());
        std::vector<unsigned char> data(wanted);

        for (;;) {
            ssize_t rc = pread(fid.fd.get(),
                               data.data(),
                               data.size(),
                               static_cast<off_t>(offset));
            if (rc >= 0) {
                data.resize(static_cast<std::size_t>(rc));
                return data;
            }
            if (errno == EINTR) {
                continue;
            }
            throw std::runtime_error(syscall_error("read"));
        }
    }

    std::size_t max_read_payload() const
    {
        std::size_t limit =
            max_frame_size_ > 11 ? max_frame_size_ - 11 : 0;
        std::size_t msize_payload =
            negotiated_msize_ > 11 ? negotiated_msize_ - 11 : 0;
        if (msize_payload != 0) {
            limit = std::min(limit, msize_payload);
        }
        return limit;
    }

    uint32_t iounit() const
    {
        return static_cast<uint32_t>(
            std::min<std::size_t>(max_read_payload(), UINT32_MAX));
    }

    UniqueFd client_;
    SocketWatch client_watch_{client_.get()};
    const ExportTable& exports_;
    std::size_t max_frame_size_ = 0;
    std::size_t negotiated_msize_ = 0;
    ProxyServer& server_;
    bool verbose_ = false;
    std::string peer_;
    std::map<uint32_t, FidState> fids_;
    std::mutex reply_mutex_;
    std::condition_variable directory_ready_;
    std::deque<std::shared_ptr<OpenDirectory>> directory_queue_;
    std::vector<std::thread> directory_workers_;
    size_t active_scans_ = 0;
    bool stopping_ = false;
};

} // namespace

struct LocalFilesystemServer::Impl {
    static uint64_t identity(const std::string& key)
    {
        unsigned char digest[stamp_size];
        if (!EVP_Digest(key.data(), key.size(), digest, nullptr, EVP_sha256(), nullptr))
            throw std::runtime_error("cannot compute export identity");
        return p9::read_le64(digest);
    }

    explicit Impl(const std::vector<std::string>& specs)
    {
        std::map<std::string, std::string> paths;
        for (const auto& spec : specs) {
            auto colon = spec.find(':');
            auto name = spec.substr(0, colon);
            if (colon == std::string::npos || colon + 1 == spec.size() ||
                (name != "/" && (!valid_path_component(name) || name.size() > NAME_MAX)))
                throw std::invalid_argument("invalid --export <name>:<path>: " + spec);
            if (!paths.emplace(name, spec.substr(colon + 1)).second)
                throw std::invalid_argument("duplicate export name: " + name);
        }

        // The proxy scopes cached walks by the attachment's root QID.
        // Use the sorted mount table, independent of argument order, and
        // keep each export's QIDs stable on all secondary connections.
        std::string layout;
        for (const auto& [name, path] : paths) {
            auto canonical = fs::canonical(path);
            auto& tree = name == "/" ? exports.base : exports.named[name];
            tree.fd.reset(open(canonical.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
            if (tree.fd.get() < 0) throw std::runtime_error(syscall_error("open export " + path));
            auto st = stat_fd(tree.fd.get());
            auto key = name + '\0' + std::to_string(st.st_dev) + ":" + std::to_string(st.st_ino);
            if (name != "/") tree.qid_mask = identity(key);
            layout += key + '\0';
            if (!description.empty()) description += ' ';
            description += (name == "/" ? "root=" : "export=" + name + ":") + canonical.string();
        }
        if (!exports.named.empty()) exports.root_mask = identity("root:" + layout);
    }

    ExportTable exports;
    std::string description;
};

LocalFilesystemServer::LocalFilesystemServer(const std::vector<std::string>& exports)
    : impl_(std::make_unique<Impl>(exports))
{
}

LocalFilesystemServer::~LocalFilesystemServer() = default;

const std::string& LocalFilesystemServer::description() const
{
    return impl_->description;
}

void LocalFilesystemServer::serve_connection(int client_fd,
                                             std::size_t max_frame_size,
                                             ProxyServer& server,
                                             bool verbose,
                                             const std::string& peer)
{
    LocalConnection connection(client_fd,
                               impl_->exports,
                               max_frame_size,
                               server,
                               verbose,
                               peer);
    connection.run();
}

} // namespace p9proxy
