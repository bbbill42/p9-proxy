#pragma once

#include <cerrno>
#include <dirent.h>
#include <fcntl.h>
#include <memory>
#include <mutex>
#include <set>
#include <stdexcept>
#include <sys/socket.h>
#include <unistd.h>

namespace p9proxy {

// Keep the socket owned by its worker. Shutdown wakes blocked socket I/O
// without closing a descriptor that a worker may still be using.
class SocketWatch {
public:
    explicit SocketWatch(int fd) : fd_(fd)
    {
        std::lock_guard lock(mutex_);
        if (stopping_) throw std::runtime_error("server shutting down");
        if (fd_ >= 0) sockets_.insert(fd_);
    }
    SocketWatch(const SocketWatch&) = delete;
    SocketWatch& operator=(const SocketWatch&) = delete;
    ~SocketWatch()
    {
        std::lock_guard lock(mutex_);
        sockets_.erase(fd_);
    }
    static void stop_all()
    {
        std::lock_guard lock(mutex_);
        stopping_ = true;
        for (int fd : sockets_) shutdown(fd, SHUT_RDWR);
    }
    static bool stopping()
    {
        std::lock_guard lock(mutex_);
        return stopping_;
    }
private:
    int fd_;
    inline static std::mutex mutex_;
    inline static std::set<int> sockets_;
    inline static bool stopping_ = false;
};

class UniqueFd {
public:
    UniqueFd() = default;
    explicit UniqueFd(int fd) : fd_(fd) {}

    UniqueFd(const UniqueFd&) = delete;
    UniqueFd& operator=(const UniqueFd&) = delete;

    UniqueFd(UniqueFd&& other) noexcept : fd_(other.release()) {}

    UniqueFd& operator=(UniqueFd&& other) noexcept
    {
        if (this != &other) {
            reset(other.release());
        }
        return *this;
    }

    ~UniqueFd()
    {
        reset();
    }

    int get() const
    {
        return fd_;
    }

    int release()
    {
        int fd = fd_;
        fd_ = -1;
        return fd;
    }

    void reset(int fd = -1)
    {
        if (fd_ >= 0) {
            close(fd_);
        }
        fd_ = fd;
    }

private:
    int fd_ = -1;
};

inline int open_readonly_at(int dirfd, const char* name, int flags, bool track_atime)
{
#ifdef O_NOATIME
    if (!track_atime) {
        int fd = openat(dirfd, name, flags | O_NOATIME);
        if (fd >= 0 || (errno != EPERM && errno != EINVAL && errno != EOPNOTSUPP)) return fd;
    }
#else
    (void)track_atime;
#endif
    return openat(dirfd, name, flags);
}

inline auto read_directory_stream(int dirfd, bool track_atime)
{
    // A fresh open has its own directory position and works with path fds.
    UniqueFd fd(open_readonly_at(dirfd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC, track_atime));
    auto close_stream = [](DIR* dir) { closedir(dir); };
    std::unique_ptr<DIR, decltype(close_stream)> stream(fd.get() < 0 ? nullptr : fdopendir(fd.get()), close_stream);
    if (stream) fd.release();
    return stream;
}

} // namespace p9proxy
