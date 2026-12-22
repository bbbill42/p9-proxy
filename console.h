#pragma once

#include "p9.h"

#include <chrono>
#include <cstdint>
#include <functional>
#include <string>
#include <utility>

namespace p9proxy {
class CacheManager;

namespace console {

// Returns true only for an explicit quit, never for stdin EOF.
bool run(CacheManager& cache, const std::function<void(const std::string&)>& command);
void request_quit();
void log_line(const std::string& message);
std::string path_argument(std::string text);
void monitor(const std::string& mode);
void trace(const char* channel, int socket, const Frame& frame);
void trace_wait(const char* channel, int socket, uint16_t tag, const char* phase,
                std::chrono::steady_clock::time_point since, const char* event = "slow",
                uint64_t offset = UINT64_MAX);

// A job owns its listing for precisely the lifetime of the work. An empty
// handle on a request served from memory never touches the registry.
class Activity {
public:
    Activity() = default;
    Activity(const char* operation, const std::string& path, uint64_t offset = 0, uint64_t count = 0)
    { start(operation, path, offset, count); }
    Activity(const Activity&) = delete;
    Activity& operator=(const Activity&) = delete;
    Activity(Activity&& other) noexcept : id_(std::exchange(other.id_, 0)) {}
    ~Activity() { finish(); }

    void start(const char* operation, const std::string& path, uint64_t offset = 0, uint64_t count = 0);
    void progress(uint64_t done, uint64_t total);
    void finish();
private:
    uint64_t id_ = 0;
};

std::string active();

} // namespace console
} // namespace p9proxy
