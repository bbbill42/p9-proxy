#include "console.h"
#include "cache.h"
#include "dirstamp.h"
#include "fd.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <map>
#include <mutex>
#include <poll.h>
#include <readline/history.h>
#include <readline/readline.h>
#include <sstream>
#include <sys/eventfd.h>
#include <thread>
#include <unistd.h>

namespace p9proxy::console {
namespace {
using Clock = std::chrono::steady_clock;

struct Job {
    Clock::time_point started;
    std::string operation, path;
    uint64_t offset, count, done = 0, total = 0;
};

std::mutex jobs_mutex;
std::map<uint64_t, Job> jobs;
uint64_t next_job = 0;

// The console thread alone edits the line and writes the monitor stream.
// A stalled terminal must not stall a file transfer.
std::atomic<bool> monitoring{false};
std::mutex output_mutex;
int wake_fd = -1;
std::thread::id editor;
std::string logs, traces;
constexpr size_t queue_limit = 1024 * 1024;
uint64_t dropped = 0;

std::string display(std::string value)
{
    for (auto& c : value)
        if (static_cast<unsigned char>(c) < 32 || c == 127) c = '?';
    return value;
}

void queue(std::string& buffer, const std::string& line)
{
    bool wake = logs.empty() && traces.empty() && !dropped;
    if (logs.size() + traces.size() + line.size() > queue_limit) ++dropped;
    else {
        buffer += line;
        buffer += '\n';
    }
    if (wake && wake_fd >= 0) {
        uint64_t one = 1;
        while (write(wake_fd, &one, sizeof(one)) < 0 && errno == EINTR) {}
    }
}

void drain(bool redraw)
{
    std::string messages, events;
    uint64_t lost;
    {
        std::lock_guard lock(output_mutex);
        messages.swap(logs);
        events.swap(traces);
        lost = std::exchange(dropped, 0);
    }
    if (messages.empty() && events.empty() && !lost) return;
    if (redraw) {
        rl_clear_visible_line();
        std::fflush(rl_outstream); // Clear stdout before diagnostics arrive on stderr.
    }
    if (!messages.empty()) std::cerr << messages;
    if (!events.empty()) std::cout << events;
    if (lost) std::cout << "console dropped " << lost << " lines\n";
    std::cout.flush();
    if (redraw) {
        rl_on_new_line();
        rl_redisplay();
    }
}

void timestamp(std::ostream& out)
{
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    out << ms / 1000 << '.' << std::setfill('0') << std::setw(3) << ms % 1000 << ' ';
}

std::string describe(const Frame& frame)
{
    using namespace p9;
    std::ostringstream out;
    timestamp(out);
    const char* name = type_name(frame.type);
    out << (name[0] == 'T' ? name + 1 : name);
    try {
        switch (frame.type) {
        case Tversion:
            out << " msize=" << parse_tversion(frame).msize;
            break;
        case Tflush:
            out << " tag-to-flush=" << parse_tflush_oldtag(frame);
            break;
        case Twalk: {
            auto walk = parse_twalk(frame);
            out << ' ' << walk.fid << " -> " << walk.newfid;
            for (const auto& part : walk.names) out << '/' << display(part);
            break;
        }
        case Tread: case Twrite: {
            auto io = frame.type == Tread ? parse_tread(frame) : parse_twrite_like(frame);
            out << ' ' << io.fid << ' ' << io.offset / kHashBlock
                << " offset=" << io.offset << " count=" << io.count;
            break;
        }
        case Topen: case Tcreate: {
            uint32_t fid;
            uint8_t mode;
            std::string child;
            if (frame.type == Topen) mode = parse_topen_mode(frame, fid);
            else child = parse_tcreate_name(frame, fid, mode);
            out << ' ' << fid << " mode=" << unsigned(mode);
            if (!child.empty()) out << ' ' << display(child);
            break;
        }
        case Tauth: case Tattach: case Tclunk: case Tremove: case Tstat: case Twstat:
            out << ' ' << parse_single_fid_request(frame);
            break;
        default:
            out << " type=" << unsigned(frame.type);
        }
    } catch (const std::exception&) {
        out << " malformed";
    }
    return out.str();
}
} // namespace

void Activity::start(const char* operation, const std::string& path, uint64_t offset, uint64_t count)
{
    std::lock_guard lock(jobs_mutex);
    if (!id_) id_ = ++next_job;
    jobs.insert_or_assign(id_, Job{Clock::now(), operation, path, offset, count});
}

void Activity::progress(uint64_t done, uint64_t total)
{
    std::lock_guard lock(jobs_mutex);
    auto& entry = jobs.at(id_);
    entry.done = done;
    entry.total = total;
}

void Activity::finish()
{
    if (!id_) return;
    std::lock_guard lock(jobs_mutex);
    jobs.erase(std::exchange(id_, 0));
}

std::string active()
{
    std::vector<Job> snapshot;
    {
        std::lock_guard lock(jobs_mutex);
        for (const auto& row : jobs) snapshot.push_back(row.second);
    }
    std::ostringstream out;
    auto now = Clock::now();
    out << "active " << snapshot.size() << '\n';
    for (const auto& job : snapshot) {
        out << "  " << job.operation
            << "  " << std::chrono::duration_cast<std::chrono::milliseconds>(now - job.started).count() << "ms";
        if (job.total) out << "  " << job.done << " / " << job.total << " verified bytes";
        if (job.count) out << "  offset=" << job.offset << " count=" << job.count;
        out << "  " << (job.path.empty() ? "/" : display(job.path)) << '\n';
    }
    return out.str();
}

void log_line(const std::string& message)
{
    std::lock_guard lock(output_mutex);
    if (editor != std::thread::id() && editor != std::this_thread::get_id()) queue(logs, message);
    else std::cerr << message << '\n';
}

void trace(const char* channel, int socket, const Frame& frame)
{
    if (!monitoring.load(std::memory_order_relaxed)) return;
    auto line = describe(frame) + "  " + channel + " conn=" + std::to_string(socket) +
                " tag=" + std::to_string(frame.tag);
    std::lock_guard lock(output_mutex);
    if (monitoring) queue(traces, line);
}

void trace_wait(const char* channel, int socket, uint16_t tag, const char* phase,
                Clock::time_point since, const char* event, uint64_t offset)
{
    if (!monitoring.load(std::memory_order_relaxed)) return;
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - since).count();
    if (ms < 1000) return;
    std::ostringstream out;
    timestamp(out);
    out << event << ' ' << phase << "  " << channel;
    if (socket >= 0) out << " conn=" << socket;
    if (tag != p9::kNoTag) out << " tag=" << tag;
    if (offset != UINT64_MAX) out << " offset=" << offset;
    out << " elapsed_ms=" << ms;
    std::lock_guard lock(output_mutex);
    if (monitoring) queue(traces, out.str());
}

void monitor(const std::string& mode)
{
    if (!mode.empty() && mode != "on" && mode != "off") {
        log_line("usage: monitor [on|off]");
        return;
    }
    bool enabled = mode.empty() ? !monitoring : mode == "on";
    monitoring = enabled;
    if (!enabled) drain(false);
    std::cout << "monitor " << (enabled ? "on\n" : "off\n") << std::flush;
}

namespace {
// The pathname is the entire remaining argument. Accept a pasted shell
// spelling too, without evaluating expansions or treating embedded
// apostrophes in unquoted names as syntax.
std::string decode(std::string text, bool partial)
{
    char quote = 0;
    if (!text.empty() && (text.front() == '"' || text.front() == '\'') &&
        (partial || (text.size() > 1 && text.back() == text.front()))) {
        quote = text.front();
        text.erase(0, 1);
        if (!text.empty() && text.back() == quote) text.pop_back();
    }
    std::string result;
    for (size_t i = 0; i < text.size(); ++i) {
        // Both the shell and shlex concatenate quoted spans around an apostrophe.
        if (quote == '\'' && (text.compare(i, 4, "'\\''") == 0 || text.compare(i, 5, "'\"'\"'") == 0)) {
            result += '\'';
            i += text[i+1] == '\\' ? 3 : 4;
            continue;
        }
        if (text[i] == '\\' && i + 1 < text.size() && quote != '\'' &&
            std::strchr(quote ? "\\\"$" : " \t\\\"'()[]{}&;!$*?#|<>~", text[i+1])) ++i;
        result += text[i];
    }
    auto first = result.find_first_not_of('/');
    if (first == std::string::npos) return {};
    result.erase(0, first);
    while (result.compare(0, 2, "./") == 0) result.erase(0, 2);
    return result;
}

std::string spelling(const std::string& path, char quote)
{
    if (!quote && (path.front() == ' ' || path.front() == '\'' || path.front() == '"' ||
                   path.back() == ' ' || path == "all")) quote = '"';
    std::string result;
    if (quote) result += quote;
    for (auto c : path) {
        if (quote == '\'' && c == '\'') result += "'\\''";
        else {
            if (quote != '\'' && (c == '\\' || c == quote)) result += '\\';
            result += c;
        }
    }
    if (quote && path.back() != '/') result += quote;
    return result;
}

CacheManager* completion_cache = nullptr;
std::vector<std::string> candidates;
char* generate(const char*, int state)
{
    static size_t next;
    if (!state) next = 0;
    return next < candidates.size() ? strdup(candidates[next++].c_str()) : nullptr;
}

char** complete(const char* text, int, int end)
{
    rl_attempted_completion_over = 1; // Never fall through to the working directory.
    rl_filename_completion_desired = 0;
    candidates.clear();
    std::string line(rl_line_buffer, end);
    size_t start = 0;
    auto word = [&]() {
        auto pos = line.find_first_of(" \t", start);
        if (pos == std::string::npos) return std::string();
        auto token = line.substr(start, pos - start);
        start = std::min(line.size(), line.find_first_not_of(" \t", pos));
        return token;
    };
    auto offer = [&](std::initializer_list<const char*> words) {
        for (auto choice : words) {
            auto candidate = line.substr(0, start) + choice;
            if (candidate.compare(0, line.size(), line) == 0) candidates.push_back(std::move(candidate));
        }
    };
    start = std::min(line.size(), line.find_first_not_of(" \t"));
    auto cmd = word();
    if (cmd.empty()) offer({"stats", "rebind", "set", "invalidate", "list", "monitor", "help", "quit"});
    else if (cmd == "set") offer({"readahead", "stat-expiry"});
    else if (cmd == "list") offer({"active"});
    else if (cmd == "monitor") offer({"on", "off"});
    else if (cmd == "stats" || cmd == "stat" || cmd == "invalidate" || cmd == "rebind") {
        if (cmd == "rebind" && (word().empty() || word().empty())) return nullptr;
        rl_completion_suppress_append = 1;
        auto raw = line.substr(start);
        char quote = (!raw.empty() && (raw.front() == '"' || raw.front() == '\'')) ? raw.front() : 0;
        if (cmd == "invalidate") offer({"all"});
        try {
            for (const auto& path : completion_cache->complete_path(decode(raw, true)))
                candidates.push_back(line.substr(0, start) + spelling(path, quote));
        } catch (const std::exception&) { return nullptr; }
    }
    return rl_completion_matches(text, generate);
}

const std::function<void(const std::string&)>* execute = nullptr;
bool eof = false;
bool quitting = false;

void submit(const std::string& line)
{
    try { (*execute)(line); }
    catch (const std::exception& error) { log_line(std::string("command failed: ") + error.what()); }
}

void edited(char* input)
{
    if (!input) {
        rl_callback_handler_remove();
        eof = true;
        return;
    }
    std::string line(input);
    free(input);
    if (line.find_first_not_of(" \t") != std::string::npos) add_history(line.c_str());
    submit(line);
    if (quitting) {
        rl_callback_handler_remove();
        eof = true;
    }
}
} // namespace

std::string path_argument(std::string text)
{
    auto first = text.find_first_not_of(" \t");
    if (first == std::string::npos) return {};
    // Tab leaves a directory ready for the next component. Enter at
    // that point should still name the directory as stored in SQLite.
    auto path = decode(text.substr(first), text.back() == '/');
    while (!path.empty() && path.back() == '/') path.pop_back();
    return path;
}

void request_quit() { quitting = true; }

bool run(CacheManager& cache, const std::function<void(const std::string&)>& command)
{
    UniqueFd wake(eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK));
    if (wake.get() < 0) {
        monitoring = false;
        log_line("cannot start console: " + std::string(std::strerror(errno)));
        return false;
    }
    const bool terminal = isatty(STDIN_FILENO) && isatty(STDOUT_FILENO);
    {
        std::lock_guard lock(output_mutex);
        wake_fd = wake.get();
        if (terminal && isatty(STDERR_FILENO)) editor = std::this_thread::get_id();
    }
    // With -m, the first client may have queued requests before wake_fd
    // was installed. Print those before waiting for any new events.
    drain(false);
    execute = &command;
    if (terminal) {
        completion_cache = &cache;
        rl_readline_name = "p9-proxy";
        rl_completer_word_break_characters = "";
        rl_basic_quote_characters = "";
        rl_attempted_completion_function = complete;
        rl_persistent_signal_handlers = 1;
        using_history();
        stifle_history(256);
        rl_callback_handler_install("> ", edited);
    }
    std::string pending;
    pollfd fds[] = {{STDIN_FILENO, POLLIN, 0}, {wake.get(), POLLIN, 0}};
    while (!quitting && (!eof || (!terminal && monitoring))) {
        // A signal may reach another thread. Let Readline restore the
        // terminal even when the console itself wasn't interrupted.
        int result = poll(fds, 2, terminal ? 100 : -1);
        if (terminal) rl_check_signals();
        if (result < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (fds[0].revents) {
            if (terminal) rl_callback_read_char();
            else {
                char data[4096];
                auto n = read(STDIN_FILENO, data, sizeof(data));
                if (n < 0 && errno == EINTR) continue;
                if (n <= 0) {
                    if (!pending.empty()) submit(pending);
                    eof = true;
                    fds[0].fd = -1;
                } else {
                    pending.append(data, n);
                    size_t from = 0, end;
                    while (!quitting && (end = pending.find('\n', from)) != std::string::npos) {
                        submit(pending.substr(from, end - from));
                        from = end + 1;
                    }
                    pending.erase(0, from);
                }
            }
        }
        if (fds[1].revents) {
            uint64_t events;
            while (read(wake.get(), &events, sizeof(events)) < 0 && errno == EINTR) {}
            drain(terminal && !eof);
        }
    }
    if (terminal && !eof) rl_callback_handler_remove();
    {
        std::lock_guard lock(output_mutex);
        editor = {};
        monitoring = false;
        wake_fd = -1;
    }
    drain(false);
    return quitting;
}
} // namespace p9proxy::console
