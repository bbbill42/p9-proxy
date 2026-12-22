/* Delay only the caching proxy's mirror locks, or hold a specific I/O
 * operation until a test has finished issuing requests on the same mount. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/syscall.h>
#include <unistd.h>
#ifdef P9_TEST_SQLITE
#include <dlfcn.h>
#include <sqlite3.h>
#endif

static void gate(const char *operation)
{
    const char *dir = getenv("P9_TEST_GATE");
    if (!dir) return;
    char arm[4096], held[4096];
    snprintf(arm, sizeof arm, "%s/%s", dir, operation);
    if (access(arm, F_OK)) return;
    snprintf(held, sizeof held, "%s/held", dir);
    int marker = open(held, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
    if (marker >= 0) close(marker);
    for (int i = 0; i < 10000 && !access(arm, F_OK); ++i) usleep(1000);
}

#ifdef P9_TEST_SQLITE
// Hold only the proof query for the directory named "slow". No SQLite
// transaction or writer lock is necessary to reproduce a stalled reader.
int sqlite3_bind_text(sqlite3_stmt *stmt, int index, const char *text, int size, sqlite3_destructor_type destroy)
{
    int (*bind)(sqlite3_stmt *, int, const char *, int, sqlite3_destructor_type) =
        dlsym(RTLD_NEXT, "sqlite3_bind_text");
    if (index == 2 && text && size == 4 && !memcmp(text, "slow", 4)) {
        const char *sql = sqlite3_sql(stmt);
        if (sql && strstr(sql, "JOIN walk_proofs w")) gate("proofs");
    }
    return bind(stmt, index, text, size, destroy);
}

// The file row has already established the WAL snapshot at this point.
int sqlite3_bind_int64(sqlite3_stmt *stmt, int index, sqlite3_int64 value)
{
    int (*bind)(sqlite3_stmt *, int, sqlite3_int64) = dlsym(RTLD_NEXT, "sqlite3_bind_int64");
    const char *sql = index == 1 ? sqlite3_sql(stmt) : NULL;
    if (sql && strstr(sql, "SELECT \"end\",start FROM ranges")) {
        char name[64];
        snprintf(name, sizeof name, "range-%lld", (long long)value);
        gate(name);
    }
    return bind(stmt, index, value);
}
#endif

int flock(int fd, int operation)
{
    int saved = errno;
    const char *delay = getenv("P9_TEST_LOCK_US");
    if (delay) usleep(atoi(delay));
    gate(operation & LOCK_EX ? "write" : "read");
    errno = saved;
    return syscall(SYS_flock, fd, operation);
}

int fdatasync(int fd)
{
    int saved = errno;
    if (getenv("P9_TEST_GATE")) {
        char path[64], name[4096];
        snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
        ssize_t n = readlink(path, name, sizeof name - 1);
        if (n > 0) {
            name[n] = 0;
            if (strstr(name, "/index.sqlite-wal")) gate("wal");
            if (strstr(name, "/.p9-proxy-partials/")) gate("sync");
        }
    }
    errno = saved;
    return syscall(SYS_fdatasync, fd);
}

int fsync(int fd)
{
    int saved = errno;
    // Hold the parent directory sync only after the completed download
    // appears at its final name, never the initial partial creation.
    const char *name = getenv("P9_TEST_PUBLISHED");
    if (name && !faccessat(fd, name, F_OK, 0)) gate("publish");
    errno = saved;
    return syscall(SYS_fsync, fd);
}
