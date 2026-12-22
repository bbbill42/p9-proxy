/* Model a cache filesystem that exposes a new inode at the published name. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

/* Catch publication-time scans even if they bypass the proxy's counters. */
ssize_t pread(int fd, void *bytes, size_t count, off_t offset)
{
    const char *log = getenv("P9_TEST_MOVE_READS");
    if (log) {
        char path[64], name[4096];
        snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
        ssize_t n = readlink(path, name, sizeof name - 1);
        if (n > 0) {
            name[n] = 0;
            if (strstr(name, "/.p9-proxy-partials/") || strstr(name, "/substituted")) {
                int out = open(log, O_WRONLY | O_CREAT | O_APPEND, 0600);
                if (out >= 0) {
                    dprintf(out, "%lld %zu\n", (long long)offset, count);
                    close(out);
                }
            }
        }
    }
    return syscall(SYS_pread64, fd, bytes, count, offset);
}

/* A network filesystem can require a write-open fd for an exclusive lock. */
int flock(int fd, int operation)
{
    if ((operation & LOCK_EX) && (fcntl(fd, F_GETFL) & O_ACCMODE) == O_RDONLY) {
        errno = EBADF;
        return -1;
    }
    return syscall(SYS_flock, fd, operation);
}

int renameat2(int from, const char *src, int to, const char *dst, unsigned flags)
{
    size_t len = strlen(src);
    if (flags != RENAME_NOREPLACE || len < 5 || strcmp(src + len - 5, ".part"))
        return syscall(SYS_renameat2, from, src, to, dst, flags);
    int in = openat(from, src, O_RDONLY | O_NOFOLLOW);
    if (in < 0) return -1;
    int out = openat(to, dst, O_WRONLY | O_EXCL | O_CREAT, 0644);
    int result = -1;
    struct stat st;
    if (out >= 0 && fstat(in, &st) == 0) {
        off_t offset = 0;
        while (offset < st.st_size && sendfile(out, in, &offset, st.st_size - offset) > 0) {}
        struct timespec times[] = {st.st_atim, st.st_mtim};
        int substituted = strcmp(dst, "substituted") == 0;
        if (offset == st.st_size && (!substituted || pwrite(out, "!", 1, 0) == 1) && futimens(out, times) == 0)
            result = unlinkat(from, src, 0);
    }
    int error = errno;
    if (out >= 0) close(out);
    close(in);
    errno = error;
    return result;
}
