/* Hold a standalone scan at one entry to simulate slow backing storage. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

int fstat(int fd, struct stat *st)
{
    int saved = errno;
    const char *gate = getenv("P9_TEST_DIRECTORY_GATE");
    if (gate) {
        char fdpath[64], name[4096];
        snprintf(fdpath, sizeof fdpath, "/proc/self/fd/%d", fd);
        ssize_t n = readlink(fdpath, name, sizeof name - 1);
        if (n > 0) {
            name[n] = 0;
            const char *base = strrchr(name, '/');
            if (base && !strcmp(base, "/blocked-entry")) {
                char arm[4096], held[4096];
                snprintf(arm, sizeof arm, "%s/hold", gate);
                snprintf(held, sizeof held, "%s/held", gate);
                if (!access(arm, F_OK)) {
                    int marker = open(held, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
                    if (marker >= 0) close(marker);
                    for (int i = 0; i < 10000 && !access(arm, F_OK); ++i) usleep(1000);
                }
            }
        }
    }
    errno = saved;
    return syscall(SYS_fstat, fd, st);
}
