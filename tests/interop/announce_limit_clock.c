/* Puts the process's wall clock ahead by the seconds in the file
 * ANNOUNCE_LIMIT_CLOCK names, one double, which announce_limit.py writes as it
 * lets hours pass. For macOS, loaded with DYLD_INSERT_LIBRARIES. */
#include <fcntl.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <time.h>

static const volatile double *ahead;

__attribute__((constructor)) static void open_clock(void) {
    const char *path = getenv("ANNOUNCE_LIMIT_CLOCK");
    int fd = path ? open(path, O_RDONLY) : -1;
    void *page = fd < 0 ? MAP_FAILED : mmap(NULL, sizeof(double), PROT_READ, MAP_SHARED, fd, 0);
    if (page == MAP_FAILED) abort();
    ahead = page;
}

static int clock_ahead(clockid_t clock, struct timespec *now) {
    int result = clock_gettime(clock, now);
    if (result == 0 && clock == CLOCK_REALTIME && ahead) now->tv_sec += (time_t)*ahead;
    return result;
}

__attribute__((used, section("__DATA,__interpose"))) static const struct {
    const void *replacement, *original;
} interpose[] = {{(const void *)clock_ahead, (const void *)clock_gettime}};
