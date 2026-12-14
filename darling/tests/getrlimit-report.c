// Build in the guest with cc -std=gnu11 getrlimit-report.c -o getrlimit-report.
// Read only the current process's limits. No limits are changed.
#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/resource.h>
#include <sys/syslimits.h>
#include <unistd.h>

#include "../src/libsystem_kernel/emulation/include/conversion/misc/getrlimit.h"

_Static_assert(sizeof(struct xnu_rlimit) == sizeof(struct rlimit), "limit record size");
_Static_assert(offsetof(struct xnu_rlimit, rlim_cur) == offsetof(struct rlimit, rlim_cur), "soft limit");
_Static_assert(offsetof(struct xnu_rlimit, rlim_max) == offsetof(struct rlimit, rlim_max), "hard limit");
_Static_assert(XNU_RLIM_INFINITY == RLIM_INFINITY, "Darwin infinity");
_Static_assert(DARWIN_OPEN_MAX == OPEN_MAX, "Darwin descriptor bound");
_Static_assert(RLIMIT_RSS == RLIMIT_AS, "Darwin resource alias");

#define CHECK_ID(name) _Static_assert(BSD_RLIMIT_##name == RLIMIT_##name, #name)
CHECK_ID(CPU);
CHECK_ID(FSIZE);
CHECK_ID(DATA);
CHECK_ID(STACK);
CHECK_ID(CORE);
CHECK_ID(AS);
CHECK_ID(MEMLOCK);
CHECK_ID(NPROC);
CHECK_ID(NOFILE);
#undef CHECK_ID

int main(void)
{
    for (int which = 0; which < RLIM_NLIMITS; ++which) {
        struct rlimit value;
        if (getrlimit(which, &value) || value.rlim_cur > value.rlim_max ||
            value.rlim_max > RLIM_INFINITY) {
            fprintf(stderr, "FAIL resource %d\n", which);
            return 1;
        }
        if (which == RLIMIT_NOFILE && (value.rlim_max > OPEN_MAX ||
            getdtablesize() != (int)value.rlim_cur)) {
            fputs("FAIL descriptor limit reporting\n", stderr);
            return 1;
        }
    }
    struct rlimit unused;
    errno = 0;
    if (getrlimit(RLIM_NLIMITS, &unused) != -1 || errno != EINVAL) {
        fputs("FAIL unknown resource\n", stderr);
        return 1;
    }
    puts("PASS resource limit layout, values and descriptor bound");
    return 0;
}
