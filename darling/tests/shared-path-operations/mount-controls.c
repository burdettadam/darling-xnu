#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <darling/emulation/xnu_syscall/bsd/helper/stat/guest_mount.h>

static unsigned describes;
static int describe_error;
static const char* wanted_path;

// Deliberately supplies no mount authority. This controls only the existing
// path-description boundary; native statfs and device data must come from fd.
long guest_mount_describe(const char* path, struct bsd_statfs64* output)
{
    if (strcmp(path, wanted_path) != 0) abort();
    ++describes;
    output->f_fsid = 0x12345678deadbeefULL;
    return describe_error;
}

int shared_path_mount_controls(void)
{
    char path[] = "/tmp/darling-held-statfs.XXXXXX";
    int created = mkstemp(path);
    if (created < 0) abort();
    close(created);
    int fd = open(path, 010000000 /* Linux O_PATH */);
    struct linux_stat object;
    struct linux_statfs64 native;
    if (fd < 0 || syscall(SYS_fstat, fd, &object) || syscall(SYS_fstatfs, fd, &native) ||
        unlink(path) != 0) abort();
    wanted_path = path;
    struct bsd_statfs64 actual, before;
    memset(&actual, 0x5a, sizeof(actual));
    before = actual;
    unsigned checks = 0, failures = 0;
#define CHECK(value, label) do { ++checks; if (!(value)) { ++failures; \
    printf("FAIL: held statfs %s\n", label); } } while (0)
    CHECK(guest_mount_statfs_fd(-1, path, &actual) == -EBADF && describes == 0 &&
        memcmp(&actual, &before, sizeof(actual)) == 0,
        "bad native descriptor preserves output and precedes path description");
    CHECK(guest_mount_statfs_fd(fd, path, &actual) == 0 && describes == 1,
        "unlinked held object remains usable without reopening its original pathname");
    CHECK(actual.f_type == native.f_type && actual.f_bsize == native.f_bsize &&
        (unsigned long long)actual.f_blocks == native.f_blocks,
        "native filesystem fields come from the held descriptor");
    CHECK(actual.f_fsid == (0x1234567800000000ULL | (unsigned int)object.st_dev),
        "held object device replaces path-derived low fsid without changing its high half");
    describe_error = -EIO;
    CHECK(guest_mount_statfs_fd(fd, path, &actual) == -EIO && describes == 2,
        "mount-description failure is propagated");
    CHECK(fcntl(fd, F_GETFD) >= 0 && close(fd) == 0,
        "descriptor statfs leaves the caller descriptor open");
    printf("held statfs: %u checks, %u failures\n", checks, failures);
    return failures ? 1 : 0;
}
