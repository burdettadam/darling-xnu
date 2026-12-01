/*
 * Public ownership-call input contracts, exercised through the actual
 * ownership adapters, stat handlers, errno conversion and path resolver.
 * See README.md for the fixture's deliberately limited host boundary.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/conversion/stat/types.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/chown.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fchown.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fchownat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/lchown.h>

extern void __darling_vchroot(int fd);
struct linux_stat;

static unsigned int checks, failures, forbidden_native_calls;
static void* thread_wd;

static void expect(const char* name, long actual, long expected)
{
    ++checks;
    if (actual != expected) {
        ++failures;
        printf("FAIL: %s: got %ld, expected %ld\n", name, actual, expected);
    } else {
        printf("PASS: %s\n", name);
    }
}

static void setup(int condition, const char* name)
{
    if (!condition) {
        fprintf(stderr, "FAIL: setup %s: %s\n", name, strerror(errno));
        exit(2);
    }
}

/* Raw native calls, with Linux's negative-error result convention. The
 * whitelist makes re-enabling a native ownership mutation a failed test. */
long linux_syscall(long a1, long a2, long a3, long a4, long a5, long a6, int nr)
{
    switch (nr) {
    case SYS_fstat:
    case SYS_newfstatat:
    case SYS_getxattr:
    case SYS_lgetxattr:
    case SYS_fgetxattr:
        break;
    default:
        ++forbidden_native_calls;
        return -ENOSYS;
    }
    long result = syscall(nr, a1, a2, a3, a4, a5, a6);
    return result < 0 ? -errno : result;
}

/* The input-only operation discards the stat payload. These no-op converters
 * do not claim to test Darwin stat layout, virtual ownership or BSD flags. */
void stat_linux_to_bsd(const struct linux_stat* from, struct stat* to)
{
    (void)from;
    (void)to;
}

void stat_linux_to_bsd64(const struct linux_stat* from, darling_stat64_t* to)
{
    (void)from;
    (void)to;
}

void stat_set_flags(struct stat* stat, unsigned int flags)
{
    (void)stat;
    (void)flags;
}

void stat_set_flags64(darling_stat64_t* stat, unsigned int flags)
{
    (void)stat;
    (void)flags;
}

volatile int bpf_device_fd_count;
int bpf_device_stat(int fd, unsigned int* mode, int* rdev)
{
    (void)fd;
    (void)mode;
    (void)rdev;
    fputs("FAIL: unexpected BPF stat path\n", stderr);
    abort();
}

void* _pthread_getspecific_direct(unsigned long key)
{
    (void)key;
    return thread_wd;
}

void _pthread_setspecific_direct(unsigned long key, void* value)
{
    (void)key;
    thread_wd = value;
}

int __simple_sprintf(char* buffer, const char* format, ...)
{
    va_list args;
    va_start(args, format);
    int result = vsprintf(buffer, format, args);
    va_end(args);
    return result;
}

int __simple_snprintf(char* buffer, size_t size, const char* format, ...)
{
    va_list args;
    va_start(args, format);
    int result = vsnprintf(buffer, size, format, args);
    va_end(args);
    return result;
}

int main(int argc, char** argv)
{
    setup(argc == 2, "temporary fixture argument");
    int directory = open(argv[1], O_RDONLY | O_DIRECTORY);
    setup(directory >= 0, "open temporary directory");
    __darling_vchroot(directory);
    setup(fchdir(directory) == 0, "select temporary cwd");

    int regular = openat(directory, "file", O_CREAT | O_EXCL | O_RDWR, 0640);
    setup(regular >= 0, "create regular file");
    setup(symlinkat("missing", directory, "dangling") == 0, "create dangling symlink");
    setup(symlinkat("loop", directory, "loop") == 0, "create looping symlink");
    setup(symlinkat("file", directory, "link") == 0, "create valid symlink");
    int pipefd[2];
    setup(pipe(pipefd) == 0, "create pipe descriptors");
    int closed = dup(regular);
    setup(closed >= 0 && close(closed) == 0, "close duplicated descriptor");
    struct stat before, after;
    setup(fstat(regular, &before) == 0, "capture native file metadata");

    expect("fchown rejects negative fd with unchanged IDs", sys_fchown(-1, -1, -1), -EBADF);
    expect("fchown rejects closed fd with unchanged IDs", sys_fchown(closed, -1, -1), -EBADF);
    expect("fchown validates fd with supplied IDs", sys_fchown(-1, 0, 0), -EBADF);
    expect("fchown accepts valid unchanged target", sys_fchown(regular, -1, -1), 0);
    expect("chown rejects missing target", sys_chown("/missing", -1, -1), -ENOENT);
    expect("chown rejects null pathname", sys_chown(NULL, -1, -1), -EFAULT);
    expect("chown rejects non-directory component", sys_chown("/file/child", -1, -1), -ENOTDIR);
    expect("chown follows dangling symlink", sys_chown("/dangling", -1, -1), -ENOENT);
    expect("lchown accepts dangling symlink itself", sys_lchown("/dangling", -1, -1), 0);
    expect("lchown rejects missing target", sys_lchown("/missing", -1, -1), -ENOENT);
    expect("chown follows valid symlink", sys_chown("/link", -1, -1), 0);
    expect("lchown accepts valid symlink itself", sys_lchown("/link", -1, -1), 0);
    /* Darwin's public errno.h assigns ELOOP=62 and ENAMETOOLONG=63. */
    expect("chown translates native symlink-loop error", sys_chown("/loop", -1, -1), -62);
    expect("lchown accepts looping symlink itself", sys_lchown("/loop", -1, -1), 0);

    expect("fchownat rejects negative relative dirfd", sys_fchownat(-1, "file", -1, -1, 0), -EBADF);
    expect("fchownat rejects closed relative dirfd", sys_fchownat(closed, "file", -1, -1, 0), -EBADF);
    expect("fchownat rejects regular relative dirfd", sys_fchownat(regular, "child", -1, -1, 0), -ENOTDIR);
    expect("fchownat rejects pipe relative dirfd", sys_fchownat(pipefd[0], "child", -1, -1, 0), -ENOTDIR);
    expect("fchownat absolute path ignores invalid dirfd", sys_fchownat(-1, "/file", -1, -1, 0), 0);
    expect("fchownat accepts directory-relative file", sys_fchownat(directory, "file", -1, -1, 0), 0);
    expect("fchownat accepts current-directory sentinel", sys_fchownat(BSD_AT_FDCWD, "file", -1, -1, 0), 0);
    expect("fchownat follows dangling symlink", sys_fchownat(directory, "dangling", -1, -1, 0), -ENOENT);
    expect("fchownat no-follow accepts dangling symlink", sys_fchownat(directory, "dangling", -1, -1, BSD_AT_SYMLINK_NOFOLLOW), 0);
    expect("fchownat rejects empty relative path", sys_fchownat(directory, "", -1, -1, 0), -ENOENT);
    expect("fchownat rejects unrelated remove-directory flag", sys_fchownat(directory, "file", -1, -1, BSD_AT_REMOVEDIR), -EINVAL);
    expect("fchownat rejects unsupported no-follow-any restriction", sys_fchownat(directory, "file", -1, -1, BSD_AT_SYMLINK_NOFOLLOW_ANY), -EINVAL);
    expect("fchownat rejects unsupported beneath restriction", sys_fchownat(directory, "file", -1, -1, BSD_AT_RESOLVE_BENEATH), -EINVAL);
    expect("fchownat rejects unsupported descriptor-only extension", sys_fchownat(directory, "file", -1, -1, BSD_AT_FDONLY), -EINVAL);
    expect("fchownat rejects unknown flag bit", sys_fchownat(directory, "file", -1, -1, 0x40000000), -EINVAL);
    char too_long[4097];
    memset(too_long, 'a', sizeof(too_long) - 1);
    too_long[sizeof(too_long) - 1] = 0;
    expect("chown rejects overlong input", sys_chown(too_long, -1, -1), -63);

    setup(unlinkat(directory, "file", 0) == 0, "unlink open file");
    expect("fchown accepts held fd after last unlink", sys_fchown(regular, -1, -1), 0);
    setup(fstat(regular, &after) == 0, "read native metadata after input tests");
    expect("input tests preserve native owner", after.st_uid, before.st_uid);
    expect("input tests preserve native group", after.st_gid, before.st_gid);
    expect("input tests preserve native mode", after.st_mode, before.st_mode);
    expect("no native mutation syscall was attempted", forbidden_native_calls, 0);

    setup(close(pipefd[0]) == 0 && close(pipefd[1]) == 0, "close pipes");
    setup(close(regular) == 0 && close(directory) == 0, "close fixture descriptors");
    printf("OWNERSHIP_INPUT_RESULT checks=%u failures=%u\n", checks, failures);
    return failures ? 1 : 0;
}
