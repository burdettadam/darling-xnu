/* Actual open/access/chmod adapters and resolver; native syscalls observe flags
 * and inject only faccessat2 unavailability. Public contracts and limits are
 * listed in README.md. This is not a guest credential/authorization fixture. */
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/openat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/access.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/faccessat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fchmodat.h>
#include <darlingserver/rpc.h>

extern int __darling_vchroot(int fd);
extern int shared_path_mount_controls(void);
static unsigned checks, failures, access_calls, access2_calls;
static int last_access_flags, missing_access2, canceled;

static void check(int condition, const char* label)
{
    ++checks;
    if (!condition) {
        ++failures;
        printf("FAIL: %s (native errno %d)\n", label, errno);
    }
}

long linux_syscall(long a1, long a2, long a3, long a4, long a5, long a6, int nr)
{
    if (nr == SYS_faccessat) {
        ++access_calls;
        last_access_flags = 0;
    }
    if (nr == SYS_faccessat2) {
        ++access2_calls;
        last_access_flags = a4;
        if (missing_access2) return -ENOSYS;
    }
    long result = syscall(nr, a1, a2, a3, a4, a5, a6);
    return result < 0 ? -errno : result;
}

long close_internal(int fd)
{
    return close(fd) < 0 ? errno_linux_to_bsd(-errno) : 0;
}

bool pthread_testcancel_presyscall(void) { return canceled; }
long pthread_cancelable_syscall_restart(long a1, long a2, long a3, long a4,
    long a5, long a6, int nr)
{
    return linux_syscall(a1, a2, a3, a4, a5, a6, nr);
}
void* _pthread_getspecific_direct(unsigned long key) { (void)key; return NULL; }
long nofile_limit_check_new(long fd) { return fd; }
int bpf_device_minor(const char* path) { (void)path; return -1; }
long bpf_device_open(int minor, int flags) { (void)minor; (void)flags; abort(); }
int dserver_rpc_console_open(int* result) { (void)result; abort(); }
void __simple_abort(void) { abort(); }
void __simple_printf(const char* format, ...) { (void)format; abort(); }
int __simple_sprintf(char* buffer, const char* format, ...)
{
    va_list args;
    va_start(args, format);
    int result = vsprintf(buffer, format, args);
    va_end(args);
    return result;
}

static void input_controls(void)
{
    struct vchroot_expand_args value, original;
    memset(&value, 0x5a, sizeof(value));
    original = value;
    check(vchroot_prepare(NULL, -100, "x", 1) == -EFAULT,
        "preparation rejects NULL destination");
    check(vchroot_prepare(&value, -100, NULL, 1) == -EFAULT &&
        memcmp(&value, &original, sizeof(value)) == 0,
        "NULL pathname leaves preparation output untouched");
    long page = sysconf(_SC_PAGESIZE);
    if (page != 4096) {
        fprintf(stderr, "BLOCKED: guarded path control requires 4096-byte native pages\n");
        exit(2);
    }
    char* guard = mmap(NULL, page * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (guard == MAP_FAILED || mprotect(guard + page, page, PROT_NONE) != 0) abort();
    memset(guard, 'a', page);
    check(vchroot_prepare(&value, 37, guard, 1) == -ENAMETOOLONG &&
        memcmp(&value, &original, sizeof(value)) == 0,
        "nonterminated capacity-sized path stops before guard and preserves output");
    check(sys_openat_nocancel(BSD_AT_FDCWD, guard, BSD_O_RDONLY, 0) == -63,
        "open rejects nonterminated capacity-sized pathname with Darwin ENAMETOOLONG");
    check(sys_faccessat(BSD_AT_FDCWD, guard, 0, 0) == -63,
        "access rejects nonterminated capacity-sized pathname");
    check(sys_fchmodat(BSD_AT_FDCWD, guard, 0600, 0) == -63,
        "chmod rejects nonterminated capacity-sized pathname");
    guard[4095] = 0;
    check(vchroot_prepare(&value, 37, guard, 1) == 0 && value.dfd == 37 &&
        value.flags == 1 && strlen(value.path) == 4095,
        "preparation accepts capacity minus terminator and stores operation inputs");
    check(vchroot_prepare(&value, -100, "", 0) == 0 && value.path[0] == 0 &&
        value.flags == 0 && value.dfd == -100,
        "preparation leaves empty-path semantics to resolver");
    check(sys_openat_nocancel(BSD_AT_FDCWD, NULL, BSD_O_RDONLY, 0) == -EFAULT,
        "open NULL pathname is EFAULT");
    check(sys_faccessat(BSD_AT_FDCWD, NULL, 0, 0) == -EFAULT,
        "access NULL pathname is EFAULT");
    check(sys_fchmodat(BSD_AT_FDCWD, NULL, 0600, 0) == -EFAULT,
        "chmod NULL pathname is EFAULT");
    check(sys_openat_nocancel(BSD_AT_FDCWD, "", BSD_O_RDONLY, 0) == -ENOENT &&
        sys_faccessat(BSD_AT_FDCWD, "", 0, 0) == -ENOENT &&
        sys_fchmodat(BSD_AT_FDCWD, "", 0600, 0) == -ENOENT,
        "actual operations retain empty-path ENOENT");
    munmap(guard, page * 2);
}

static void access_controls(int directory, const char* file)
{
    const int flags[] = {0, BSD_AT_EACCESS, BSD_AT_SYMLINK_NOFOLLOW,
        BSD_AT_EACCESS | BSD_AT_SYMLINK_NOFOLLOW};
    for (unsigned form = 0; form < sizeof(flags) / sizeof(flags[0]); ++form) {
        for (int mode = 0; mode < 8; ++mode) {
            int native = ((flags[form] & BSD_AT_EACCESS) ? AT_EACCESS : 0) |
                ((flags[form] & BSD_AT_SYMLINK_NOFOLLOW) ? AT_SYMLINK_NOFOLLOW : 0);
            long expected = syscall(SYS_faccessat2, directory, "file", mode, native);
            int error = errno;
            unsigned old_access = access_calls, old_access2 = access2_calls;
            long result = sys_faccessat(directory, "file", mode, flags[form]);
            check(result == (expected == 0 ? 0 : errno_linux_to_bsd(-error)),
                "documented mode/flag combination matches the native filesystem");
            check(last_access_flags == native &&
                access_calls == old_access + (native == 0) &&
                access2_calls == old_access2 + (native != 0),
                "native access operation uses the correct ABI and exact flag bits");
        }
    }
    check(sys_access(file, R_OK) == 0 && last_access_flags == 0,
        "access wrapper retains real-ID flagless semantics");
    check(sys_faccessat(directory, "dangling", F_OK, 0) == -ENOENT,
        "ordinary access follows dangling final symlink");
    check(sys_faccessat(directory, "dangling", F_OK, BSD_AT_SYMLINK_NOFOLLOW) == 0,
        "NOFOLLOW tests the dangling symlink itself");
    check(sys_faccessat(directory, "dangling", F_OK,
        BSD_AT_SYMLINK_NOFOLLOW | BSD_AT_EACCESS) == 0,
        "NOFOLLOW and EACCESS compose in the native call");
    unsigned before = access_calls + access2_calls;
    const int invalid[] = { BSD_AT_REMOVEDIR, BSD_AT_SYMLINK_FOLLOW, BSD_AT_REALDEV,
        BSD_AT_FDONLY, BSD_AT_SYMLINK_NOFOLLOW_ANY, BSD_AT_RESOLVE_BENEATH,
        BSD_AT_NODELETEBUSY, BSD_AT_UNIQUE, 0x40000000, -1 };
    for (unsigned i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i)
        check(sys_faccessat(directory, "file", F_OK, invalid[i]) == -EINVAL,
            "unsupported restriction or unrelated access flag is rejected");
    check(sys_faccessat(directory, "file", 8, 0) == -EINVAL &&
        sys_faccessat(directory, "file", -1, 0) == -EINVAL,
        "invalid access modes are rejected");
    check(access_calls + access2_calls == before,
        "invalid modes and flags issue no native access operation");
    missing_access2 = 1;
    for (unsigned i = 1; i < sizeof(flags) / sizeof(flags[0]); ++i)
        check(sys_faccessat(directory, "file", F_OK, flags[i]) == -45,
            "required unavailable faccessat2 reports Darwin ENOTSUP");
    check(sys_faccessat(directory, "file", F_OK, 0) == 0,
        "flagless access still works without faccessat2");
    missing_access2 = 0;
    check(sys_faccessat(-1, "file", 0, 0) == -EBADF,
        "relative access validates its directory descriptor");
    check(sys_faccessat(-1, file, R_OK, BSD_AT_EACCESS) == 0,
        "absolute access ignores an invalid directory descriptor");
    int hidden = openat(directory, "hidden", O_RDONLY | O_DIRECTORY);
    check(hidden >= 0 && fchmod(hidden, 0) == 0, "deny native ancestor search");
    check(sys_faccessat(directory, "hidden/inside", R_OK, 0) == -EACCES &&
        sys_faccessat(directory, "hidden/inside", R_OK, BSD_AT_EACCESS) == -EACCES,
        "both native identity selections preserve ancestor-search denial");
    check(fchmod(hidden, 0700) == 0, "restore private fixture directory");
    close(hidden);
}

static void open_mode_controls(int directory)
{
    long fd = sys_openat_nocancel(directory, "file", BSD_O_RDONLY | BSD_O_CLOEXEC, 0);
    char byte = 0;
    check(fd >= 0 && read(fd, &byte, 1) == 1 && byte == 'x' &&
        (fcntl(fd, F_GETFD) & FD_CLOEXEC), "ordinary open retains native bytes and CLOEXEC");
    if (fd >= 0) close(fd);
    check(sys_openat_nocancel(directory, "link", BSD_O_RDONLY | BSD_O_NOFOLLOW, 0) == -62,
        "open NOFOLLOW retains Darwin ELOOP");
    check(sys_openat_nocancel(directory, "dangling", BSD_O_CREAT | BSD_O_EXCL | BSD_O_RDWR,
        0600) == -EEXIST, "exclusive create retains final symlink EEXIST");
    struct stat st;
    check(fstatat(directory, "missing", &st, 0) == -1 && errno == ENOENT,
        "exclusive create does not create dangling symlink target");
    fd = sys_openat_nocancel(directory, "created", BSD_O_CREAT | BSD_O_EXCL | BSD_O_RDWR, 0600);
    check(fd >= 0 && fstat(fd, &st) == 0 && (st.st_mode & 0777) == 0600,
        "ordinary create keeps requested native mode");
    if (fd >= 0) close(fd);
    check(sys_fchmodat(directory, "file", 0640, 0) == 0 &&
        fstatat(directory, "file", &st, 0) == 0 && (st.st_mode & 0777) == 0640,
        "ordinary chmod still mutates the resolved native target");
    canceled = 1;
    check(sys_openat(directory, "file", BSD_O_RDONLY, 0) == -EINTR,
        "cancelable entry retains its cancellation point");
    canceled = 0;
    unlinkat(directory, "created", 0);
}

int main(void)
{
    alarm(15);
    if (geteuid() == 0) {
        fprintf(stderr, "BLOCKED: access-denial controls require an ordinary native caller\n");
        return 2;
    }
    if (syscall(SYS_faccessat2, AT_FDCWD, "/", F_OK, 0) != 0) {
        fprintf(stderr, "BLOCKED: actual faccessat2 unavailable\n");
        return 2;
    }
    int root = open("/", O_RDONLY | O_DIRECTORY);
    if (root < 0 || __darling_vchroot(root) != 0) abort();
    close(root);
    char path[] = "/tmp/darling-shared-path.XXXXXX";
    if (!mkdtemp(path)) abort();
    int directory = open(path, O_RDONLY | O_DIRECTORY);
    if (directory < 0) abort();
    int file = openat(directory, "file", O_CREAT | O_EXCL | O_RDWR, 0600);
    if (file < 0 || write(file, "x", 1) != 1) abort();
    close(file);
    if (symlinkat("file", directory, "link") ||
        symlinkat("missing", directory, "dangling") || mkdirat(directory, "hidden", 0700)) abort();
    int inside = openat(directory, "hidden/inside", O_CREAT | O_EXCL | O_RDWR, 0600);
    if (inside < 0) abort();
    close(inside);
    char file_path[256];
    snprintf(file_path, sizeof(file_path), "%s/file", path);
    input_controls();
    access_controls(directory, file_path);
    open_mode_controls(directory);
    check(unlinkat(directory, "hidden/inside", 0) == 0 &&
        unlinkat(directory, "hidden", AT_REMOVEDIR) == 0 &&
        unlinkat(directory, "file", 0) == 0 && unlinkat(directory, "link", 0) == 0 &&
        unlinkat(directory, "dangling", 0) == 0, "remove native test objects");
    close(directory);
    check(rmdir(path) == 0, "remove private fixture directory");
    printf("shared pathname operations: %u checks, %u failures\n", checks, failures);
    int mount_result = shared_path_mount_controls();
    return failures ? 1 : mount_result;
}
