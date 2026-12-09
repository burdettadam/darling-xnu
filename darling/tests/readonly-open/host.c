/* Actual public wrapper bodies; transport and path preparation are controlled
 * fixtures. Native descriptor and close operations use owned Linux objects. */
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <signal.h>
#include <unistd.h>
#include <_libkernel_init.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/conversion/fcntl/fcntl.h>
#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/common/guarded/table.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_descriptor.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_guest_file.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/open.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/openat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/fcntl.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/fstat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/read.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/pread.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/readv.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/preadv.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/dup.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/dup2.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/lseek.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/write.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/writev.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/pwrite.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/pwritev.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/sendmsg.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/sendto.h>

static unsigned checks, failures, captures, routes, opens, acquisitions, releases, native_calls;
static uint32_t namespace_route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
static uint32_t descriptor_route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
static uint32_t final_policy;
static int route_error, open_error, capture_error, acquire_error, descriptor_limit = -1;
static int last_received = -1, last_captured = -1, readers[64], reader_count, recorded_flags;
static char captured_path[4096];
static char* mutate_path;
static int bpf_expected = -1, bpf_observed = -1;
static uint64_t position;
static int cancellation;
static long copy_limit = -1;
_libkernel_functions_t _libkernel_functions;
volatile int bpf_device_fd_count;

static void check(int okay, const char* label)
{
    ++checks;
    if (!okay) { ++failures; fprintf(stderr, "FAIL: %s\n", label); }
}
static long bsd(int error) { return errno_linux_to_bsd(error); }
void* _pthread_getspecific_direct(unsigned long key) { return NULL; }
void _pthread_setspecific_direct(unsigned long key, void* value) { }
long native_sysconf(int name) { return name == 30 ? 4096 : -1; }
int pthread_testcancel_presyscall(void) { return cancellation; }
long linux_syscall(long a, long b, long c, long d, long e, long f, int number)
{
    ++native_calls;
    long result = syscall(number, a, b, c, d, e, f);
    return result < 0 ? -errno : result;
}
long pthread_cancelable_syscall_restart(long a, long b, long c, long d, long e, long f, int number)
{ return linux_syscall(a, b, c, d, e, f, number); }
int guard_table_check(int fd, guard_flags_t flags) { return 0; }
void bpf_device_close(int fd) { }
void bpf_device_dup(int oldfd, int newfd) { }
int bpf_device_read(int fd, void* memory, size_t length, long* result)
{
    if (bpf_expected < 0) return 0;
    bpf_observed = fd; *result = fd == bpf_expected ? 3 : -EBADF; return 1;
}
int bpf_device_write(int fd, const void* memory, size_t length, long* result) { return 0; }
int bpf_device_stat(int fd, unsigned* mode, int* device) { return 0; }
int bpf_device_minor(const char* path) { return -1; }
long bpf_device_open(int minor, int flags) { abort(); }
void nosigpipe_close(int fd) { }
void nosigpipe_dup(int from, int to) { }
int nosigpipe_get(int fd) { return 0; }
long nosigpipe_set(int fd, int on) { return 0; }
void select_fd_closed(int fd) { }
void sockopt_extra_closed(int fd) { }
long __real_ioctl(int fd, int command, void* argument) { return -ENOTTY; }
void __simple_printf(const char* format, ...) { abort(); }
void __simple_kprintf(const char* format, ...) { abort(); }
void __simple_abort(void) { abort(); }
int __simple_sprintf(char* output, const char* format, ...)
{ va_list args; va_start(args, format); int count = vsprintf(output, format, args); va_end(args); return count; }
int dserver_rpc_console_open(int* output) { return -EOPNOTSUPP; }
int dserver_rpc_cs_verify_image(int fd, uint64_t start, uint32_t* status, uint32_t* flags,
    uint64_t* limit, uint32_t* page, bool* library) { return -EOPNOTSUPP; }
uint32_t cs_own_policy(void) { return 0; }
long darling_fstore_passthrough(int fd, unsigned long command, void* data) { return bsd(-EOPNOTSUPP); }
long fdpath(int fd, void* output, unsigned long maximum) { return -EOPNOTSUPP; }
long sys_getuid(void) { return 1000; }
long sys_getgid(void) { return 1000; }
long sys_sendto(int fd, const void* memory, unsigned long length, int flags, const void* address, int size)
{ return -38; /* Darwin ENOTSOCK */ }
long sys_sendto_nocancel(int fd, const void* memory, unsigned long length, int flags, const void* address, int size)
{ return sys_sendto(fd, memory, length, flags, address, size); }
long sys_sendmsg(int fd, const struct bsd_msghdr* message, int flags) { return -38; }
long sys_sendmsg_nocancel(int fd, const struct bsd_msghdr* message, int flags) { return -38; }
int atfd(int fd) { return fd == BSD_AT_FDCWD ? LINUX_AT_FDCWD : fd; }
int vchroot_prepare(struct vchroot_expand_args* args, int fd, const char* path, unsigned flags)
{
    if (!path) return -EFAULT;
    size_t length = strlen(path);
    if (length >= sizeof(args->path)) return -ENAMETOOLONG;
    memcpy(args->path, path, length + 1); args->dfd = fd; args->flags = flags; return 0;
}
int vchroot_expand(struct vchroot_expand_args* args) { return 0; }
int nofile_limit_exceeded(int fd) { return descriptor_limit >= 0 && fd >= descriptor_limit; }
long nofile_limit_check_new(long fd)
{
    if (fd < 0 || !nofile_limit_exceeded(fd)) return fd;
    close(fd); return bsd(-EMFILE);
}
long darling_copyinstr(char* output, const char* input, size_t capacity, size_t page)
{
    ++captures;
    if (capture_error) return capture_error;
    if (!input) return -EFAULT;
    if (page != 4096) return -EINVAL;
    size_t length = strlen(input);
    if (length >= capacity) return -ENAMETOOLONG;
    memcpy(output, input, length + 1); return (long)length;
}
long darling_copyout_counted(void* output, const void* source, size_t count)
{
    if (!output) return -EFAULT;
    if (copy_limit >= 0 && (size_t)copy_limit < count) count = (size_t)copy_limit;
    memcpy(output, source, count); return (long)count;
}
int darling_readonly_file_route(uint32_t* route)
{
    ++routes;
    if (mutate_path) { strcpy(mutate_path, "changed"); mutate_path = NULL; }
    *route = namespace_route; return route_error;
}
int darling_readonly_native_path(void)
{
    if (route_error) return route_error;
    return namespace_route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE ? 0 : -EOPNOTSUPP;
}
int darling_readonly_open_cwd(const char* path, size_t length, uint32_t policy,
    struct darling_readonly_operand* operand, struct darling_readonly_metadata* metadata)
{
    ++opens;
    if (open_error) return open_error;
    if (operand->fd != -1 || length >= sizeof(captured_path) || strlen(path) != length || reader_count == 64) abort();
    memcpy(captured_path, path, length + 1); final_policy = policy;
    int pair[2]; if (pipe2(pair, O_CLOEXEC)) abort();
    readers[reader_count++] = pair[0]; last_received = pair[1];
    operand->fd = pair[1]; operand->route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
    *metadata = (struct darling_readonly_metadata){ .kind = DSERVER_READONLY_FILESYSTEM_KIND_REGULAR, .mode = 0444 };
    return 0;
}
int darling_readonly_acquire_dispatch_minimum(int fd, int minimum, struct darling_readonly_operand* operand)
{
    ++acquisitions;
    if (operand->fd != -1) abort();
    if (acquire_error) return acquire_error;
    int owned = fcntl(fd, F_DUPFD_CLOEXEC, minimum);
    if (owned < 0) return -errno;
    last_captured = owned; operand->fd = owned; operand->route = descriptor_route; return 0;
}
int darling_readonly_acquire_dispatch(int fd, struct darling_readonly_operand* operand)
{ return darling_readonly_acquire_dispatch_minimum(fd, 0, operand); }
int darling_readonly_acquire(int fd, struct darling_readonly_operand* operand)
{ return darling_readonly_acquire_dispatch(fd, operand); }

static struct { uint64_t device, inode; } owned_pipes[4];
static unsigned owned_pipe_count;
#if defined(DARLING_TEST_STARTUP_PIPE_STREAMS) && !defined(VARIANT_DYLD)
static void register_pipe(int fd)
{
    struct linux_stat status;
    if (syscall(SYS_fstat, fd, &status) || owned_pipe_count == 4) abort();
    owned_pipes[owned_pipe_count].device = status.st_dev;
    owned_pipes[owned_pipe_count++].inode = status.st_ino;
}
#endif
int darling_readonly_classify_owned_pipe(int fd, uint32_t* route, uint32_t* access)
{
    if (acquire_error) return acquire_error;
    struct linux_stat status;
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || syscall(SYS_fstat, fd, &status)) return -errno;
    if ((flags & O_PATH) || !S_ISFIFO(status.st_mode)) return -EOPNOTSUPP;
    for (unsigned i = 0; i < owned_pipe_count; ++i) {
        if (owned_pipes[i].device == status.st_dev && owned_pipes[i].inode == status.st_ino) {
            *route = DSERVER_READONLY_FILESYSTEM_ROUTE_OWNED_PIPE;
            *access = (flags & O_ACCMODE) == O_RDONLY ? DSERVER_READONLY_FILESYSTEM_ACCESS_READ :
                DSERVER_READONLY_FILESYSTEM_ACCESS_WRITE;
            return 0;
        }
    }
    return -EBADF;
}
int darling_readonly_acquire_owned_pipe(int fd, int minimum, struct darling_readonly_operand* operand)
{
    ++acquisitions;
    if (operand->fd != -1) abort();
    int owned = fcntl(fd, F_DUPFD_CLOEXEC, minimum);
    if (owned < 0) return -errno;
    last_captured = owned;
    uint32_t route = UINT32_MAX, access = UINT32_MAX;
    int error = darling_readonly_classify_owned_pipe(owned, &route, &access);
    if (error) { close(owned); return error; }
    operand->fd = owned; operand->route = route; return 0;
}
int darling_readonly_regular_stat(const struct darling_readonly_operand* operand,
    struct darling_recorded_regular_stat* output)
{
    *output = (struct darling_recorded_regular_stat){ .present = DARLING_RECORDED_STAT_BASE,
        .device = 301, .inode = 25, .links = 1, .size = 42, .blocks512 = 8, .block_size = 4096,
        .uid = 701, .gid = 702, .permissions = 0400, .generation = 57 };
    return 0;
}
void darling_readonly_release(struct darling_readonly_operand* operand)
{
    ++releases;
    if (operand->fd >= 0) close(operand->fd);
    operand->fd = -1; operand->route = UINT32_MAX;
}
int darling_readonly_get_status_flags(const struct darling_readonly_operand* operand, int* output)
{ *output = recorded_flags; return 0; }
int darling_readonly_set_status_flags(const struct darling_readonly_operand* operand, int flags)
{ if (flags & ~BSD_O_APPEND) return -EOPNOTSUPP; recorded_flags = flags; return 0; }
int darling_readonly_seek(const struct darling_readonly_operand* operand, int64_t offset, int origin, uint64_t* result)
{
    if (origin < 0 || origin > 2 || offset < 0) return -EINVAL;
    position = origin == 1 ? position + (uint64_t)offset : (uint64_t)offset; *result = position; return 0;
}
#if defined(DARLING_TEST_PUBLIC_FILE_OPEN) && !defined(VARIANT_DYLD)
static long native_error(int fd, void* context) { return -62; }
#endif

static int child_passed(pid_t child)
{
    int status;
    while (waitpid(child, &status, 0) < 0) if (errno != EINTR) abort();
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static int one_free_slot(int fd, int command)
{
    pid_t child = fork();
    if (child < 0) abort();
    if (child == 0) {
        struct rlimit limit;
        if (fd >= 64 || getrlimit(RLIMIT_NOFILE, &limit) || limit.rlim_max < 64) _exit(2);
        limit.rlim_cur = 64;
        if (setrlimit(RLIMIT_NOFILE, &limit)) _exit(2);
        int last = -1, next;
        while ((next = dup(fd)) >= 0) last = next;
        if (errno != EMFILE || last < 0 || close(last)) _exit(2);
        long actual = command < 0 ? sys_dup(fd) : sys_fcntl_nocancel(fd, command, 0);
        _exit(actual == last && (command != 67 || fcntl((int)actual, F_GETFD) == FD_CLOEXEC) ? 0 : 1);
    }
    return child_passed(child);
}

static int parent_lock_observed(int fd)
{
    pid_t owner = getpid(), child = fork();
    if (child < 0) abort();
    if (child == 0) {
        struct flock lock = { .l_type = F_WRLCK, .l_whence = SEEK_SET };
        _exit(fcntl(fd, F_GETLK, &lock) == 0 && lock.l_type == F_WRLCK && lock.l_pid == owner ? 0 : 1);
    }
    return child_passed(child);
}

static void native_parity(int fd)
{
    unsigned before = acquisitions;
    int expected = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    if (expected < 0 || close(expected)) abort();
    int actual = (int)sys_dup(fd);
    check(actual == expected, "Native dup returns the lowest free descriptor");
    if (actual >= 0) close(actual);
    expected = fcntl(fd, F_DUPFD_CLOEXEC, 7);
    if (expected < 0 || close(expected)) abort();
    actual = (int)sys_fcntl_nocancel(fd, F_DUPFD, 7);
    check(actual == expected, "Native F_DUPFD preserves the requested minimum and lowest slot");
    if (actual >= 0) close(actual);
    check(one_free_slot(fd, -1) && one_free_slot(fd, F_DUPFD) && one_free_slot(fd, 67),
        "Native duplication needs only one available descriptor slot");

    struct bsd_flock lock = { .l_type = 3 /* Darwin F_WRLCK */, .l_whence = SEEK_SET };
    check(sys_fcntl_nocancel(fd, 8 /* Darwin F_SETLK */, (long)&lock) == 0 && parent_lock_observed(fd),
        "Native F_SETLK remains installed after its wrapper returns");
    char bytes[8];
    struct iovec vector = { bytes, sizeof(bytes) };
    struct stat narrow;
    darling_stat64_t wide;
    check(sys_lseek(fd, 0, SEEK_SET) == 0 && sys_read_nocancel(fd, bytes, sizeof(bytes)) == 8 &&
        sys_pread_nocancel(fd, bytes, sizeof(bytes), 0) == 8 && sys_lseek(fd, 0, SEEK_SET) == 0 &&
        sys_readv_nocancel(fd, &vector, 1) == 8 && sys_preadv_nocancel(fd, &vector, 1, 0) == 8 &&
        sys_fstat(fd, &narrow) == 0 && sys_fstat64(fd, &wide) == 0 &&
        sys_fcntl_nocancel(fd, F_GETFL, 0) == BSD_O_RDWR && parent_lock_observed(fd),
        "Native read metadata status and seek preserve existing record locks");
    check(sys_fcntl_nocancel(fd, 9 /* Darwin F_SETLKW */, (long)&lock) == 0 && parent_lock_observed(fd),
        "Native F_SETLKW remains installed after its wrapper returns");
    struct flock unlock = { .l_type = F_UNLCK, .l_whence = SEEK_SET };
    if (fcntl(fd, F_SETLK, &unlock)) abort();

    bpf_device_fd_count = 1; bpf_expected = fd;
    check(sys_read_nocancel(fd, bytes, sizeof(bytes)) == 3 && bpf_observed == fd && acquisitions == before,
        "Native subsystem callbacks retain the original slot without temporary aliases");
    bpf_device_fd_count = 0; bpf_expected = -1;
}

#if defined(DARLING_TEST_STARTUP_PIPE_STREAMS) && !defined(VARIANT_DYLD)
/* POSIX descriptor/pipe contracts, executed through the real wrappers and
 * native endpoints. The controlled admission peer is not a Server witness. */
static void startup_pipe_controls(int regular)
{
    int ends[2], unrelated[2];
    if (pipe2(ends, O_CLOEXEC) || pipe2(unrelated, O_CLOEXEC)) abort();
    register_pipe(ends[0]);
    namespace_route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
    char bytes[16] = {0};
    check(sys_write_nocancel(ends[1], "owned", 5) == 5 &&
        sys_read_nocancel(ends[0], bytes, sizeof(bytes)) == 5 && !memcmp(bytes, "owned", 5),
        "admitted pipe scalar I/O uses the actual endpoint bytes");
    check(sys_read_nocancel(ends[1], bytes, 1) == bsd(-EBADF) &&
        sys_write_nocancel(ends[0], "x", 1) == bsd(-EBADF),
        "native endpoint direction remains enforced");
    struct stat narrow;
    darling_stat64_t wide;
    check(sys_fstat(ends[0], &narrow) == 0 && sys_fstat64(ends[1], &wide) == 0 &&
        S_ISFIFO(narrow.st_mode) && S_ISFIFO(wide.st_mode) && narrow.st_ino == wide.st_ino &&
        narrow.st_dev == wide.st_dev, "both exported stat layouts identify the same native pipe");
    copy_limit = 16;
    check(sys_fstat64(ends[0], &wide) == bsd(-EFAULT), "pipe metadata keeps counted guest output delivery");
    copy_limit = -1;
    check(sys_fcntl_nocancel(ends[0], F_GETFL, 0) == BSD_O_RDONLY &&
        sys_fcntl_nocancel(ends[1], F_GETFL, 0) == BSD_O_WRONLY,
        "pipe status preserves native read and write modes");
    int expected = dup(ends[1]);
    if (expected < 0 || close(expected)) abort();
    int alias = (int)sys_dup(ends[1]);
    check(alias == expected && fcntl(alias, F_GETFD) == 0,
        "pipe dup returns the lowest available slot without CLOEXEC");
    int cloexec = (int)sys_fcntl_nocancel(alias, 67 /* F_DUPFD_CLOEXEC */, 32);
    check(cloexec >= 32 && fcntl(cloexec, F_GETFD) == FD_CLOEXEC,
        "pipe F_DUPFD_CLOEXEC preserves the requested minimum and atomic flag");
    check(one_free_slot(alias, -1) && one_free_slot(alias, F_DUPFD) && one_free_slot(alias, 67),
        "pipe duplication consumes only the one available alias slot");
    check(sys_fcntl_nocancel(alias, F_SETFL, BSD_O_NONBLOCK) == 0 &&
        (sys_fcntl_nocancel(ends[1], F_GETFL, 0) & BSD_O_NONBLOCK) &&
        sys_fcntl_nocancel(cloexec, F_SETFL, 0) == 0 &&
        !(sys_fcntl_nocancel(alias, F_GETFL, 0) & BSD_O_NONBLOCK),
        "pipe status flags remain shared across aliases");
    check(sys_fcntl_nocancel(alias, F_SETFD, FD_CLOEXEC) == 0 &&
        sys_fcntl_nocancel(alias, F_GETFD, 0) == FD_CLOEXEC &&
        sys_dup2(alias, alias) == alias && fcntl(alias, F_GETFD) == FD_CLOEXEC &&
        sys_fcntl_nocancel(alias, F_SETFD, 0) == 0 && fcntl(cloexec, F_GETFD) == FD_CLOEXEC,
        "same-slot dup2 preserves flags and per-alias CLOEXEC can change independently");
    int destination = dup(unrelated[1]);
    if (destination < 0) abort();
    check(sys_dup2(alias, destination) == destination && fcntl(destination, F_GETFD) == 0 &&
        sys_write_nocancel(destination, "d", 1) == 1 && sys_read_nocancel(ends[0], bytes, 1) == 1 && bytes[0] == 'd',
        "dup2 replaces an occupied slot with the admitted pipe and clears CLOEXEC");
    int free_slot = dup(alias);
    if (free_slot < 0 || close(free_slot)) abort();
    check(sys_dup2(alias, free_slot) == free_slot && fcntl(free_slot, F_GETFD) == 0 &&
        sys_write_nocancel(free_slot, "c", 1) == 1 && sys_read_nocancel(ends[0], bytes, 1) == 1 && bytes[0] == 'c',
        "a capture occupying the requested dup2 destination remains owned after return");
    struct iovec vectors[2] = { { (void*)"a", 1 }, { (void*)"b", 1 } };
    struct iovec output = { bytes, 2 };
    check(sys_writev_nocancel(alias, vectors, 2) == 2 && sys_readv_nocancel(ends[0], &output, 1) == 2 &&
        !memcmp(bytes, "ab", 2), "vector pipe I/O reuses native endpoints");
    check(sys_lseek(ends[0], 0, SEEK_SET) == bsd(-ESPIPE) &&
        sys_pread_nocancel(ends[0], bytes, 1, 0) == bsd(-ESPIPE) &&
        sys_preadv_nocancel(ends[0], &output, 1, 0) == bsd(-ESPIPE) &&
        sys_pwrite_nocancel(alias, "x", 1, 0) == bsd(-ESPIPE) &&
        sys_pwritev_nocancel(alias, vectors, 1, 0) == bsd(-ESPIPE),
        "owned pipes retain native nonseekable positional I/O semantics");
    check(sys_read_nocancel(unrelated[0], bytes, 0) == bsd(-EBADF) &&
        sys_write_nocancel(unrelated[1], "", 0) == bsd(-EBADF) &&
        sys_read_nocancel(regular, bytes, 0) == bsd(-EOPNOTSUPP),
        "unrelated pipe and non-pipe classes gain no data route even for zero length");
    acquire_error = -ESTALE;
    check(sys_read_nocancel(ends[0], bytes, 0) == bsd(-ESTALE) &&
        fcntl(last_captured, F_GETFD) == -1 && errno == EBADF,
        "failed typed admission releases the capture without native data dispatch");
    acquire_error = 0;
    check(sys_close_nocancel(ends[1]) == 0 && sys_write_nocancel(alias, "s", 1) == 1 &&
        sys_read_nocancel(ends[0], bytes, 1) == 1 && bytes[0] == 's',
        "closing the original writer preserves its live aliases");
    sys_close_nocancel(alias); sys_close_nocancel(cloexec);
    sys_close_nocancel(destination); sys_close_nocancel(free_slot);
    check(sys_read_nocancel(ends[0], bytes, 1) == 0,
        "the final writer close exposes EOF with no retained endpoint left by a wrapper");
    int old = ends[0];
    if (sys_close_nocancel(old) || dup2(unrelated[0], old) != old) abort();
    check(sys_read_nocancel(old, bytes, 0) == bsd(-EBADF),
        "reusing an admitted descriptor number does not admit a different pipe");
    close(old); close(unrelated[0]); close(unrelated[1]);
    if (pipe2(ends, O_CLOEXEC)) abort();
    register_pipe(ends[0]);
    void (*prior)(int) = signal(SIGPIPE, SIG_IGN);
    close(ends[0]);
    check(sys_write_nocancel(ends[1], "x", 1) == bsd(-EPIPE),
        "final reader close exposes native EPIPE without a retained read endpoint");
    signal(SIGPIPE, prior); close(ends[1]);
}
#endif

int main(void)
{
    int native = (int)syscall(SYS_memfd_create, "readonly-open-fixture", 1);
    if (native < 0 || write(native, "original", 8) != 8 || lseek(native, 0, SEEK_SET)) return 2;
    char bytes[16] = {0};
    struct iovec vector = { bytes, 8 };
#if defined(DARLING_TEST_STARTUP_PIPE_STREAMS) && !defined(VARIANT_DYLD)
    (void)vector;
    startup_pipe_controls(native);
#elif defined(DARLING_TEST_PUBLIC_FILE_OPEN) && !defined(VARIANT_DYLD)
    char path[32] = "relative";
    mutate_path = path;
    int file = (int)sys_open_nocancel(path, BSD_O_CLOEXEC | BSD_O_NOFOLLOW, 0);
    check(file >= 0 && !strcmp(captured_path, "relative") && !strcmp(path, "changed") &&
        captures == 1 && routes == 1 && opens == 1 && !native_calls &&
        final_policy == DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT && (fcntl(file, F_GETFD) & FD_CLOEXEC),
        "public open captures once and publishes an owned CLOEXEC alias");
    unsigned before = opens;
    check(sys_openat_nocancel(123, "relative", BSD_O_CLOEXEC, 0) == bsd(-EOPNOTSUPP) && opens == before,
        "relative numeric directory input remains unsupported");
    int absolute = (int)sys_openat_nocancel(-55, "/absolute", BSD_O_CLOEXEC, 0);
    check(absolute >= 0 && !strcmp(captured_path, "/absolute"), "absolute openat ignores its directory input");
    check(sys_close_nocancel(absolute) == 0 && fcntl(absolute, F_GETFD) == -1,
        "ordinary native close closes the public lease alias");
    before = opens;
    check(sys_open_nocancel("relative", 0, 0) == bsd(-EOPNOTSUPP) &&
        sys_open_nocancel("relative", BSD_O_CLOEXEC | BSD_O_CREAT, 0600) == bsd(-EOPNOTSUPP) && opens == before,
        "unimplemented flags are never silently changed");
    before = routes;
    check(sys_open_nocancel(NULL, BSD_O_CLOEXEC, 0) == bsd(-EFAULT) &&
        sys_open_nocancel("", BSD_O_CLOEXEC, 0) == bsd(-ENOENT) && routes == before,
        "input refusal precedes namespace selection");
    capture_error = -EFAULT;
    check(sys_open_nocancel("relative", BSD_O_CLOEXEC, 0) == bsd(-EFAULT) && routes == before,
        "pathname copy failure sends no request");
    capture_error = 0; route_error = -ESTALE; before = opens;
    check(sys_open_nocancel("relative", BSD_O_CLOEXEC, 0) == bsd(-ESTALE) && opens == before,
        "namespace refusal never falls through to native open");
    route_error = 0; open_error = -EACCES;
    check(sys_open_nocancel("relative", BSD_O_CLOEXEC, 0) == bsd(-EACCES), "managed open error is converted once");
    open_error = 0; descriptor_limit = 0; unsigned retired = releases;
    check(sys_open_nocancel("relative", BSD_O_CLOEXEC, 0) == bsd(-EMFILE) && releases == retired + 1 &&
        fcntl(last_received, F_GETFD) == -1, "descriptor limit refusal releases only the unpublished alias");
    descriptor_limit = -1;
    memset(bytes, 0x5a, sizeof(bytes)); before = native_calls;
    check(sys_read_nocancel(file, bytes, 8) == bsd(-EOPNOTSUPP) &&
        sys_pread_nocancel(file, bytes, 8, 0) == bsd(-EOPNOTSUPP) &&
        sys_readv_nocancel(file, &vector, 1) == bsd(-EOPNOTSUPP) &&
        sys_preadv_nocancel(file, &vector, 1, 0) == bsd(-EOPNOTSUPP) && native_calls == before && bytes[0] == 0x5a,
        "all scalar and vector read families refuse without delivery");
    check(sys_read_nocancel(file, NULL, 0) == bsd(-EOPNOTSUPP), "zero-byte read does not admit a missing data path");
    check(sys_read_nocancel(-1, bytes, 8) == bsd(-EBADF), "invalid input descriptor fails acquisition");
    check(sys_dup(file) == bsd(-EOPNOTSUPP) && sys_dup2(file, file) == file &&
        sys_dup2(file, native) == bsd(-EOPNOTSUPP), "non-CLOEXEC duplication and slot replacement remain unimplemented");
    int minimum = fcntl(file, F_DUPFD_CLOEXEC, 7);
    if (minimum < 0 || close(minimum)) abort();
    int alias = (int)sys_fcntl_nocancel(file, 67 /* Darwin F_DUPFD_CLOEXEC */, minimum);
    check(alias == minimum && alias != file && (fcntl(alias, F_GETFD) & FD_CLOEXEC),
        "Managed CLOEXEC duplication returns the lowest slot at its requested minimum");
    check(one_free_slot(file, 67), "Managed CLOEXEC duplication needs only one available slot");
    before = acquisitions;
    descriptor_limit = minimum;
    check(sys_fcntl_nocancel(file, 67, -1) == bsd(-EINVAL) &&
        sys_fcntl_nocancel(file, 67, minimum) == bsd(-EINVAL) && acquisitions == before,
        "Managed duplication validates the minimum before allocating an alias");
    descriptor_limit = 1; retired = releases;
    check(sys_fcntl_nocancel(file, 67, 0) == bsd(-EMFILE) && releases == retired + 1 &&
        fcntl(last_captured, F_GETFD) == -1,
        "Managed duplication limit failure closes only its unpublished captured alias");
    descriptor_limit = -1;
    check(sys_close_nocancel(file) == 0 && fcntl(alias, F_GETFD) >= 0, "closing one alias keeps the other alive");
    check(sys_fcntl_nocancel(alias, F_GETFL, 0) == 0 &&
        sys_fcntl_nocancel(alias, F_SETFL, BSD_O_APPEND) == 0 &&
        sys_fcntl_nocancel(alias, F_GETFL, 0) == BSD_O_APPEND,
        "status flags come from the logical description");
    before = native_calls;
    check(sys_fcntl_nocancel(alias, F_SETFD, 0) == bsd(-EOPNOTSUPP) &&
        sys_fcntl_nocancel(alias, F_SETFD, 8) == bsd(-EINVAL) && native_calls == before,
        "selected profile preserves CLOEXEC and refuses unsupported descriptor flag bits");
    check(sys_fcntl_nocancel(alias, F_GETFD, 0) == FD_CLOEXEC,
        "descriptor flags describe the actual native alias");
    struct stat narrow;
    darling_stat64_t wide;
    check(sys_fstat(alias, &narrow) == 0 && sys_fstat64(alias, &wide) == 0 &&
        narrow.st_dev == 301 && narrow.st_ino == 25 && narrow.st_size == 42 &&
        wide.st_dev == 301 && wide.st_ino == 25 && wide.st_size == 42 &&
        S_ISREG(narrow.st_mode) && S_ISREG(wide.st_mode), "public fstat layouts project the same logical file");
    copy_limit = 16;
    check(sys_fstat64(alias, &wide) == bsd(-EFAULT), "public metadata reports incomplete output delivery");
    copy_limit = -1;
    check(sys_lseek(alias, 7, SEEK_SET) == 7 && sys_lseek(alias, 3, SEEK_CUR) == 10,
        "seek reuses the logical shared cursor");
    check(sys_close_nocancel(alias) == 0, "public close needs no source admission");
    descriptor_route = DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE;
    namespace_route = DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE;
    acquire_error = -ESTALE; before = acquisitions;
    check(sys_read_nocancel(native, bytes, 8) == 8 && !memcmp(bytes, "original", 8) && acquisitions == before,
        "explicit Legacy Native selection invokes the original callback before descriptor capture");
    acquire_error = 0;
    check(darling_readonly_descriptor_dispatch_bsd(native, DARLING_READONLY_FD_NATIVE_ONLY,
        0, native_error, NULL) == -62 &&
        darling_readonly_descriptor_dispatch_bsd(native, DARLING_READONLY_FD_SET_DESCRIPTOR_FLAGS,
        8, native_error, NULL) == -62, "native BSD errno and descriptor flag callback contract are preserved");
    route_error = -ESTALE; before = native_calls;
    check(sys_read_nocancel(native, bytes, 1) == bsd(-ESTALE) && native_calls == before,
        "namespace refusal never retries on the native path");
    route_error = 0;
#else
    check(sys_read_nocancel(native, bytes, 8) == 8 && !memcmp(bytes, "original", 8), "ordinary read stays native");
    check(sys_pread_nocancel(native, bytes, 4, 0) == 4 && !memcmp(bytes, "orig", 4), "ordinary pread stays native");
    check(sys_lseek(native, 0, SEEK_SET) == 0 && sys_readv_nocancel(native, &vector, 1) == 8,
        "ordinary vector read and seek stay native");
    int alias = (int)sys_dup(native);
    check(alias >= 0 && sys_close_nocancel(alias) == 0, "ordinary aliases use native dup and close");
    check(!captures && !routes && !acquisitions && !opens, "default and dyld do not use new admission helpers");
    struct stat narrow;
    darling_stat64_t wide;
    check(sys_fstat(native, &narrow) == 0 && sys_fstat64(native, &wide) == 0 &&
        narrow.st_size == 8 && wide.st_size == 8, "ordinary fstat layouts stay native");
    check(sys_fcntl_nocancel(native, F_GETFL, 0) == BSD_O_RDWR, "ordinary fcntl stays native");
#endif
    namespace_route = DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE;
    native_parity(native);
    check(sys_fcntl_nocancel(native, F_SETFD, FD_CLOEXEC) == 0 &&
        sys_fcntl_nocancel(native, F_SETFD, FD_CLOEXEC | 8) == bsd(-EINVAL) &&
        fcntl(native, F_GETFD) == FD_CLOEXEC,
        "Native descriptor flag arguments retain the native callback contract");
    int opened = (int)sys_open_nocancel("/dev/null", 0, 0);
    check(opened >= 0 && sys_close_nocancel(opened) == 0, "native open retains its ordinary flag contract");
    unsigned before_cancel = native_calls;
    cancellation = 1;
    check(sys_read(native, bytes, 1) == -EINTR && native_calls == before_cancel,
        "existing presyscall cancellation still precedes dispatch");
    close(native);
    for (int index = 0; index < reader_count; ++index) close(readers[index]);
    printf("public open candidate: %u checks, %u failures\n", checks, failures);
    return failures ? 1 : 0;
}
