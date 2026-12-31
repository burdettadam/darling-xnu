/* Actual public wrapper bodies; transport and path preparation are controlled
 * fixtures. Native descriptor and close operations use owned Linux objects. */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <signal.h>
#include <unistd.h>
#include <time.h>
#include <darling/emulation/xnu_syscall/mach/impl/mach_time.h>
#include <darling/emulation/linux_premigration/ext/darling-nanosleep.h>
#include <_libkernel_init.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/common/bsdthread/per_thread_wd.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/conversion/fcntl/fcntl.h>
#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/common/guarded/table.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_descriptor.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/fdpath.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/nosigpipe.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_guest_file.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/open.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/openat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/fcntl.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/fstat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/fstatat.h>
#include <darling/emulation/xnu_syscall/bsd/helper/stat/readonly_guest_stat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/fsctl.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/statfs.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/fstatfs.h>
#include <darling/emulation/xnu_syscall/bsd/impl/dirent/getdirentries.h>
#include <sys/dirent.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fchdir.h>
#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/pthread_fchdir.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/read.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/pread.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/readv.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/preadv.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/dup.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/dup2.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/pipe.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/socketpair.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/lseek.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/write.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/writev.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/pwrite.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/pwritev.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/sendmsg.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/sendto.h>
#if defined(DARLING_TEST_STARTUP_PIPE_STREAMS) && !defined(VARIANT_DYLD)
#include <darlingserver/rpc.h>
#endif

static unsigned checks, failures, captures, routes, opens, acquisitions, releases, native_calls;
static uint32_t namespace_route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
static uint32_t descriptor_route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
static uint32_t final_policy;
static int route_error, open_error, capture_error, acquire_error, descriptor_limit = -1;
static int last_received = -1, last_captured = -1, readers[64], reader_count;
static char captured_path[4096];
static char* mutate_path;
static int bpf_expected = -1, bpf_observed = -1;
/* Native timing boundary for the production fcntl timed-lock path.
 * Guest signal and cancellation handling run in the Darling guest. */
uint64_t darling_monotonic_ns(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now)) abort();
    return (uint64_t)now.tv_sec * 1000000000ULL + now.tv_nsec;
}

int __darling_nanosleep(int cancelable, int64_t seconds, int32_t nanos)
{
    struct timespec interval = { .tv_sec = seconds, .tv_nsec = nanos };
    return clock_nanosleep(CLOCK_MONOTONIC, 0, &interval, NULL);
}

static int cancellation;
static long copy_limit = -1;
static uint64_t reader_positions[64];
#if defined(DARLING_TEST_PUBLIC_FILE_READ) && !defined(VARIANT_DYLD)
static int reader_flags[64];
#else
static uint64_t position;
static int recorded_flags;
#endif
static unsigned guest_read_calls, guest_vector_calls;
static int guest_read_error;
static long guest_read_limit = -1, guest_read_override = -1;
#if defined(DARLING_TEST_PUBLIC_DIRECTORY) && !defined(VARIANT_DYLD)
static uint32_t reader_kinds[64];
static unsigned node_path_opens, node_at_opens, node_at_stats, node_cwd_calls;
static int node_anchor = -1, node_cwd_descriptor = -1, node_cwd_error;
static uint32_t node_options, node_cwd_operation;
#endif
#define REGULAR_SIZE 8197U
_libkernel_functions_t _libkernel_functions;
volatile int bpf_device_fd_count;
static int regular_index(int fd);

static void check(int okay, const char* label)
{
    ++checks;
    if (!okay) { ++failures; fprintf(stderr, "FAIL: %s\n", label); }
}
static long bsd(int error) { return errno_linux_to_bsd(error); }
static void* thread_wd;
void* _pthread_getspecific_direct(unsigned long key)
{ return key == __PTK_DARLING_PERTHREAD_WD_FD ? thread_wd : NULL; }
void _pthread_setspecific_direct(unsigned long key, void* value)
{ if (key == __PTK_DARLING_PERTHREAD_WD_FD) thread_wd = value; }
long native_sysconf(int name) { return name == 30 ? 4096 : -1; }
int pthread_testcancel_presyscall(void) { return cancellation; }
static int fail_setfd = -1;
long linux_syscall(long a, long b, long c, long d, long e, long f, int number)
{
    ++native_calls;
    if (number == SYS_fcntl && a == fail_setfd && fail_setfd >= 0 && b == F_SETFD) return -EIO;
    long result = syscall(number, a, b, c, d, e, f);
    return result < 0 ? -errno : result;
}
long pthread_syscall_restart(bool cancelable, long a, long b, long c, long d, long e, long f, int number)
{ return linux_syscall(a, b, c, d, e, f, number); }
/* No route sockets, confined descriptors or path cache in this fixture. */
void route_socket_written(int fd) { }
void route_socket_close(int fd) { }
void route_socket_dup(int from, int to) { }
void fd_confined_close(int fd) { }
void fd_confined_dup(int from, int to) { }
long fd_confined_set(int fd, long arg) { abort(); }
long fd_confined_get(int fd) { abort(); }
void darling_id_paths_note(uint64_t dev, uint64_t ino, const char* host_path) { }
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
static int pair_creations, created_pair[2];
void nosigpipe_created(int fd)
{
    if (pair_creations < 2) created_pair[pair_creations] = fd;
    ++pair_creations;
}
void nosigpipe_dup(int from, int to) { }
int nosigpipe_get(int fd) { return 0; }
void nosigpipe_guard_begin(struct nosigpipe_guard* guard) { abort(); }
void nosigpipe_guard_end(const struct nosigpipe_guard* guard, bool may_have_raised) { abort(); }
long nosigpipe_set(int fd, int on) { return 0; }
/* No kqueue objects are installed in these descriptor-authority controls. */
int kqueue_close(int fd) { return 0; }
void kqueue_closed_fd(int fd) { }
void kqueue_dup(int from, int to) { }
void select_fd_closed(int fd) { }
void sockopt_extra_closed(int fd) { }
long __real_ioctl(int fd, int command, void* argument) { return -ENOTTY; }
unsigned long long __simple_atoi(const char* input, const char** end)
{
	char* next;
	unsigned long long value = strtoull(input, &next, 10);
	if (end)
		*end = next;
	return value;
}
void __simple_printf(const char* format, ...) { abort(); }
void __simple_kprintf(const char* format, ...) { abort(); }
void __simple_abort(void) { abort(); }
int __simple_sprintf(char* output, const char* format, ...)
{ va_list args; va_start(args, format); int count = vsprintf(output, format, args); va_end(args); return count; }
int __simple_snprintf(char* output, size_t size, const char* format, ...)
{ va_list args; va_start(args, format); int count = vsnprintf(output, size, format, args); va_end(args); return count; }
int dserver_rpc_console_open(int* output) { return -EOPNOTSUPP; }
int dserver_rpc_cs_verify_image(int fd, uint64_t start, uint32_t* status, uint32_t* flags,
    uint64_t* limit, uint32_t* page, bool* library) { return -EOPNOTSUPP; }
int dserver_rpc_cs_verify_simulator_loader(int fd, uint64_t image_offset, uint64_t offset,
    uint64_t size, uint64_t* signed_end) { abort(); }
int dserver_rpc_cs_verify_dyld_cache(int fd, uint64_t offset, uint64_t size) { abort(); }
uint32_t cs_own_policy(void) { return 0; }
long darling_fstore_passthrough(int fd, unsigned long command, void* data) { return bsd(-EOPNOTSUPP); }
static unsigned native_path_calls;
static int native_path_fd = -1;
static int native_path_error;
int fdpath(int fd, char* output, size_t maximum)
{
    ++native_path_calls;
    if (fd < 0 || fd != native_path_fd || maximum != 1024) return -EOPNOTSUPP;
    if (native_path_error) return -native_path_error;
    if (!output) return -EFAULT;
    memcpy(output, "/native", sizeof("/native"));
    return 0;
}
long sys_getuid(void) { return 1000; }
long sys_getgid(void) { return 1000; }
void __getrealuidgid(int32_t* uid, int32_t* gid) { *uid = 1000; *gid = 1000; }
long sys_sendto(int fd, const void* memory, unsigned long length, int flags, const void* address, int size)
{ return -38; /* Darwin ENOTSOCK */ }
long sys_sendto_nocancel(int fd, const void* memory, unsigned long length, int flags, const void* address, int size)
{ return sys_sendto(fd, memory, length, flags, address, size); }
long sys_sendmsg(int fd, const struct bsd_msghdr* message, int flags) { return -38; }
long sys_sendmsg_nocancel(int fd, const struct bsd_msghdr* message, int flags) { return -38; }
int vchroot_prepare(struct vchroot_expand_args* args, int fd, const char* path, unsigned flags)
{
    if (!path) return -EFAULT;
    size_t length = strlen(path);
    if (length >= sizeof(args->path)) return -ENAMETOOLONG;
    memcpy(args->path, path, length + 1); args->dfd = fd; args->flags = flags; return 0;
}
int vchroot_expand(struct vchroot_expand_args* args) { return 0; }
int vchroot_resolve(struct vchroot_expand_args* args, unsigned flags)
{
    long result = syscall(SYS_openat, args->dfd, args->path,
        O_PATH | O_CLOEXEC | ((flags & VCHROOT_FOLLOW) ? 0 : O_NOFOLLOW), 0);
    return result < 0 ? -errno : (int)result;
}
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
#if defined(DARLING_TEST_PUBLIC_PATH_QUERIES)
static unsigned write_path_stats;
#endif
int darling_readonly_open_cwd(const char* path, size_t length, uint32_t policy,
    struct darling_readonly_operand* operand, struct darling_readonly_metadata* metadata)
{
    ++opens;
    if (open_error) return open_error;
    if (operand->fd != -1 || length >= sizeof(captured_path) || strlen(path) != length || reader_count == 64) abort();
    memcpy(captured_path, path, length + 1); final_policy = policy;
    int pair[2]; if (pipe2(pair, O_CLOEXEC)) abort();
#if defined(DARLING_TEST_PUBLIC_DIRECTORY) && !defined(VARIANT_DYLD)
    reader_kinds[reader_count] = DSERVER_READONLY_FILESYSTEM_KIND_REGULAR;
#endif
    readers[reader_count++] = pair[0]; last_received = pair[1];
    operand->fd = pair[1]; operand->route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
    *metadata = (struct darling_readonly_metadata){ .kind = DSERVER_READONLY_FILESYSTEM_KIND_REGULAR, .mode = 0444 };
    return 0;
}

#if defined(DARLING_TEST_PUBLIC_DIRECTORY) && !defined(VARIANT_DYLD)
static int node_directory(int descriptor)
{
    if (fcntl(descriptor, F_GETFD) < 0) return -EBADF;
    int index = regular_index(descriptor);
    if (index >= 0) return reader_kinds[index] == DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY ? 0 : -ENOTDIR;
    uint32_t route, access;
    int result = darling_readonly_classify_owned_pipe(descriptor, &route, &access);
    return !result && route == DSERVER_READONLY_FILESYSTEM_ROUTE_OWNED_PIPE ? -ENOTDIR : -EBADF;
}

int darling_readonly_open_node_path(const char* path, size_t length, uint32_t policy, uint32_t options,
    struct darling_readonly_operand* operand, struct darling_readonly_metadata* metadata)
{
    ++node_path_opens; node_options = options;
    uint32_t kind = !strcmp(path, "/directory") ? DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY :
        DSERVER_READONLY_FILESYSTEM_KIND_REGULAR;
    if ((options & DSERVER_READONLY_FILESYSTEM_OPEN_DIRECTORY) && kind != DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY)
        return -ENOTDIR;
    int result = darling_readonly_open_cwd(path, length, policy, operand, metadata);
    if (!result) {
        int index = regular_index(operand->fd);
        reader_kinds[index] = kind;
        reader_flags[index] = (options & DSERVER_READONLY_FILESYSTEM_OPEN_NONBLOCK) ? BSD_O_NONBLOCK : 0;
        metadata->kind = kind;
    }
    return result;
}

int darling_readonly_open_node_at(int directory, const char* path, size_t length, uint32_t policy, uint32_t options,
    struct darling_readonly_operand* operand, struct darling_readonly_metadata* metadata)
{
    ++node_at_opens; node_anchor = directory;
    int result = node_directory(directory);
    if (result) return result;
    return darling_readonly_open_node_path(path, length, policy, options, operand, metadata);
}

int darling_readonly_classify_node(int descriptor, uint32_t* route, uint32_t* kind, uint32_t* access)
{
    if (acquire_error) return acquire_error;
    int index = regular_index(descriptor);
    if (index >= 0) {
        *route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
        *kind = reader_kinds[index]; *access = DSERVER_READONLY_FILESYSTEM_ACCESS_READ;
        return 0;
    }
    *kind = 0;
    return darling_readonly_classify_owned_pipe(descriptor, route, access);
}

int darling_readonly_acquire_node(int descriptor, int minimum, struct darling_readonly_operand* operand,
    uint32_t* kind)
{
    ++acquisitions;
    int retained = fcntl(descriptor, F_DUPFD_CLOEXEC, minimum);
    if (retained < 0) return -errno;
    last_captured = retained;
    uint32_t route = UINT32_MAX, selected = UINT32_MAX, access = UINT32_MAX;
    int result = darling_readonly_classify_node(retained, &route, &selected, &access);
    if (result) { close(retained); return result; }
    operand->fd = retained; operand->route = route;
    if (kind) *kind = selected;
    return 0;
}

int darling_readonly_get_node_status_flags(const struct darling_readonly_operand* operand, int* flags)
{ return darling_readonly_get_status_flags(operand, flags); }

int darling_readonly_set_node_status_flags(const struct darling_readonly_operand* operand, int flags)
{
    if (flags & ~(BSD_O_APPEND | BSD_O_NONBLOCK)) return -EOPNOTSUPP;
    int index = regular_index(operand->fd);
    if (index < 0) return -EBADF;
    reader_flags[index] = flags;
    return 0;
}

int darling_readonly_node_stat(const struct darling_readonly_operand* operand,
    struct darling_recorded_path_stat* output)
{
    int index = regular_index(operand->fd);
    if (index < 0) return -EBADF;
    int result = darling_readonly_regular_stat(operand, &output->fields);
    output->kind = reader_kinds[index];
    if (output->kind == DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY) {
        output->fields.inode = 26; output->fields.size = 0;
        output->fields.links = 2; output->fields.permissions = 0555;
    }
    return result;
}

int darling_readonly_path_stat_cwd(const char* path, size_t length, uint32_t policy,
    uint32_t* route, struct darling_recorded_path_stat* output)
{
    if (strlen(path) != length || length >= sizeof(captured_path)) abort();
    memcpy(captured_path, path, length + 1); final_policy = policy;
#if defined(DARLING_TEST_PUBLIC_PATH_QUERIES)
    ++write_path_stats;
    if (!strcmp(path, "missing")) return -ENOENT;
    if (!strcmp(path, "denied")) return -EACCES;
    if (!strcmp(path, "route-change")) {
        *route = DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE;
        return 0;
    }
#endif
    *route = namespace_route;
    memset(output, 0, sizeof(*output));
    if (*route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED) {
        output->kind = !strcmp(path, "/directory") || !strcmp(path, "subdir") ?
            DARLING_RECORDED_KIND_DIRECTORY : DARLING_RECORDED_KIND_REGULAR;
        darling_readonly_regular_stat(NULL, &output->fields);
    }
    return 0;
}

int darling_readonly_stat_at(int descriptor, const char* path, size_t length, uint32_t policy,
    struct darling_recorded_path_stat* output)
{
    ++node_at_stats; node_anchor = descriptor;
    int result = node_directory(descriptor);
    uint32_t route;
    return result ? result : darling_readonly_path_stat_cwd(path, length, policy, &route, output);
}

int darling_readonly_descriptor_path_guest(const struct darling_readonly_operand* operand, char* output)
{
    int index = regular_index(operand->fd);
    if (index < 0) return -EBADF;
    if (reader_kinds[index] != DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY) return -EOPNOTSUPP;
    static const char path[] = "/directory";
    long count = darling_copyout_counted(output, path, sizeof(path));
    return count < 0 ? (int)count : count == sizeof(path) ? 0 : -EFAULT;
}

int darling_readonly_descriptor_cwd(int descriptor, uint32_t operation)
{
    ++node_cwd_calls; node_cwd_descriptor = descriptor; node_cwd_operation = operation;
    return node_cwd_error ? node_cwd_error : node_directory(descriptor);
}

int darling_readonly_cwd(uint32_t operation, const char* path, size_t length, uint32_t* route)
{
    if (operation != DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CLEAR || path || length) abort();
    *route = namespace_route; return route_error;
}
#endif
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

static int regular_index(int fd)
{
    struct linux_stat wanted, candidate;
    if (syscall(SYS_fstat, fd, &wanted) || (fcntl(fd, F_GETFL) & O_ACCMODE) != O_WRONLY) return -1;
    for (int index = 0; index < reader_count; ++index)
        if (!syscall(SYS_fstat, readers[index], &candidate) &&
            wanted.st_dev == candidate.st_dev && wanted.st_ino == candidate.st_ino) return index;
    return -1;
}

static struct { uint64_t device, inode; } owned_pipes[8];
static unsigned owned_pipe_count;
#if defined(DARLING_TEST_STARTUP_PIPE_STREAMS) && !defined(VARIANT_DYLD)
static void register_pipe(int fd)
{
    struct linux_stat status;
    if (syscall(SYS_fstat, fd, &status) || owned_pipe_count == sizeof(owned_pipes) / sizeof(owned_pipes[0])) abort();
    owned_pipes[owned_pipe_count].device = status.st_dev;
    owned_pipes[owned_pipe_count++].inode = status.st_ino;
}

static unsigned pipe_probes, pipe_requests;
static uint32_t pipe_caps = DSERVER_READONLY_FILESYSTEM_CAP_OPEN_DISPATCH;
static int received_pair[2], fail_writer;
int dserver_rpc_readonly_filesystem_status(uint32_t* version, uint32_t* capacity,
    uint32_t* limit, uint32_t* capabilities)
{
    ++pipe_probes;
    *version = DSERVER_READONLY_FILESYSTEM_PROTOCOL_VERSION;
    *capacity = DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY;
    *limit = DSERVER_READONLY_FILESYSTEM_READ_LIMIT;
    *capabilities = pipe_caps;
    return 0;
}
int dserver_rpc_readonly_filesystem_cwd(uint32_t operation, uint32_t length,
    const uint8_t* path, uint32_t* route)
{
    if (operation != DSERVER_READONLY_FILESYSTEM_CWD_ROUTE_QUERY || length || path) return -EINVAL;
    return darling_readonly_file_route(route);
}
int dserver_rpc_native_pipe_create(int* reader, int* writer)
{
    ++pipe_requests;
    if (pipe2(received_pair, O_CLOEXEC)) return -errno;
    *reader = received_pair[0];
    *writer = received_pair[1];
    if (fail_writer) fail_setfd = *writer;
    register_pipe(*reader);
    return 0;
}
#endif
int darling_readonly_classify_owned_pipe(int fd, uint32_t* route, uint32_t* access)
{
    if (acquire_error) return acquire_error;
    struct linux_stat status;
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || syscall(SYS_fstat, fd, &status)) return -errno;
    if ((flags & O_PATH) || !S_ISFIFO(status.st_mode)) return -EOPNOTSUPP;
#if defined(DARLING_TEST_PUBLIC_FILE_READ) && !defined(VARIANT_DYLD)
    if (regular_index(fd) >= 0) {
#if defined(DARLING_TEST_PUBLIC_DIRECTORY)
        if (reader_kinds[regular_index(fd)] == DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY) return -EBADF;
#endif
        *route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED; *access = 0; return 0;
    }
#endif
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
#if defined(DARLING_TEST_PUBLIC_FILE_READ) && !defined(VARIANT_DYLD)
    output->size = REGULAR_SIZE;
#endif
    return 0;
}
void darling_readonly_release(struct darling_readonly_operand* operand)
{
    ++releases;
    if (operand->fd >= 0) close(operand->fd);
    operand->fd = -1; operand->route = UINT32_MAX;
}
int darling_readonly_get_status_flags(const struct darling_readonly_operand* operand, int* output)
{
#if defined(DARLING_TEST_PUBLIC_FILE_READ) && !defined(VARIANT_DYLD)
    int index = regular_index(operand->fd);
    if (index < 0) return -EBADF;
    *output = reader_flags[index]; return 0;
#else
    *output = recorded_flags; return 0;
#endif
}
int darling_readonly_set_status_flags(const struct darling_readonly_operand* operand, int flags)
{
    if (flags & ~BSD_O_APPEND) return -EOPNOTSUPP;
#if defined(DARLING_TEST_PUBLIC_FILE_READ) && !defined(VARIANT_DYLD)
    int index = regular_index(operand->fd);
    if (index < 0) return -EBADF;
    reader_flags[index] = flags;
#else
    recorded_flags = flags;
#endif
    return 0;
}
int darling_readonly_seek(const struct darling_readonly_operand* operand, int64_t offset, int origin, uint64_t* result)
{
    if (origin < 0 || origin > 2 || offset < 0) return -EINVAL;
#if defined(DARLING_TEST_PUBLIC_FILE_READ) && !defined(VARIANT_DYLD)
    int index = regular_index(operand->fd);
    if (index < 0) return -EBADF;
    reader_positions[index] = (origin == 1 ? reader_positions[index] : origin == 2 ? REGULAR_SIZE : 0) + (uint64_t)offset;
    *result = reader_positions[index]; return 0;
#else
    position = origin == 1 ? position + (uint64_t)offset : (uint64_t)offset; *result = position; return 0;
#endif
}

/* Controlled delivery adapter results, independent of the native pipe bytes.
 * These seams test wrapper routing/width; the real RPC and owner are tested
 * separately. All destinations used here are owned host fixture storage. */
static long fixture_read(const struct darling_readonly_operand* operand, void* output,
    size_t count, uint32_t operation, int64_t offset)
{
    int index = regular_index(operand->fd);
    if (index < 0) return -EBADF;
    if (offset < 0) return -EINVAL;
    if (guest_read_error) return guest_read_error;
    if (guest_read_override >= 0) return guest_read_override;
    uint64_t start = operation == DSERVER_READONLY_FILESYSTEM_READ_POSITIONAL ? (uint64_t)offset : reader_positions[index];
    size_t amount = start < REGULAR_SIZE ? REGULAR_SIZE - (size_t)start : 0;
    if (amount > count) amount = count;
    if (guest_read_limit >= 0 && amount > (size_t)guest_read_limit) amount = (size_t)guest_read_limit;
    for (size_t byte = 0; byte < amount; ++byte) ((char*)output)[byte] = (char)('a' + (start + byte) % 26);
    if (operation == DSERVER_READONLY_FILESYSTEM_READ_SEQUENTIAL) reader_positions[index] += amount;
    return (long)amount;
}
long darling_readonly_read_guest(const struct darling_readonly_operand* operand, void* output,
    size_t count, uint32_t operation, int64_t offset)
{
    ++guest_read_calls;
    return fixture_read(operand, output, count, operation, offset);
}
long darling_readonly_readv_guest(const struct darling_readonly_operand* operand,
    const struct iovec* vectors, size_t count, uint32_t operation, int64_t offset)
{
    ++guest_vector_calls;
    if (guest_read_override >= 0) return guest_read_override;
    long total = 0;
    for (size_t index = 0; index < count; ++index) {
        long result = fixture_read(operand, vectors[index].iov_base, vectors[index].iov_len,
            operation, operation == DSERVER_READONLY_FILESYSTEM_READ_POSITIONAL ? offset + total : 0);
        if (result < 0) return total ? total : result;
        total += result;
        if ((size_t)result != vectors[index].iov_len) break;
    }
    return total;
}
#if defined(DARLING_TEST_PUBLIC_FILE_OPEN) && !defined(DARLING_TEST_STARTUP_PIPE_STREAMS) && !defined(VARIANT_DYLD)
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
        struct bsd_flock query = { .l_type = 1 /* Darwin F_RDLCK */, .l_whence = SEEK_SET,
            .l_start = 1, .l_len = 2 };
        _exit(fcntl(fd, F_GETLK, &lock) == 0 && lock.l_type == F_WRLCK && lock.l_pid == owner &&
            sys_fcntl_nocancel(fd, 7 /* Darwin F_GETLK */, (long)&query) == 0 &&
            query.l_type == 3 /* Darwin F_WRLCK */ && query.l_pid == owner &&
            query.l_whence == lock.l_whence && query.l_start == lock.l_start && query.l_len == lock.l_len ? 0 : 1);
    }
    return child_passed(child);
}

/* This runner is Linux x86_64. Observe the registers immediately on return,
 * before any compiler-generated caller instructions can reuse them. */
extern int pipe_registers_match(int ends[2]);
__asm__(
    ".text\n"
    "pipe_registers_match:\n"
    "push %rdi\n"
    "call sys_pipe\n"
    "pop %rcx\n"
    "test %rax,%rax\n"
    "js 1f\n"
    "cmp %rcx,%rdi\n"
    "jne 1f\n"
    "cmp (%rcx),%eax\n"
    "jne 1f\n"
    "cmp 4(%rcx),%edx\n"
    "jne 1f\n"
    "mov $1,%eax\n"
    "ret\n"
    "1: xor %eax,%eax\n"
    "ret\n");

static long local_socketpair(int ends[2])
{
    return sys_socketpair(PF_LOCAL, SOCK_STREAM, 0, ends);
}

static void pair_creation(bool sockets)
{
    long (*create)(int*) = sockets ? local_socketpair : sys_pipe;
    pair_creations = 0;
    int slots[2];
    if (pipe(slots) || close(slots[0]) || close(slots[1])) abort();
    for (int i = 0; i < 2; ++i) {
        int output[2] = { -17, -19 };
        descriptor_limit = slots[i];
        check(create(output) == bsd(-EMFILE) && output[0] == -17 && output[1] == -19,
            "a guest descriptor limit refusal leaves both caller slots unchanged");
        check(fcntl(slots[0], F_GETFD) == -1 && errno == EBADF &&
            fcntl(slots[1], F_GETFD) == -1 && errno == EBADF,
            "a guest descriptor limit refusal retires both ends");
    }
    descriptor_limit = slots[1] + 1;
    int ends[2] = { -1, -1 };
    check(create(NULL) == bsd(-EFAULT), "an invalid descriptor pair output address fails delivery");
    copy_limit = sizeof(int);
    check(create(ends) == bsd(-EFAULT) && ends[0] == slots[0] && ends[1] == -1 &&
        fcntl(slots[0], F_GETFD) == -1 && errno == EBADF &&
        fcntl(slots[1], F_GETFD) == -1 && errno == EBADF,
        "a partial descriptor pair output closes both ends even when a prefix was delivered");
    copy_limit = -1;
    ends[0] = ends[1] = -1;
    check(pair_creations == 0, "failed pairs do not publish descriptor state");
    if (sockets)
        check(create(ends) == 0, "socketpair returns zero on success");
    else
        check(pipe_registers_match(ends), "pipe returns the pair in eax/edx and preserves rdi");
    check(pair_creations == 2 && created_pair[0] == ends[0] && created_pair[1] == ends[1],
        "the pair registers exactly the two returned descriptors");
    descriptor_limit = -1;
    check(ends[0] == slots[0] && ends[1] == slots[1] &&
        fcntl(ends[0], F_GETFD) == 0 && fcntl(ends[1], F_GETFD) == 0,
        "an immediate retry at the exact limit returns both reusable descriptor slots");
    if (ends[0] < 0 || ends[1] < 0) return;
#if defined(DARLING_TEST_STARTUP_PIPE_STREAMS) && !defined(VARIANT_DYLD)
    if (!sockets && namespace_route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED) {
        check(ends[0] == received_pair[0] && ends[1] == received_pair[1],
            "managed pipe publishes the two received endpoints");
        for (int i = 0; i < 2; ++i)
            check(sys_fcntl_nocancel(ends[i], F_SETFD, FD_CLOEXEC) == 0,
                "each managed endpoint accepts close-on-exec");
        check(sys_fcntl_nocancel(ends[0], F_SETFD, FD_CLOEXEC | 8) == bsd(-EINVAL) &&
            fcntl(ends[0], F_GETFD) == FD_CLOEXEC,
            "managed descriptor flags reject extra bits without changing the slot");
        for (int i = 0; i < 2; ++i) {
            long flags = sys_fcntl_nocancel(ends[i], F_GETFL, 0);
            check(flags == (i ? BSD_O_WRONLY : BSD_O_RDONLY) &&
                sys_fcntl_nocancel(ends[i], F_SETFL, flags | BSD_O_NONBLOCK) == 0 &&
                fcntl(ends[i], F_GETFL) == ((i ? O_WRONLY : O_RDONLY) | O_NONBLOCK) &&
                fcntl(ends[i], F_GETFD) == FD_CLOEXEC,
                "nonblocking pipe setup retains direction and close-on-exec");
        }
    }
#endif
    char byte = 0;
    check(write(ends[1], "x", 1) == 1 && read(ends[0], &byte, 1) == 1 && byte == 'x',
        "the first end receives data from the second");
    if (sockets)
        check(write(ends[0], "y", 1) == 1 && read(ends[1], &byte, 1) == 1 && byte == 'y',
            "the socket pair also transfers data in reverse");
    close(ends[0]);
    close(ends[1]);
}

static void native_async_flags(void)
{
    int ends[2];
    if (pipe2(ends, O_CLOEXEC) || fcntl(ends[0], F_SETFL, O_ASYNC)) abort();
    int alias = (int)sys_dup(ends[0]);
    if (alias < 0) abort();
    long flags = sys_fcntl_nocancel(alias, F_GETFL, 0);
    check(flags == GUEST_O_ASYNC, "F_GETFL reports the native pipe's asynchronous status");
    check(sys_fcntl_nocancel(alias, F_SETFL, flags | BSD_O_NONBLOCK) == 0 &&
        fcntl(ends[0], F_GETFL) == (O_ASYNC | O_NONBLOCK),
        "read-modify-write of NONBLOCK preserves asynchronous status through a duplicate");
    check(sys_fcntl_nocancel(ends[0], F_SETFL, BSD_O_NONBLOCK) == 0 &&
        fcntl(alias, F_GETFL) == O_NONBLOCK, "F_SETFL can clear asynchronous status independently");
    check(sys_fcntl_nocancel(alias, F_SETFL, GUEST_O_ASYNC) == 0 &&
        fcntl(ends[0], F_GETFL) == O_ASYNC && fcntl(ends[0], F_GETFD) == FD_CLOEXEC &&
        fcntl(alias, F_GETFD) == 0, "F_SETFL can enable asynchronous status without changing descriptor flags");
    sys_close_nocancel(alias);
    close(ends[0]);
    close(ends[1]);
}

static void native_sync_flags(int fd)
{
    char path[64];
    snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    const struct { int requested, native, reported; } cases[] = {
        { 0, 0, 0 },
        { GUEST_O_DSYNC, O_DSYNC, GUEST_O_DSYNC },
        { GUEST_O_SYNC, O_SYNC, GUEST_O_SYNC },
        { GUEST_O_SYNC | GUEST_O_DSYNC, O_SYNC, GUEST_O_SYNC },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        int flags = BSD_O_RDWR | BSD_O_APPEND | BSD_O_CLOEXEC | cases[i].requested;
        int opened = (int)sys_open_nocancel(path, flags, 0);
        check(opened >= 0 && (fcntl(opened, F_GETFL) & (O_SYNC | O_APPEND | O_ACCMODE)) ==
            (cases[i].native | O_APPEND | O_RDWR) && fcntl(opened, F_GETFD) == FD_CLOEXEC,
            "native open preserves requested synchronization and independent descriptor flags");
        if (opened < 0) continue;
        int alias = (int)sys_dup(opened);
        check(alias >= 0 && sys_fcntl_nocancel(alias, F_GETFL, 0) ==
            (BSD_O_RDWR | BSD_O_APPEND | cases[i].reported),
            "F_GETFL on a duplicate distinguishes data-only and full synchronization");
        check(alias >= 0 && sys_fcntl_nocancel(alias, F_SETFL, BSD_O_NONBLOCK) == 0 &&
            sys_fcntl_nocancel(opened, F_GETFL, 0) == (BSD_O_RDWR | BSD_O_NONBLOCK | cases[i].reported),
            "changing shared mutable flags preserves the original synchronization mode");
        if (alias >= 0) sys_close_nocancel(alias);
        sys_close_nocancel(opened);
    }
}

// lockf uses SEEK_CUR. Check the kernel's absolute range independently
// so a matching truncation in the setter and the query cannot pass.
static int region_observed(int fd, off_t start, int held)
{
    pid_t owner = getpid(), child = fork();
    if (child < 0) abort();
    if (child == 0) {
        struct flock query = { .l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = start, .l_len = 5 };
        if (fcntl(fd, F_GETLK, &query) != 0) _exit(1);
        if (held && (query.l_type != F_WRLCK || query.l_pid != owner ||
            query.l_start != start || query.l_len != 5)) _exit(2);
        if (!held && query.l_type != F_UNLCK) _exit(3);
        struct bsd_flock request = { .l_type = 3 /* Darwin F_WRLCK */, .l_whence = SEEK_CUR, .l_len = 5 };
        if (sys_fcntl(fd, 8 /* Darwin F_SETLK */, (long)&request) != (held ? bsd(-EAGAIN) : 0))
            _exit(4);
        request.l_start = 5;
        _exit(sys_fcntl(fd, 8, (long)&request) == 0 ? 0 : 5);
    }
    return child_passed(child);
}

static void native_region_locks(int fd)
{
    const off_t start = (1LL << 33) + 7;
    off_t saved = sys_lseek(fd, 0, SEEK_CUR);
    struct bsd_flock lock = { .l_type = 3 /* Darwin F_WRLCK */, .l_whence = SEEK_CUR, .l_len = 5 };
    check(saved >= 0 && sys_lseek(fd, start, SEEK_SET) == start &&
        sys_fcntl(fd, 9 /* Darwin F_SETLKW */, (long)&lock) == 0 && region_observed(fd, start, 1),
        "a high-offset lock blocks an overlapping request and leaves the next region available");
    lock.l_type = 2 /* Darwin F_UNLCK */;
    lock.l_len = 0;
    check(sys_lseek(fd, 0, SEEK_SET) == 0 && sys_fcntl(fd, 8, (long)&lock) == 0 &&
        sys_lseek(fd, start, SEEK_SET) == start && region_observed(fd, start, 0),
        "unlock from the beginning releases the high region for retry");
    check(sys_lseek(fd, saved, SEEK_SET) == saved, "restore the fixture's original offset");
}

static void native_ofd_locks(int fd)
{
    enum { set = 90, wait = 91, query = 92, query_pid = 94 };
    char path[64];
    snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    int other = open(path, O_RDWR | O_CLOEXEC);
    check(other >= 0, "open an independent file description for OFD contention");
    if (other < 0) return;
    struct bsd_flock lock = { .l_type = 3, .l_whence = SEEK_SET,
        .l_start = (1LL << 33) + 17, .l_len = 3, .l_pid = 123 };
    struct bsd_flock original = lock;
    check(sys_fcntl(fd, set, (long)&lock) == 0 && lock.l_pid == original.l_pid,
        "OFD set translates a Darwin lock without modifying the caller");
    check(sys_fcntl_nocancel(other, set, (long)&lock) == bsd(-EAGAIN),
        "an independently opened descriptor conflicts with the OFD lock");
    for (int cmd = query; cmd <= query_pid; cmd += 2) {
        struct bsd_flock probe = original;
        probe.l_type = 1;
        check(sys_fcntl(other, cmd, (long)&probe) == 0 && probe.l_type == 3 &&
            probe.l_start == original.l_start && probe.l_len == original.l_len &&
            probe.l_whence == SEEK_SET && probe.l_pid == -1,
            "OFD query returns the high conflicting range in Darwin layout");
    }
    lock.l_type = 2;
    check(sys_fcntl(fd, set, (long)&lock) == 0 &&
        sys_fcntl(other, wait, (long)&original) == 0,
        "OFD unlock allows a blocking request on the second description");
    check(close(other) == 0, "close independent OFD description");
}

static void native_parity(int fd)
{
    unsigned before = acquisitions;
    char path[1024];
    native_path_fd = fd;
    unsigned paths = native_path_calls;
    memset(path, 0x5a, sizeof(path));
    check(sys_fcntl_nocancel(fd, F_GETPATH, (long)path) == 0 && !strcmp(path, "/native"),
        "native F_GETPATH uses the original descriptor and public capacity");
    memset(path, 0x5a, sizeof(path));
    check(sys_fcntl(fd, F_GETPATH_NOFIRMLINK, (long)path) == 0 && !strcmp(path, "/native") &&
        native_path_calls == paths + 2 && path[sizeof("/native")] == 0x5a,
        "native F_GETPATH_NOFIRMLINK uses the same bounded path callback");
    int expected = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    if (expected < 0 || close(expected)) abort();
    // A missing /proc/self/fd link alone does not establish a bad fd.
    native_path_error = ENOENT;
    memset(path, 0x5a, sizeof(path));
    check(sys_fcntl(fd, F_GETPATH, (long)path) == bsd(-ENOENT) && path[0] == 0x5a,
        "a missing native path on an open descriptor retains ENOENT");
    native_path_fd = expected;
    check(sys_fcntl_nocancel(expected, F_GETPATH, (long)path) == bsd(-EBADF) &&
        sys_fcntl(expected, F_GETPATH_NOFIRMLINK, (long)path) == bsd(-EBADF) && path[0] == 0x5a,
        "both native path commands report EBADF for a closed descriptor");
    native_path_error = 0;
    native_path_fd = -1;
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
    struct bsd_flock query = { .l_type = 3, .l_whence = SEEK_END, .l_start = -3, .l_len = 2, .l_pid = 42 };
    check(sys_fcntl_nocancel(fd, 7 /* Darwin F_GETLK */, (long)&query) == 0 &&
        query.l_type == 2 /* Darwin F_UNLCK */ && query.l_whence == SEEK_END &&
        query.l_start == -3 && query.l_len == 2 && query.l_pid == 42,
        "an unblocked F_GETLK changes only the Darwin lock type");

    bpf_device_fd_count = 1; bpf_expected = fd;
    check(sys_read_nocancel(fd, bytes, sizeof(bytes)) == 3 && bpf_observed == fd && acquisitions == before,
        "Native subsystem callbacks retain the original slot without temporary aliases");
    bpf_device_fd_count = 0; bpf_expected = -1;
}

#if defined(DARLING_TEST_STARTUP_PIPE_STREAMS) && !defined(VARIANT_DYLD)
static void managed_pipe_creation(void)
{
    int ends[2] = { -1, -1 };
    route_error = -ESTALE;
    check(sys_pipe(ends) == bsd(-ESTALE) && ends[0] == -1 && ends[1] == -1 && !pipe_requests,
        "a pipe route failure never falls back to native creation");
    unsigned probes = pipe_probes, queries = routes;
    check(sys_pipe_native(ends) >= 0 && pipe_probes == probes && routes == queries && !pipe_requests,
        "the internal RPC pipe can be created without requesting a route or contacting the peer");
    close(ends[0]); close(ends[1]);
    route_error = 0;
    ends[0] = ends[1] = -1;
    check(sys_pipe(ends) == bsd(-EOPNOTSUPP) && !pipe_requests && ends[0] == -1 && ends[1] == -1,
        "a managed peer without pipe creation support receives no create request");
    pipe_caps |= DSERVER_READONLY_FILESYSTEM_CAP_NATIVE_PIPE_CREATE |
        DSERVER_READONLY_FILESYSTEM_CAP_OWNED_PIPE_DISPATCH;
    fail_writer = 1;
    check(sys_pipe(ends) == bsd(-EIO) && pipe_requests == 1 && ends[0] == -1 && ends[1] == -1 &&
        fcntl(received_pair[0], F_GETFD) == -1 && errno == EBADF &&
        fcntl(received_pair[1], F_GETFD) == -1 && errno == EBADF,
        "failure restoring the second descriptor flag closes both unpublished endpoints");
    fail_writer = 0; fail_setfd = -1;
    pair_creation(false);
    owned_pipe_count = 0;
}

/* Only the child owns these pipe ends. An extra inherited writer prevents
 * EOF, so the replacement checks both the surviving reader and retirement. */
static int pipe_replacement(void)
{
    pid_t child = fork();
    if (child < 0) abort();
    if (child == 0) {
        alarm(8);
        int ends[2], unrelated[2];
        if (pipe2(ends, O_CLOEXEC) || pipe2(unrelated, O_CLOEXEC)) _exit(2);
        register_pipe(ends[0]);
        if (sys_fcntl_nocancel(unrelated[0], F_GETFD, 0) != bsd(-EBADF) ||
            fcntl(unrelated[0], F_GETFD) != FD_CLOEXEC) _exit(3);

        int reader = (int)sys_dup(ends[0]);
        int writer = (int)sys_dup(ends[1]);
        if (reader < 0 || writer < 0 || sys_fcntl_nocancel(writer, F_GETFD, 0) != 0 ||
            sys_write_nocancel(writer, "q", 1) != 1 ||
            sys_fcntl_nocancel(writer, F_SETFD, FD_CLOEXEC) != 0) _exit(4);
        if (sys_dup2(reader, STDIN_FILENO) != STDIN_FILENO || sys_close_nocancel(reader) ||
            sys_fcntl_nocancel(STDIN_FILENO, F_GETFD, 0) != 0 ||
            sys_fcntl_nocancel(ends[0], F_GETFD, 0) != FD_CLOEXEC) _exit(5);
        execl("/proc/self/exe", "readonly-open", "--pipe-replacement", (char*)NULL);
        _exit(6);
    }
    return child_passed(child);
}

/* POSIX descriptor/pipe contracts, executed through the real wrappers and
 * native endpoints. The controlled admission peer is not a Server witness. */
static void startup_pipe_controls(int regular)
{
    int ends[2], unrelated[2];
    if (pipe2(ends, O_CLOEXEC) || pipe2(unrelated, O_CLOEXEC)) abort();
    register_pipe(ends[0]);
    namespace_route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
    check(pipe_replacement(), "the restored reader survives exec and observes the byte followed by EOF");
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

#if defined(DARLING_TEST_PUBLIC_FILE_READ) && !defined(VARIANT_DYLD)
static void regular_file_controls(int native)
{
    namespace_route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
    int file = (int)sys_open_nocancel("regular", BSD_O_RDONLY, 0);
    check(file >= 0 && fcntl(file, F_GETFD) == 0,
        "plain read-only open publishes an alias without silently retaining CLOEXEC");
    struct bsd_flock lock = { .l_type = 3 /* Darwin F_WRLCK */, .l_whence = SEEK_CUR, .l_len = 5 };
    unsigned calls = native_calls;
    check(sys_fcntl(file, 7 /* Darwin F_GETLK */, (long)&lock) == bsd(-EOPNOTSUPP) &&
        sys_fcntl(file, 8 /* Darwin F_SETLK */, (long)&lock) == bsd(-EOPNOTSUPP) &&
        sys_fcntl(file, 9 /* Darwin F_SETLKW */, (long)&lock) == bsd(-EOPNOTSUPP) &&
        native_calls == calls, "managed record locks remain unsupported without native fallback");
    int separate = (int)sys_openat_nocancel(-17, "/regular", BSD_O_CLOEXEC | BSD_O_NOFOLLOW, 0);
    check(separate >= 0 && fcntl(separate, F_GETFD) == FD_CLOEXEC &&
        final_policy == DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT,
        "CLOEXEC NOFOLLOW and absolute openat retain the requested contract");
    unsigned before = opens;
    check(sys_open_nocancel("regular", BSD_O_CLOEXEC | GUEST_O_SYNC, 0) == bsd(-EOPNOTSUPP) &&
        sys_open_nocancel("regular", BSD_O_CLOEXEC | GUEST_O_DSYNC, 0) == bsd(-EOPNOTSUPP) &&
        opens == before, "managed opens still reject unsupported synchronization before acquiring a lease");
#if defined(DARLING_TEST_PUBLIC_PATH_QUERIES)
    unsigned path_before = write_path_stats, at_before = node_at_stats;
    check(sys_open_nocancel("regular", BSD_O_WRONLY, 0) == bsd(-EROFS) &&
        sys_open_nocancel("regular", BSD_O_WRONLY | BSD_O_CLOEXEC, 0) == bsd(-EROFS) &&
        sys_open_nocancel("missing", BSD_O_WRONLY, 0) == bsd(-ENOENT) &&
        sys_openat_nocancel(-17, "regular", BSD_O_WRONLY, 0) == bsd(-EBADF) &&
        sys_openat_nocancel(-17, "/regular", BSD_O_RDWR, 0) == bsd(-EROFS) &&
        sys_open_nocancel("regular", BSD_O_WRONLY | BSD_O_CREAT, 0600) == bsd(-EOPNOTSUPP) &&
        sys_open_nocancel("denied", BSD_O_RDWR, 0) == bsd(-EACCES) &&
        sys_open_nocancel("route-change", BSD_O_WRONLY, 0) == bsd(-EBADMSG) &&
        sys_openat_nocancel(-17, "/directory", BSD_O_WRONLY, 0) == bsd(-EISDIR) &&
        write_path_stats == path_before + 7 && node_at_stats == at_before + 1 &&
        final_policy == DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW &&
        opens == before && native_calls == calls,
        "managed write opens retain lookup errors and never acquire a descriptor");
#else
    check(sys_open_nocancel("regular", BSD_O_WRONLY, 0) == bsd(-EOPNOTSUPP),
        "without path queries managed write opens remain unsupported");
#endif
    check(sys_open_nocancel("regular", BSD_O_CREAT, 0600) == bsd(-EOPNOTSUPP) &&
#if defined(DARLING_TEST_PUBLIC_DIRECTORY)
        sys_openat_nocancel(native, "regular", 0, 0) == bsd(-EBADF) && opens == before,
        "unsupported access flags and unregistered relative anchors create no lease");
#else
        sys_openat_nocancel(native, "regular", 0, 0) == bsd(-EOPNOTSUPP) && opens == before,
        "unsupported access flags and numeric relative directory inputs create no lease");
#endif
    struct stat narrow;
    darling_stat64_t wide;
    check(sys_fstat(file, &narrow) == 0 && sys_fstat64(file, &wide) == 0 &&
        S_ISREG(narrow.st_mode) && S_ISREG(wide.st_mode) && narrow.st_dev == 301 &&
        wide.st_dev == 301 && narrow.st_size == REGULAR_SIZE && wide.st_size == REGULAR_SIZE,
        "both regular stat layouts use recorded metadata instead of inert pipe metadata");
    copy_limit = 16;
    check(sys_fstat64(file, &wide) == bsd(-EFAULT), "regular metadata retains counted output failure");
    copy_limit = -1;

    char large[REGULAR_SIZE + 3], bytes[16] = {0};
    check(sys_read_nocancel(file, large, 8193) == 8193 && large[0] == 'a' &&
        large[4096] == (char)('a' + 4096 % 26) && large[8192] == (char)('a' + 8192 % 26) &&
        sys_lseek(file, 0, SEEK_CUR) == 8193,
        "regular scalar read passes requests larger than the old private limit");
    check(sys_read_nocancel(file, bytes, sizeof(bytes)) == 4 &&
        sys_read_nocancel(file, (void*)1, 1) == 0 && sys_read_nocancel(file, NULL, 0) == 0 &&
        sys_pread_nocancel(file, NULL, 0, 0) == 0 && sys_readv_nocancel(file, NULL, 0) == 0,
        "short EOF and zero reads use delivered results without touching empty destinations");
    check(sys_lseek(separate, 0, SEEK_CUR) == 0, "independent opens retain distinct logical cursors");
    int expected = dup(file);
    if (expected < 0 || close(expected)) abort();
    int alias = (int)sys_dup(file);
    int cloexec = (int)sys_fcntl_nocancel(alias, 67, 32);
    check(alias == expected && fcntl(alias, F_GETFD) == 0 && cloexec >= 32 &&
        fcntl(cloexec, F_GETFD) == FD_CLOEXEC,
        "regular dup and CLOEXEC duplication transfer the single lowest-slot capture");
    check(one_free_slot(alias, -1) && one_free_slot(alias, F_DUPFD) && one_free_slot(alias, 67),
        "regular alias duplication succeeds with one descriptor slot available");
    check(sys_lseek(file, 6, SEEK_SET) == 6 && sys_read_nocancel(alias, bytes, 5) == 5 &&
        !memcmp(bytes, "ghijk", 5) && sys_lseek(cloexec, 0, SEEK_CUR) == 11,
        "sequential reads through aliases advance the one logical cursor");
    check(sys_pread_nocancel(alias, bytes, 4, 2) == 4 && !memcmp(bytes, "cdef", 4) &&
        sys_lseek(file, 0, SEEK_CUR) == 11 && sys_pread_nocancel(alias, bytes, 1, -1) == bsd(-EINVAL),
        "positional reads preserve the shared cursor and reject negative offsets");
    struct iovec vectors[2] = { { bytes, 2 }, { bytes + 2, 3 } };
    before = guest_vector_calls;
    check(sys_readv_nocancel(alias, vectors, 2) == 5 && !memcmp(bytes, "lmnop", 5) &&
        guest_vector_calls == before + 1 && sys_lseek(file, 0, SEEK_CUR) == 16,
        "vector read enters one delivery adapter and advances its returned aggregate");
    check(sys_preadv_nocancel(alias, vectors, 2, 1) == 5 && !memcmp(bytes, "bcdef", 5) &&
        sys_lseek(file, 0, SEEK_CUR) == 16,
        "positional vector read uses its explicit offset without changing the cursor");
    guest_read_error = -EFAULT;
    check(sys_read_nocancel(alias, bytes, 8) == bsd(-EFAULT) && sys_lseek(file, 0, SEEK_CUR) == 16,
        "a delivered error is converted once without a native data fallback");
    guest_read_error = 0; guest_read_limit = 3;
    check(sys_read_nocancel(alias, bytes, 8) == 3 && sys_lseek(file, 0, SEEK_CUR) == 19,
        "a positive delivered prefix remains the public return count");
    guest_read_limit = -1;
    guest_read_override = (long)INT_MAX + 17;
    vectors[0].iov_len = (size_t)guest_read_override;
    check(sys_read_nocancel(alias, bytes, (size_t)guest_read_override) == guest_read_override &&
        sys_pread_nocancel(alias, bytes, (size_t)guest_read_override, 0) == guest_read_override &&
        sys_readv_nocancel(alias, vectors, 1) == guest_read_override &&
        sys_preadv_nocancel(alias, vectors, 1, 0) == guest_read_override,
        "all four public regular read results retain ssize_t width instead of errno's int width");
    guest_read_override = -1; vectors[0].iov_len = 2;
    before = native_calls;
    check(sys_write_nocancel(alias, "x", 1) == bsd(-EBADF) &&
        sys_writev_nocancel(alias, vectors, 1) == bsd(-EBADF) &&
        sys_pwrite_nocancel(alias, "x", 1, 0) == bsd(-EBADF) &&
        sys_pwritev_nocancel(alias, vectors, 1, 0) == bsd(-EBADF) && native_calls == before,
        "read-only regular aliases reject every write family without touching the inert pipe");
    check(sys_fcntl_nocancel(file, F_GETFL, 0) == BSD_O_RDONLY &&
        sys_fcntl_nocancel(alias, F_SETFL, BSD_O_APPEND) == 0 &&
        sys_fcntl_nocancel(file, F_GETFL, 0) == BSD_O_APPEND &&
        sys_fcntl_nocancel(cloexec, F_SETFL, 0) == 0,
        "regular access and supported status flags come from the shared logical description");
    check(sys_fcntl_nocancel(alias, F_SETFL, GUEST_O_ASYNC) == bsd(-EOPNOTSUPP) &&
        sys_fcntl_nocancel(file, F_GETFL, 0) == BSD_O_RDONLY,
        "managed files refuse asynchronous status without changing shared flags");
    check(sys_fcntl_nocancel(alias, F_SETFD, FD_CLOEXEC) == 0 &&
        sys_dup2(alias, alias) == alias && fcntl(alias, F_GETFD) == FD_CLOEXEC &&
        sys_fcntl_nocancel(alias, F_SETFD, 0) == 0 && fcntl(cloexec, F_GETFD) == FD_CLOEXEC &&
        sys_fcntl_nocancel(alias, F_SETFD, 8) == bsd(-EINVAL),
        "regular slot flags remain independent and same-slot dup2 preserves them");
    int target = dup(native);
    if (target < 0) abort();
    check(sys_dup2(alias, target) == target && fcntl(target, F_GETFD) == 0 &&
        sys_fstat64(target, &wide) == 0 && wide.st_dev == 301,
        "regular dup2 replaces an occupied destination and clears its CLOEXEC flag");
    int free_slot = dup(alias);
    if (free_slot < 0 || close(free_slot)) abort();
    check(sys_dup2(alias, free_slot) == free_slot && fcntl(free_slot, F_GETFD) == 0,
        "regular dup2 retains a capture that already occupies the free destination");
    check(sys_close_nocancel(file) == 0 && sys_read_nocancel(alias, bytes, 1) == 1 &&
        sys_lseek(target, 0, SEEK_CUR) == 20,
        "closing the original regular descriptor preserves aliases and their shared cursor");
    acquire_error = -ESTALE; before = guest_read_calls;
    check(sys_read_nocancel(alias, bytes, 1) == bsd(-ESTALE) && guest_read_calls == before &&
        fcntl(last_captured, F_GETFD) < 0, "failed regular admission closes the capture before delivery");
    acquire_error = 0;
    check(sys_close_nocancel(alias) == 0 && sys_close_nocancel(cloexec) == 0 &&
        sys_close_nocancel(target) == 0 && sys_close_nocancel(free_slot) == 0 &&
        sys_close_nocancel(separate) == 0, "regular aliases use the existing native close lifecycle");
}
#endif

#if defined(DARLING_TEST_PUBLIC_DIRECTORY) && !defined(VARIANT_DYLD)
static void directory_controls(void)
{
    namespace_route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
    int directory = (int)sys_open_nocancel("/directory", BSD_O_RDONLY, 0);
#if defined(DARLING_TEST_PUBLIC_PATH_QUERIES)
    unsigned leases = opens, anchored = node_at_stats, native_before = native_calls;
    check(sys_openat_nocancel(directory, "subdir", BSD_O_RDWR | BSD_O_CLOEXEC, 0) == bsd(-EISDIR) &&
        sys_openat_nocancel(directory, "child", BSD_O_WRONLY, 0) == bsd(-EROFS) &&
        node_anchor == directory && node_at_stats == anchored + 2 && opens == leases && native_calls == native_before,
        "write refusal uses the directory anchor and distinguishes regular files from directories");
#endif
    int options = (int)sys_open_nocancel("/directory", BSD_O_DIRECTORY | BSD_O_NONBLOCK | BSD_O_CLOEXEC, 0);
    check(directory >= 0 && options >= 0 && fcntl(directory, F_GETFD) == 0 &&
        fcntl(options, F_GETFD) == FD_CLOEXEC &&
        node_options == (DSERVER_READONLY_FILESYSTEM_OPEN_DIRECTORY | DSERVER_READONLY_FILESYSTEM_OPEN_NONBLOCK),
        "directory open preserves ordinary read-only, directory, nonblocking and per-slot CLOEXEC choices");
    struct stat narrow;
    darling_stat64_t wide;
    check(sys_fstat(directory, &narrow) == 0 && sys_fstat64(directory, &wide) == 0 &&
        S_ISDIR(narrow.st_mode) && S_ISDIR(wide.st_mode) && narrow.st_dev == 301 &&
        wide.st_dev == 301 && narrow.st_ino == 26 && wide.st_ino == 26 && wide.st_uid == 701 &&
        narrow.st_gid == 702 && wide.st_nlink == 2,
        "both directory fstat layouts project typed metadata rather than inert native pipe metadata");
    struct darling_attribute_status attributes;
    check(darling_readonly_attribute_status(directory, 0, NULL, 0, &attributes) == 0 &&
        attributes.managed && attributes.device == wide.st_dev && attributes.inode == wide.st_ino &&
        attributes.uid == wide.st_uid && attributes.gid == wide.st_gid && attributes.mode == wide.st_mode &&
        attributes.flags == wide.st_flags && attributes.links == wide.st_nlink,
        "directory attributes and fstat use the same recorded fields");
    char path[1024];
    const int queries[] = { F_GETPATH, F_GETPATH_NOFIRMLINK };
    unsigned paths = native_path_calls;
    for (unsigned i = 0; i < sizeof(queries) / sizeof(queries[0]); ++i) {
        copy_limit = -1;
        memset(path, 0x5a, sizeof(path));
        check(sys_fcntl_nocancel(directory, queries[i], (long)path) == 0 && !strcmp(path, "/directory") &&
            path[sizeof("/directory")] == 0x5a, "directory path queries write only the terminated authority path");
        check(sys_fcntl_nocancel(directory, queries[i], 0) == bsd(-EFAULT), "directory path queries preserve output faults");
        copy_limit = 4; memset(path, 0x5a, sizeof(path));
        check(sys_fcntl_nocancel(directory, queries[i], (long)path) == bsd(-EFAULT) &&
            !memcmp(path, "/dir", 4) && path[4] == 0x5a, "short pathname copy reports EFAULT and preserves its actual prefix");
    }
    check(sys_fstat64(directory, &wide) == bsd(-EFAULT), "directory metadata uses counted output delivery");
    copy_limit = -1;
    int alias = (int)sys_dup(directory);
    int cloexec = (int)sys_fcntl_nocancel(alias, 67, 32);
    check(alias >= 0 && cloexec >= 32 && fcntl(alias, F_GETFD) == 0 && fcntl(cloexec, F_GETFD) == FD_CLOEXEC,
        "directory aliases preserve ordinary and CLOEXEC duplication contracts");
    check(sys_fcntl_nocancel(options, F_GETFL, 0) == BSD_O_NONBLOCK &&
        sys_fcntl_nocancel(alias, F_SETFL, BSD_O_NONBLOCK | BSD_O_APPEND) == 0 &&
        sys_fcntl_nocancel(directory, F_GETFL, 0) == (BSD_O_NONBLOCK | BSD_O_APPEND) &&
        sys_fcntl_nocancel(cloexec, F_SETFL, 0) == 0 && sys_fcntl_nocancel(alias, F_GETFL, 0) == 0,
        "directory status flags are shared across aliases while independent opens retain separate flags");
    check(sys_fcntl_nocancel(alias, F_SETFL, GUEST_O_ASYNC) == bsd(-EOPNOTSUPP) &&
        sys_fcntl_nocancel(directory, F_GETFL, 0) == 0,
        "managed directories refuse asynchronous status without changing shared flags");
    check(sys_fcntl_nocancel(alias, F_SETFD, FD_CLOEXEC) == 0 && sys_dup2(alias, alias) == alias &&
        fcntl(alias, F_GETFD) == FD_CLOEXEC && sys_fcntl_nocancel(alias, F_SETFD, 0) == 0 &&
        fcntl(cloexec, F_GETFD) == FD_CLOEXEC, "directory descriptor flags remain per slot and same-slot dup2 preserves them");
    unsigned before = acquisitions;
    int file = (int)sys_openat_nocancel(alias, "child", BSD_O_CLOEXEC | BSD_O_NOFOLLOW, 0);
    check(file >= 0 && node_anchor == alias && acquisitions == before && !strcmp(captured_path, "child") &&
        final_policy == DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT,
        "relative openat submits the captured path and original descriptor to one transport capture without a local alias");
    check(sys_fstatat(alias, "child", &narrow, 0) == 0 && narrow.st_ino == 25 &&
        sys_fstatat64(alias, "child", &wide, BSD_AT_SYMLINK_NOFOLLOW) == 0 && wide.st_ino == 25 &&
        node_anchor == alias && final_policy == DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN &&
        acquisitions == before, "both fstatat layouts use the relative descriptor and explicit final-link policy");
    check(darling_readonly_attribute_status(alias, 1, "child", BSD_AT_SYMLINK_NOFOLLOW, &attributes) == 0 &&
        node_anchor == alias && final_policy == DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN &&
        attributes.managed && attributes.inode == wide.st_ino && attributes.mode == wide.st_mode &&
        attributes.uid == wide.st_uid && attributes.gid == wide.st_gid && attributes.links == wide.st_nlink,
        "relative attributes use the fstatat anchor, link policy and guest ownership");
    check(darling_readonly_attribute_status(alias, 1, "", 0, &attributes) == -ENOENT &&
        darling_readonly_attribute_status(-1, 0, NULL, 0, &attributes) == -EBADF,
        "invalid held object queries cannot succeed through native attributes");
    char changing[32] = "child"; mutate_path = changing;
    check(sys_fstatat64(alias, changing, &wide, 0) == 0 && !strcmp(changing, "changed") &&
        !strcmp(captured_path, "child"), "fstatat uses its one owned pathname snapshot after caller memory changes");
    before = node_at_stats;
    check(sys_fstatat64(BSD_AT_FDCWD, "child", &wide, 0) == 0 && node_at_stats == before &&
        sys_fstatat64(alias, "child", &wide, BSD_AT_REMOVEDIR) == bsd(-EINVAL) && node_at_stats == before,
        "AT_FDCWD uses effective cwd and invalid stat flags do not reach descriptor-relative transport");
    before = node_at_opens;
    set_perthread_wd(file);
    int plain = (int)sys_open("child", 0, 0);
    int plain_nc = (int)sys_open_nocancel("child", 0, 0);
    int current = (int)sys_openat_nocancel(BSD_AT_FDCWD, "child", 0, 0);
    check(sys_fsctl("child", 0, NULL, 0) == bsd(-ENOTDIR),
        "fsctl retains explicit thread descriptor errors during its metadata check");
    set_perthread_wd(LINUX_AT_FDCWD);
    check(sys_fsctl("child", 0, NULL, 0) == bsd(-ENOTTY),
        "fsctl checks the implicit cwd path before refusing an unsupported command");
    check(plain >= 0 && plain_nc >= 0 && current >= 0 && node_at_opens == before,
        "plain open and Darwin AT_FDCWD use managed cwd even with a native thread descriptor");
    if (plain >= 0) sys_close_nocancel(plain);
    if (plain_nc >= 0) sys_close_nocancel(plain_nc);
    if (current >= 0) sys_close_nocancel(current);
    int pipe_ends[2]; if (pipe2(pipe_ends, O_CLOEXEC)) abort();
    register_pipe(pipe_ends[0]);
    int closed = dup(alias); if (closed < 0 || close(closed)) abort();
    check(sys_openat_nocancel(closed, "child", 0, 0) == bsd(-EBADF) &&
        sys_fstatat64(closed, "child", &wide, 0) == bsd(-EBADF), "closed relative anchors fail before a selected lookup");
    int anchors[] = { -1, LINUX_AT_FDCWD, file, pipe_ends[0] };
    for (unsigned index = 0; index < sizeof(anchors) / sizeof(anchors[0]); ++index) {
        int anchor = anchors[index];
        long expected = bsd(anchor < 0 ? -EBADF : -ENOTDIR);
        before = opens;
        int invalid = (int)sys_openat_nocancel(anchor, "child", 0, 0);
        check(invalid == expected && opens == before, "relative openat refuses invalid and non-directory anchors");
        if (invalid >= 0) sys_close_nocancel(invalid);
        unsigned char saved[sizeof(narrow)], saved64[sizeof(wide)];
        memset(&narrow, 0x5a, sizeof(narrow));
        memset(&wide, 0x5a, sizeof(wide));
        memcpy(saved, &narrow, sizeof(narrow));
        memcpy(saved64, &wide, sizeof(wide));
        check(sys_fstatat(anchor, "child", &narrow, 0) == expected && !memcmp(saved, &narrow, sizeof(narrow)),
            "relative fstatat preserves output on descriptor failure");
        check(sys_fstatat64(anchor, "child", &wide, 0) == expected && !memcmp(saved64, &wide, sizeof(wide)),
            "relative fstatat64 preserves output on descriptor failure");
        check(sys_fchdir(anchor) == expected, "fchdir distinguishes invalid and non-directory anchors");
        before = node_at_opens;
        int absolute = (int)sys_openat_nocancel(anchor, "/regular", 0, 0);
        check(absolute >= 0 && node_at_opens == before &&
            sys_fstatat(anchor, "/regular", &narrow, 0) == 0 &&
            sys_fstatat64(anchor, "/regular", &wide, 0) == 0 && wide.st_ino == 25,
            "absolute openat and both fstatat layouts ignore an irrelevant directory argument");
        if (absolute >= 0) sys_close_nocancel(absolute);
    }
    before = opens;
    check(sys_open_nocancel("regular", BSD_O_DIRECTORY, 0) == bsd(-ENOTDIR) && opens == before,
        "O_DIRECTORY cannot publish a regular-file lease");
    memset(path, 0x5a, sizeof(path));
    for (unsigned i = 0; i < sizeof(queries) / sizeof(queries[0]); ++i) {
        check(sys_fcntl_nocancel(file, queries[i], (long)path) == bsd(-EOPNOTSUPP) &&
            sys_fcntl_nocancel(pipe_ends[0], queries[i], (long)path) == bsd(-EOPNOTSUPP) && path[0] == 0x5a,
            "regular and pipe pathname queries gain no native-path fallback");
    }
    route_error = -ESTALE;
    check(sys_fcntl(directory, F_GETPATH_NOFIRMLINK, (long)path) == bsd(-ESTALE) &&
        path[0] == 0x5a && native_path_calls == paths, "path selection failure leaves output untouched without fallback");
    route_error = 0;
    before = acquisitions;
    check(sys_fchdir(alias) == 0 && node_cwd_descriptor == alias &&
        node_cwd_operation == DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR &&
        sys_pthread_fchdir(alias) == 0 && node_cwd_operation == DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CHDIR &&
        sys_pthread_fchdir(-1) == 0 && acquisitions == before,
        "process and thread fchdir use one transport-owned descriptor while thread-clear needs none");
    node_cwd_error = -EACCES; before = native_calls;
    check(sys_fchdir(alias) == bsd(-EACCES) && sys_pthread_fchdir(alias) == bsd(-EACCES) &&
        native_calls == before, "refused managed directory changes never mutate the native cwd");
    node_cwd_error = 0;
    char bytes[8]; memset(bytes, 0x5a, sizeof(bytes));
    struct iovec vector = { bytes, sizeof(bytes) };
    unsigned reads = guest_read_calls, vectors = guest_vector_calls;
    check(sys_read_nocancel(alias, bytes, 1) == bsd(-EISDIR) &&
        sys_pread_nocancel(alias, bytes, 1, 0) == bsd(-EISDIR) &&
        sys_readv_nocancel(alias, &vector, 1) == bsd(-EISDIR) &&
        sys_preadv_nocancel(alias, &vector, 1, 0) == bsd(-EISDIR) &&
        guest_read_calls == reads && guest_vector_calls == vectors && bytes[0] == 0x5a,
        "all regular read families reject directory kind without a regular data operation");
#if defined(DARLING_TEST_PUBLIC_ENUMERATION)
    check(sys_lseek(alias, 0, SEEK_SET) == 0 && sys_write_nocancel(alias, "x", 1) == bsd(-EBADF),
        "enumeration enables directory rewind without admitting byte writes");
#else
    check(sys_lseek(alias, 0, SEEK_SET) == bsd(-EOPNOTSUPP) && sys_write_nocancel(alias, "x", 1) == bsd(-EBADF),
        "directory leases acquire neither a fabricated enumeration cursor nor write access");
#endif
    check(sys_dup2(alias, file) == file && fcntl(file, F_GETFD) == 0 &&
        sys_fstat64(file, &wide) == 0 && S_ISDIR(wide.st_mode),
        "directory dup2 replaces a regular descriptor and clears the destination CLOEXEC flag");
    check(sys_close_nocancel(directory) == 0 && sys_fcntl_nocancel(alias, F_GETPATH, (long)path) == 0 &&
        !strcmp(path, "/directory") && sys_fcntl_nocancel(alias, F_GETPATH_NOFIRMLINK, (long)path) == 0 &&
        !strcmp(path, "/directory"), "closing the original directory leaves its aliases usable");
    sys_close_nocancel(alias); sys_close_nocancel(cloexec); sys_close_nocancel(options); sys_close_nocancel(file);
    close(pipe_ends[0]); close(pipe_ends[1]);
}
#endif

#include "enumeration-controls.inc"

int main(int argc, char** argv)
{
#if defined(DARLING_TEST_STARTUP_PIPE_STREAMS) && !defined(VARIANT_DYLD)
    if (argc == 2 && !strcmp(argv[1], "--pipe-replacement")) {
        char byte;
        alarm(8);
        return !(read(STDIN_FILENO, &byte, 1) == 1 && byte == 'q' &&
            read(STDIN_FILENO, &byte, 1) == 0);
    }
#endif
    int native = (int)syscall(SYS_memfd_create, "readonly-open-fixture", 1);
    if (native < 0 || write(native, "original", 8) != 8 || lseek(native, 0, SEEK_SET)) return 2;
    char bytes[16] = {0};
    struct iovec vector = { bytes, 8 };
#if defined(DARLING_TEST_STARTUP_PIPE_STREAMS) && !defined(VARIANT_DYLD)
    (void)vector;
    managed_pipe_creation();
    startup_pipe_controls(native);
#if defined(DARLING_TEST_PUBLIC_FILE_READ)
    regular_file_controls(native);
#if defined(DARLING_TEST_PUBLIC_DIRECTORY)
    directory_controls();
#if defined(DARLING_TEST_PUBLIC_ENUMERATION)
    enumeration_controls();
#endif
#endif
#endif
#elif defined(DARLING_TEST_PUBLIC_FILE_OPEN) && !defined(VARIANT_DYLD)
    char path[32] = "relative";
    mutate_path = path;
    int file = (int)sys_open_nocancel(path, BSD_O_CLOEXEC | BSD_O_NOFOLLOW, 0);
    check(file >= 0 && !strcmp(captured_path, "relative") && !strcmp(path, "changed") &&
        captures == 1 && routes == 1 && opens == 1 && !native_calls &&
        final_policy == DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT && (fcntl(file, F_GETFD) & FD_CLOEXEC),
        "public open captures once and publishes an owned CLOEXEC alias");
    unsigned before = opens;
    unsigned native_before = native_calls;
    check(sys_openat_dprotected_np(-100, "/authenticated", BSD_O_RDONLY, 0,
        O_DP_AUTHENTICATE, 0, AUTH_OPEN_NOAUTHFD) == bsd(-EOPNOTSUPP) &&
        opens == before && native_calls == native_before,
        "managed authenticated open refuses before native descriptor checks or fallback");
    check(sys_openat_nocancel(123, "relative", BSD_O_CLOEXEC, 0) == bsd(-EOPNOTSUPP) &&
        sys_openat_nocancel(LINUX_AT_FDCWD, "relative", BSD_O_CLOEXEC, 0) == bsd(-EOPNOTSUPP) && opens == before,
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
    native_region_locks(native);
    native_ofd_locks(native);
    native_sync_flags(native);
    native_async_flags();
    pair_creation(false);
    pair_creation(true);
    int base = open("/dev", O_RDONLY | O_DIRECTORY);
    if (base < 0) abort();
    set_perthread_wd(base);
    int relative = (int)sys_open_nocancel("null", 0, 0);
    set_perthread_wd(LINUX_AT_FDCWD);
    check(relative >= 0, "native plain open resolves against the per-thread working directory");
    if (relative >= 0) sys_close_nocancel(relative);
    close(base);
    native_enumeration_controls(native);
    struct stat native_at;
    darling_stat64_t native_at64;
    check(sys_fstatat(-1, "/dev/null", &native_at, 0) == 0 && S_ISCHR(native_at.st_mode) &&
        sys_fstatat64(-1, "/dev/null", &native_at64, 0) == 0 && S_ISCHR(native_at64.st_mode) &&
        sys_fchdir(-1) == bsd(-EBADF), "Legacy fstatat layouts and fchdir preserve their native callbacks");
    check(sys_fcntl_nocancel(native, F_SETFD, FD_CLOEXEC) == 0 &&
        fcntl(native, F_GETFD) == FD_CLOEXEC &&
        sys_fcntl_nocancel(native, F_SETFD, 8) == 0 && fcntl(native, F_GETFD) == 0 &&
        sys_fcntl_nocancel(native, F_SETFD, FD_CLOEXEC | 8) == 0 &&
        fcntl(native, F_GETFD) == FD_CLOEXEC,
        "native F_SETFD accepts extra bits and retains only FD_CLOEXEC");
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
