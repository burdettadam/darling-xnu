/* Actual wrappers, adapter and common copy code with controlled RPC and
 * memory-transfer peers. This does not qualify guest execution or authority. */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_descriptor.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/readlink.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/readlinkat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/access.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/faccessat.h>
#include <darlingserver/rpc.h>

static unsigned checks, failures, routes, queries, native_calls, output_calls, cwd_calls;
static uint32_t selected_route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
static uint32_t caps = DSERVER_READONLY_FILESYSTEM_CAP_OPEN_DISPATCH | DSERVER_READONLY_FILESYSTEM_CAP_PATH_QUERIES;
static uint32_t observed_count, observed_mode, observed_basis, observed_policy;
static int observed_directory, observed_native_flags, route_error, operation_error, malformed;
static size_t observed_native_count;
static char observed_path[4096];
static char* mutate_path;
static const char link_text[] = "../target";
static char* protected_start;
static char* protected_end;

static void check(int condition, const char* label)
{
    ++checks;
    if (!condition) { ++failures; fprintf(stderr, "FAIL: %s\n", label); }
}
static long bsd(int value) { return errno_linux_to_bsd(value); }

void* _pthread_getspecific_direct(unsigned long key) { ++cwd_calls; return NULL; }
void _pthread_setspecific_direct(unsigned long key, void* value) { }
long native_sysconf(int name) { return name == 30 ? sysconf(_SC_PAGESIZE) : -1; }
int vchroot_prepare(struct vchroot_expand_args* args, int directory, const char* path, unsigned flags)
{
    if (!path) return -EFAULT;
    size_t length = strlen(path);
    if (length >= sizeof(args->path)) return -ENAMETOOLONG;
    memcpy(args->path, path, length + 1); args->dfd = directory; args->flags = flags;
    return 0;
}
int vchroot_expand(struct vchroot_expand_args* args) { return 0; }
long linux_syscall(long a, long b, long c, long d, long e, long f, int number)
{
    if (number == SYS_readlinkat || number == SYS_faccessat || number == 439) {
        ++native_calls; observed_directory = (int)a;
        if (number == SYS_readlinkat) {
            observed_native_count = (size_t)d;
            return d ? 7 : -EINVAL;
        }
        observed_mode = (uint32_t)c; observed_native_flags = (int)d;
        return 0;
    }
    if (number == SYS_process_vm_readv || number == SYS_process_vm_writev) {
        /* The local runner refuses process_vm_* with EPERM. This explicit
         * test seam reports counted transfers and controlled boundary faults;
         * it is not evidence of actual guest/native memory delivery. */
        int writing = number == SYS_process_vm_writev;
        if (writing) ++output_calls;
        const struct iovec* local = (const void*)b;
        const struct iovec* remote = (const void*)d;
        if (a != getpid() || c != 1 || e != 1 || f || local->iov_len != remote->iov_len) return -EINVAL;
        size_t count = remote->iov_len;
        uintptr_t address = (uintptr_t)remote->iov_base;
        if (address < 4096) return -EFAULT;
        if (protected_start && address < (uintptr_t)protected_end &&
            address + count > (uintptr_t)protected_start)
            count = address < (uintptr_t)protected_start ? (uintptr_t)protected_start - address : 0;
        if (!count) return -EFAULT;
        memcpy(writing ? remote->iov_base : local->iov_base, writing ? local->iov_base : remote->iov_base, count);
        return (long)count;
    }
    long result = syscall(number, a, b, c, d, e, f);
    return result < 0 ? -errno : result;
}

int dserver_rpc_readonly_filesystem_status(uint32_t* version, uint32_t* capacity, uint32_t* limit, uint32_t* capabilities)
{
    *version = DSERVER_READONLY_FILESYSTEM_PROTOCOL_VERSION;
    *capacity = DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY;
    *limit = DSERVER_READONLY_FILESYSTEM_READ_LIMIT; *capabilities = caps;
    return 0;
}
static unsigned development_requests;
static int development_error, development_malformed;
int dserver_rpc_development_filesystem_path_stat(uint32_t length, const uint8_t* path,
    uint32_t policy, uint32_t* kind, uint32_t* present, int32_t* device,
    uint64_t* inode, uint64_t* links, uint64_t* size, uint64_t* blocks512,
    uint64_t* block_size, uint32_t* uid, uint32_t* gid, uint32_t* permissions,
    uint32_t* flags, uint32_t* generation, int64_t* access_seconds,
    int32_t* access_nanoseconds, int64_t* modification_seconds,
    int32_t* modification_nanoseconds, int64_t* change_seconds,
    int32_t* change_nanoseconds, int64_t* birth_seconds,
    int32_t* birth_nanoseconds)
{
    ++development_requests;
    if (length != 8 || memcmp(path, "/managed", length) ||
        (policy != DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW &&
         policy != DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN)) return -EINVAL;
    if (development_error) return development_error;
    *kind = DARLING_RECORDED_KIND_REGULAR;
    *present = DARLING_RECORDED_STAT_BASE;
    *device = 1; *inode = 7; *links = 1; *size = 12; *blocks512 = 1;
    *block_size = development_malformed ? 0 : 4096;
    *uid = 0; *gid = 0; *permissions = 0644; *flags = 0; *generation = 0;
    *access_seconds = 0; *access_nanoseconds = 0;
    *modification_seconds = 0; *modification_nanoseconds = 0;
    *change_seconds = 0; *change_nanoseconds = 0;
    *birth_seconds = 0; *birth_nanoseconds = 0;
    return 0;
}
int dserver_rpc_readonly_filesystem_cwd(uint32_t operation, uint32_t length, const uint8_t* path, uint32_t* route)
{
    ++routes;
    if (operation != DSERVER_READONLY_FILESYSTEM_CWD_ROUTE_QUERY || length || path) return -EINVAL;
    if (mutate_path) { strcpy(mutate_path, "changed"); mutate_path = NULL; }
    *route = selected_route;
    return route_error;
}
static int capture_query(int directory, int anchored, uint32_t length, const uint8_t* path)
{
    ++queries; observed_directory = anchored ? directory : -1;
    if (!length || length >= sizeof(observed_path) || memchr(path, 0, length)) return -EINVAL;
    memcpy(observed_path, path, length); observed_path[length] = 0;
    if (anchored) {
        struct stat value;
        if (fstat(directory, &value)) return -errno;
        if (!S_ISDIR(value.st_mode)) return -ENOTDIR;
    }
    return operation_error;
}
static int readlink_query(int directory, int anchored, uint32_t length, const uint8_t* path,
    uint32_t count, uint32_t* actual, uint8_t* target)
{
    observed_count = count;
    int error = capture_query(directory, anchored, length, path);
    if (error) return error;
    if (count > DSERVER_READONLY_FILESYSTEM_READLINK_LIMIT) return -EINVAL;
    *actual = count < sizeof(link_text) - 1 ? count : sizeof(link_text) - 1;
    memcpy(target, link_text, *actual);
    if (malformed == 1) *actual = count + 1;
    if (malformed == 2 && *actual) target[0] = 0;
    return malformed == 3 ? 1 : 0;
}
int dserver_rpc_readonly_filesystem_readlink_path(uint32_t length, const uint8_t* path,
    uint32_t count, uint32_t* actual, uint8_t* target)
{ return readlink_query(-1, 0, length, path, count, actual, target); }
int dserver_rpc_readonly_filesystem_readlink_at(int directory, uint32_t length, const uint8_t* path,
    uint32_t count, uint32_t* actual, uint8_t* target)
{ return readlink_query(directory, 1, length, path, count, actual, target); }
static int access_query(int directory, int anchored, uint32_t length, const uint8_t* path,
    uint32_t mode, uint32_t basis, uint32_t policy)
{
    observed_mode = mode; observed_basis = basis; observed_policy = policy;
    int error = capture_query(directory, anchored, length, path);
    return error ? error : malformed ? 1 : 0;
}
int dserver_rpc_readonly_filesystem_access_path(uint32_t length, const uint8_t* path,
    uint32_t mode, uint32_t basis, uint32_t policy)
{ return access_query(-1, 0, length, path, mode, basis, policy); }
int dserver_rpc_readonly_filesystem_access_at(int directory, uint32_t length, const uint8_t* path,
    uint32_t mode, uint32_t basis, uint32_t policy)
{ return access_query(directory, 1, length, path, mode, basis, policy); }

static void legacy_controls(void)
{
    selected_route = DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE;
    caps = DSERVER_READONLY_FILESYSTEM_CAP_OPEN_DISPATCH;
    char output[16]; unsigned prior_queries = queries;
    long ordinary = sys_readlink("link", output, sizeof(output));
    if (ordinary != 7) fprintf(stderr, "ordinary readlink result=%ld native=%u routes=%u errno=%d page=%ld\n",
        ordinary, native_calls, routes, errno, native_sysconf(30));
    check(ordinary == 7 && observed_directory == -100,
          "ordinary Legacy readlink keeps native thread cwd");
    check(sys_readlinkat(57, "link", output, (size_t)INT_MAX + 1) == 7 &&
          observed_native_count == (size_t)INT_MAX + 1 && observed_directory == 57,
          "Legacy readlinkat count is not narrowed");
    check(sys_readlinkat(-2, "link", NULL, 0) == bsd(-EINVAL), "Legacy zero behavior comes from callback");
    check(sys_access("item", 4) == 0 && observed_directory == -100 && observed_mode == 4,
          "Legacy access keeps native thread cwd");
    check(sys_faccessat(59, "link", 1, BSD_AT_EACCESS | BSD_AT_SYMLINK_NOFOLLOW) == 0 &&
          observed_directory == 59 && observed_native_flags == 0x300,
          "Legacy faccessat preserves native flag translation");
    check(queries == prior_queries, "Legacy makes no appended request");
}

#if defined(DARLING_TEST_PUBLIC_PATH_QUERIES) && !defined(VARIANT_DYLD)
static void selected_controls(void)
{
    selected_route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
    caps |= DSERVER_READONLY_FILESYSTEM_CAP_PATH_QUERIES;
    char output[32]; memset(output, '!', sizeof(output));
    unsigned prior_native = native_calls, prior_cwd = cwd_calls;
    check(sys_readlink("link", output, sizeof(output)) == 9 && !memcmp(output, link_text, 9) &&
          output[9] == '!' && observed_directory == -1, "readlink returns exact literal bytes without NUL");
    check(cwd_calls == prior_cwd, "ordinary Managed readlink uses authenticated cwd");
    memset(output, '!', sizeof(output));
    check(sys_readlinkat(-2, "link", output, 3) == 3 && !memcmp(output, "../", 3) && output[3] == '!',
          "short target buffer truncates without appended NUL");
    check(sys_readlinkat(-2, "link", output, 9) == 9 && observed_count == 9, "exact target count");
    check(sys_readlinkat(-2, "link", output, (size_t)INT_MAX + 1) == 9 && observed_count == 4096,
          "size_t above INT_MAX reaches bounded transport without narrowing");
    check(sys_readlinkat(-2, "link", output, (size_t)LONG_MAX) == 9 && observed_count == 4096,
          "largest representable signed result count is bounded without narrowing");
    unsigned before = queries;
    check(sys_readlinkat(-2, "link", output, SIZE_MAX) == bsd(-EINVAL) && queries == before,
          "implementation-defined oversized count rejected before query");
    check(sys_readlink("link", output, -1) == bsd(-EINVAL) && queries == before,
          "negative raw legacy readlink count rejected");
    before = output_calls;
    check(sys_readlinkat(-2, "link", NULL, 0) == 0 && observed_count == 0 && output_calls == before,
          "zero validates link without destination access");
    operation_error = -EINVAL;
    check(sys_readlinkat(-2, "regular", NULL, 0) == bsd(-EINVAL), "zero retains non-link error");
    operation_error = -ENOENT;
    check(sys_readlinkat(-2, "missing", NULL, 0) == bsd(-ENOENT), "zero retains lookup error");
    operation_error = 0;
    before = queries;
    check(sys_readlinkat(-2, NULL, output, 4) == bsd(-EFAULT) && queries == before, "bad input is copied safely");
    check(sys_readlinkat(-2, "", output, 4) == bsd(-ENOENT) && queries == before, "empty path is refused");
    char long_path[4097]; memset(long_path, 'x', sizeof(long_path)); long_path[4096] = 0;
    check(sys_readlinkat(-2, long_path, output, 4) == bsd(-ENAMETOOLONG) && queries == before,
          "path capacity checked before request");
    char input[16] = "link"; mutate_path = input;
    check(sys_readlinkat(-2, input, output, 4) == 4 && !strcmp(observed_path, "link") && !strcmp(input, "changed"),
          "path bytes captured before authenticated routing");

    int directory = open("/tmp", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    int alias = directory < 0 ? -1 : dup(directory);
    check(directory >= 0 && alias >= 0, "temporary directory anchors acquired");
    if (directory >= 0) close(directory);
    check(sys_readlinkat(alias, "link", output, 4) == 4 && observed_directory == alias,
          "relative anchor uses surviving real alias");
    check(sys_faccessat(alias, "item", 4, 0) == 0 && observed_directory == alias,
          "access forwards relative anchor");
    if (alias >= 0) close(alias);
    check(sys_readlinkat(alias, "link", output, 4) == bsd(-EBADF), "closed relative anchor stays EBADF");
    int pipes[2]; int made_pipe = pipe(pipes);
    check(made_pipe == 0, "non-directory anchor acquired");
    if (made_pipe == 0) {
        check(sys_readlinkat(pipes[0], "link", output, 4) == bsd(-ENOTDIR), "non-directory anchor stays ENOTDIR");
        close(pipes[0]); close(pipes[1]);
    }
    check(sys_readlinkat(-999, "/link", output, 4) == 4 && observed_directory == -1,
          "absolute readlinkat omits unused invalid dirfd");
    check(sys_faccessat(-999, "/item", 0, 0) == 0 && observed_directory == -1,
          "absolute faccessat omits unused invalid dirfd");
    check(sys_readlinkat(-100, "/link", output, 4) == 4 && observed_directory == -1,
          "absolute path ignores the Linux cwd sentinel");
    before = queries;
    check(sys_readlinkat(-100, "link", output, 4) == bsd(-EBADF) && queries == before,
          "Linux cwd sentinel is not a Darwin relative descriptor");

    for (int mode = 0; mode <= 7; ++mode)
        check(sys_access("item", mode) == 0 && observed_mode == (uint32_t)mode &&
              observed_basis == DSERVER_READONLY_FILESYSTEM_CREDENTIAL_REAL &&
              observed_policy == DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW,
              "access forwards documented modes with real IDs and following policy");
    const int flags[] = {0, BSD_AT_EACCESS, BSD_AT_SYMLINK_NOFOLLOW, BSD_AT_EACCESS | BSD_AT_SYMLINK_NOFOLLOW};
    for (unsigned i = 0; i < sizeof(flags) / sizeof(flags[0]); ++i)
        check(sys_faccessat(-2, "item", 4, flags[i]) == 0 &&
              observed_basis == ((flags[i] & BSD_AT_EACCESS) ? 1u : 0u) &&
              observed_policy == ((flags[i] & BSD_AT_SYMLINK_NOFOLLOW) ? 2u : 0u),
              "faccessat carries explicit credential and final-link policy");
    before = queries;
    check(sys_access("item", 8) == bsd(-EINVAL) && queries == before, "invalid access mode refused");
    check(sys_faccessat(-2, "item", 4, BSD_AT_REMOVEDIR) == bsd(-EINVAL) && queries == before,
          "unrelated at flags refused");
    operation_error = -EROFS;
    check(sys_access("item", 2) == bsd(-EROFS), "read-only write refusal preserved");
    operation_error = -EACCES;
    check(sys_access("item", 4) == bsd(-EACCES), "authority permission refusal preserved");
    operation_error = 0;
    for (malformed = 1; malformed <= 3; ++malformed) {
        memset(output, '!', sizeof(output));
        check(sys_readlinkat(-2, "link", output, sizeof(output)) == bsd(-EBADMSG) && output[0] == '!',
              "malformed link reply rejected before guest output");
    }
    malformed = 1;
    check(sys_access("item", 0) == bsd(-EBADMSG), "positive access status is malformed");
    malformed = 0; caps &= ~DSERVER_READONLY_FILESYSTEM_CAP_PATH_QUERIES;
    before = queries;
    check(sys_readlinkat(-2, "link", output, 4) == bsd(-EOPNOTSUPP) && queries == before,
          "old peer capability refusal precedes appended query");
    caps |= DSERVER_READONLY_FILESYSTEM_CAP_PATH_QUERIES;
    route_error = -ENXIO;
    check(sys_access("item", 0) == bsd(-ENXIO), "route retirement error is terminal");
    route_error = 0; selected_route = 99;
    check(sys_access("item", 0) == bsd(-EBADMSG), "unknown route is terminal");
    selected_route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
    check(native_calls == prior_native && cwd_calls == prior_cwd, "Managed queries never fall back to native lookup or cwd");

    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    char* guard = mmap(NULL, page * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    check(guard != MAP_FAILED, "guarded output allocated");
    if (guard != MAP_FAILED) {
        check(mprotect(guard + page, page, PROT_NONE) == 0, "output tail protected");
        protected_start = guard + page; protected_end = guard + page * 2;
        memset(guard + page - 3, '!', 3);
        check(sys_readlinkat(-2, "link", guard + page - 3, 9) == bsd(-EFAULT) &&
              !memcmp(guard + page - 3, "../", 3), "short copy reports EFAULT and retains written prefix");
        check(sys_readlinkat(-2, "link", guard + page, 9) == bsd(-EFAULT), "fully faulted output reports EFAULT");
        before = queries;
        check(sys_readlinkat(-2, guard + page, output, 9) == bsd(-EFAULT) && queries == before,
              "faulted input stops before authority query");
        check(munmap(guard, page * 2) == 0, "guarded output removed");
        protected_start = protected_end = NULL;
    }
}
#endif

int main(void)
{
    legacy_controls();
#if defined(DARLING_TEST_PUBLIC_PATH_QUERIES) && !defined(VARIANT_DYLD)
    selected_controls();
#else
    check(routes == 0, "default and dyld wrappers keep the old route");
#endif
    struct darling_recorded_path_stat selected = {.kind = 93};
    check(darling_development_path_stat_guest("/managed", (size_t)sysconf(_SC_PAGESIZE),
          DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW, &selected) == -EOPNOTSUPP &&
          selected.kind == 93 && development_requests == 0,
          "peer without development stat cannot receive the appended request");
    caps = DSERVER_READONLY_FILESYSTEM_CAP_DEVELOPMENT_PATH_STAT;
    development_error = -ENXIO;
    check(darling_development_path_stat_guest("/managed", (size_t)sysconf(_SC_PAGESIZE),
          DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW, &selected) == -ENXIO &&
          selected.kind == 93 && development_requests == 1,
          "unselected writable request refuses without changing output");
    development_error = 0;
    check(darling_development_path_stat_guest("/managed", (size_t)sysconf(_SC_PAGESIZE),
          DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN, &selected) == 0 &&
          selected.kind == DARLING_RECORDED_KIND_REGULAR && selected.fields.uid == 0 &&
          selected.fields.inode == 7 && development_requests == 2,
          "selected writable request returns one checked tuple");
    selected.kind = 93; development_malformed = 1;
    check(darling_development_path_stat_guest("/managed", (size_t)sysconf(_SC_PAGESIZE),
          DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW, &selected) == -EBADMSG &&
          selected.kind == 93 && development_requests == 3,
          "malformed writable reply cannot publish metadata");
    printf("path queries: %u checks, %u failures\n", checks, failures);
    return failures ? 1 : 0;
}
