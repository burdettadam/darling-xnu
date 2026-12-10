/* Actual dormant adapter with real Linux descriptor identity/lifetime and a
 * controlled matching RPC peer. These controls do not qualify a guest ABI. */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_descriptor.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/nofile_limit.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darlingserver/rpc.h>

static unsigned checks, failures, status_calls, classify_calls, open_calls;
static unsigned open_policy_calls;
static unsigned open_cwd_calls, classify_dispatch_calls;
static unsigned owned_pipe_calls;
static dev_t owned_pipe_device;
static ino_t owned_pipe_inode;
static int owned_pipe_error, owned_pipe_bad_access;
static uint32_t owned_pipe_route = DSERVER_READONLY_FILESYSTEM_ROUTE_OWNED_PIPE;
static uint32_t observed_policy = UINT32_MAX;
static unsigned read_calls, seek_calls, describe_calls, set_flags_calls, close_calls;
static unsigned stat_calls;
static int stat_case;
static unsigned memory_calls, native_read_calls;
static int memory_error;
static unsigned input_memory_calls, limit_calls;
static int guest_limit = -1, limit_fd = -1;
static int input_memory_error;
static const char* expected_path = "/object";
static char* guest_path_to_mutate;
static void (*read_reply_hook)(void);
static int status_error, classify_error, operation_error, open_error;
static int malformed_route, malformed_metadata, malformed_count, malformed_offset;
static int malformed_access, malformed_flags, flagless_open, last_received = -1;
static uint32_t capabilities = DSERVER_READONLY_FILESYSTEM_CAPABILITIES;
static int replace_fd = -1, replacement_fd = -1;
static const char contents[] = "selected-data";
struct lease {
    int reader;
    dev_t device;
    ino_t inode;
    uint64_t offset;
    uint32_t flags;
};
static struct lease leases[24];
static unsigned lease_count;
static unsigned guest_scalar_calls, guest_vector_calls;
static int guest_read_status;
static uint64_t guest_actual, guest_requested, guest_destination;
static uint32_t guest_operation;
static int64_t guest_offset;
static int guest_metadata_control;
static const void* guest_metadata_start;
static size_t guest_metadata_size;
static long guest_metadata_limit = -1;
static const struct iovec* guest_expected_vectors;
static size_t guest_expected_count;
static struct iovec* guest_mutate_vectors;
static int guest_wire_valid;
static int guest_allocation_error, guest_live_mappings;
static int directory_output_control;
static void* directory_output_start;
static size_t directory_output_size;
static long directory_output_limit = -1;

static void check(int condition, const char* label)
{
    ++checks;
    if (!condition) {
        ++failures;
        fprintf(stderr, "FAIL: %s (errno %d)\n", label, errno);
    }
}

long linux_syscall(long a1, long a2, long a3, long a4, long a5, long a6, int number)
{
    if (guest_metadata_control && number == SYS_mmap && guest_allocation_error)
        return -guest_allocation_error;
    if (number == SYS_close)
        ++close_calls;
    if (number == SYS_read || number == SYS_pread64)
        ++native_read_calls;
    if (number == SYS_process_vm_writev) {
        ++memory_calls;
        if (memory_error)
            return -memory_error;
        if (directory_output_control) {
            const struct iovec* local = (const void*)a2;
            const struct iovec* remote = (const void*)a4;
            if (a3 != 1 || a5 != 1 || remote->iov_base != directory_output_start ||
                remote->iov_len > directory_output_size || local->iov_len != remote->iov_len) return -EFAULT;
            size_t count = remote->iov_len;
            if (directory_output_limit >= 0 && count > (size_t)directory_output_limit)
                count = (size_t)directory_output_limit;
            memcpy(remote->iov_base, local->iov_base, count);
            return (long)count;
        }
    }
    if (number == SYS_process_vm_readv) {
        ++input_memory_calls;
        if (input_memory_error)
            return -input_memory_error;
        if (guest_metadata_control) {
            const struct iovec* local = (const void*)a2;
            const struct iovec* remote = (const void*)a4;
            if (a3 != 1 || a5 != 1 || remote->iov_base != guest_metadata_start ||
                remote->iov_len > guest_metadata_size || local->iov_len != remote->iov_len) return -EFAULT;
            size_t count = remote->iov_len;
            if (guest_metadata_limit >= 0 && count > (size_t)guest_metadata_limit) count = (size_t)guest_metadata_limit;
            memcpy(local->iov_base, remote->iov_base, count);
            return (long)count;
        }
    }
    long result = syscall(number, a1, a2, a3, a4, a5, a6);
    if (guest_metadata_control && result >= 0) {
        if (number == SYS_mmap) ++guest_live_mappings;
        if (number == SYS_munmap) --guest_live_mappings;
    }
    return result < 0 ? -errno : result;
}

static struct lease* lookup(int fd)
{
    struct stat status;
    if (fstat(fd, &status) != 0)
        return NULL;
    for (unsigned index = 0; index < lease_count; ++index)
        if (leases[index].device == status.st_dev && leases[index].inode == status.st_ino)
            return &leases[index];
    return NULL;
}

/* Controlled guest-limit query. The candidate fd itself is a real native
 * lease; the full guest limit state is outside this host fixture. */
int nofile_limit_exceeded(int fd)
{
    ++limit_calls;
    limit_fd = fd;
    int flags = fcntl(fd, F_GETFD);
    check(fd == last_received && flags >= 0 && (flags & FD_CLOEXEC) && lookup(fd),
        "guest limit is checked against the actual owned received CLOEXEC lease");
    return guest_limit >= 0 && fd >= guest_limit;
}

int dserver_rpc_readonly_filesystem_status(uint32_t* version, uint32_t* capacity,
    uint32_t* limit, uint32_t* features)
{
    ++status_calls;
    if (guest_path_to_mutate) {
        guest_path_to_mutate[0] = '!';
        guest_path_to_mutate = NULL;
    }
    if (replace_fd >= 0) {
        check(dup2(replacement_fd, replace_fd) == replace_fd,
            "fixture replaces original number while adapter holds the captured object");
        replace_fd = -1;
    }
    *version = DSERVER_READONLY_FILESYSTEM_PROTOCOL_VERSION;
    *capacity = DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY;
    *limit = DSERVER_READONLY_FILESYSTEM_READ_LIMIT;
    *features = capabilities;
    return status_error;
}

int dserver_rpc_readonly_filesystem_classify(int fd, uint32_t* route)
{
    ++classify_calls;
    check((fcntl(fd, F_GETFD) & FD_CLOEXEC) != 0, "classification receives a retained CLOEXEC alias");
    *route = UINT32_MAX;
    if (classify_error)
        return classify_error;
    if (malformed_route)
        return 0;
    struct stat status;
    if (fstat(fd, &status) != 0)
        return -errno;
    if (lookup(fd) && (fcntl(fd, F_GETFL) & O_ACCMODE) == O_WRONLY)
        *route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
    else if (S_ISFIFO(status.st_mode))
        return -EBADF;
    else
        *route = DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE;
    return 0;
}

int dserver_rpc_readonly_filesystem_classify_dispatch(int fd, uint32_t* route)
{
    ++classify_dispatch_calls;
    return dserver_rpc_readonly_filesystem_classify(fd, route);
}

int dserver_rpc_readonly_filesystem_classify_owned_pipe(int fd, uint32_t* route, uint32_t* access)
{
    ++owned_pipe_calls;
    if (owned_pipe_error) return owned_pipe_error;
    struct stat status;
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fstat(fd, &status)) return -errno;
    if (status.st_dev != owned_pipe_device || status.st_ino != owned_pipe_inode ||
        !S_ISFIFO(status.st_mode) || (flags & O_PATH)) return -EBADF;
    *route = owned_pipe_route;
    *access = owned_pipe_bad_access ? 3 : owned_pipe_route == DSERVER_READONLY_FILESYSTEM_ROUTE_OWNED_PIPE ?
        (flags & O_ACCMODE) == O_RDONLY ? DSERVER_READONLY_FILESYSTEM_ACCESS_READ :
        DSERVER_READONLY_FILESYSTEM_ACCESS_WRITE : 0;
    return 0;
}

static void metadata(uint32_t* kind, uint32_t* uid, uint32_t* gid, uint32_t* mode,
    uint64_t* size, uint64_t* links, uint64_t* revision)
{
    *kind = malformed_metadata ? 9 : DSERVER_READONLY_FILESYSTEM_KIND_REGULAR;
    *uid = 701; *gid = 702; *mode = 0400;
    *size = sizeof(contents) - 1; *links = 2; *revision = 3;
}

static int open_reply(uint32_t length, const uint8_t* path,
    int* writer, uint32_t* kind, uint32_t* uid, uint32_t* gid, uint32_t* mode,
    uint64_t* size, uint64_t* links, uint64_t* revision)
{
    check(length == strlen(expected_path) && memcmp(path, expected_path, length) == 0,
        "adapter sends exact bounded absolute path");
    if (open_error)
        return open_error;
    int ends[2];
    if (lease_count == sizeof(leases) / sizeof(leases[0]) || pipe2(ends, O_CLOEXEC) != 0)
        abort();
    struct stat status;
    if (fstat(ends[1], &status) != 0)
        abort();
    leases[lease_count++] = (struct lease){ends[0], status.st_dev, status.st_ino, 0, 0};
    if (flagless_open && fcntl(ends[1], F_SETFD, 0) != 0)
        abort();
    last_received = ends[1];
    *writer = ends[1];
    metadata(kind, uid, gid, mode, size, links, revision);
    return 0;
}

int dserver_rpc_readonly_filesystem_open(uint32_t length, const uint8_t* path,
    int* writer, uint32_t* kind, uint32_t* uid, uint32_t* gid, uint32_t* mode,
    uint64_t* size, uint64_t* links, uint64_t* revision)
{
    ++open_calls;
    return open_reply(length, path, writer, kind, uid, gid, mode, size, links, revision);
}

int dserver_rpc_readonly_filesystem_open_policy(uint32_t length, const uint8_t* path,
    uint32_t final_symlink, int* writer, uint32_t* kind, uint32_t* uid, uint32_t* gid,
    uint32_t* mode, uint64_t* size, uint64_t* links, uint64_t* revision)
{
    ++open_policy_calls;
    observed_policy = final_symlink;
    return open_reply(length, path, writer, kind, uid, gid, mode, size, links, revision);
}

int dserver_rpc_readonly_filesystem_open_cwd(uint32_t length, const uint8_t* path,
    uint32_t final_symlink, int* writer, uint32_t* kind, uint32_t* uid, uint32_t* gid,
    uint32_t* mode, uint64_t* size, uint64_t* links, uint64_t* revision)
{
    ++open_cwd_calls;
    observed_policy = final_symlink;
    return open_reply(length, path, writer, kind, uid, gid, mode, size, links, revision);
}

static int read_reply(int fd, uint64_t offset, uint32_t count, uint32_t* actual,
    uint8_t* data, int sequential)
{
    ++read_calls;
    struct lease* lease = lookup(fd);
    if (!lease)
        return -EBADF;
    /* Deliberately change local reply storage even on refusal: the adapter
     * must not expose uncommitted outputs to its caller. */
    if (operation_error) {
        *actual = count;
        memset(data, 0x5c, count);
        return operation_error;
    }
    if (sequential)
        offset = lease->offset;
    uint32_t available = offset >= sizeof(contents) - 1 ? 0 : (uint32_t)(sizeof(contents) - 1 - offset);
    *actual = available < count ? available : count;
    if (*actual)
        memcpy(data, contents + offset, *actual);
    if (sequential)
        lease->offset += *actual;
    if (malformed_count)
        *actual = count + 1;
    if (read_reply_hook)
        read_reply_hook();
    return 0;
}

int dserver_rpc_readonly_filesystem_read(int fd, uint32_t count, uint32_t* actual, uint8_t* data)
{
    return read_reply(fd, 0, count, actual, data, 1);
}

int dserver_rpc_readonly_filesystem_read_at(int fd, uint64_t offset, uint32_t count,
    uint32_t* actual, uint8_t* data)
{
    return read_reply(fd, offset, count, actual, data, 0);
}

/* Protocol-only delivery peer: no bytes or reported client count are used to
 * implement a public read here. The real Server provider has separate tests. */
int dserver_rpc_readonly_filesystem_read_guest(int fd, uint64_t destination, uint64_t requested,
    uint32_t operation, int64_t offset, uint64_t* actual)
{
    ++guest_scalar_calls;
    if (!lookup(fd)) return -EBADF;
    guest_destination = destination; guest_requested = requested;
    guest_operation = operation; guest_offset = offset;
    if (guest_read_status) return guest_read_status;
    *actual = guest_actual; return 0;
}

static uint64_t load_little_u64(const uint8_t* bytes)
{
    uint64_t value = 0;
    for (unsigned index = 0; index < 8; ++index) value |= (uint64_t)bytes[index] << (index * 8);
    return value;
}

int dserver_rpc_readonly_filesystem_readv_guest(int fd, uint32_t operation, int64_t offset,
    uint32_t count, uint32_t size0, const uint8_t* slice0, uint32_t size1, const uint8_t* slice1,
    uint32_t size2, const uint8_t* slice2, uint32_t size3, const uint8_t* slice3, uint64_t* actual)
{
    ++guest_vector_calls;
    if (!lookup(fd)) return -EBADF;
    if (guest_mutate_vectors) {
        guest_mutate_vectors[0] = (struct iovec){ (void*)1, 99 };
        guest_mutate_vectors = NULL;
    }
    guest_operation = operation; guest_offset = offset;
    const uint32_t sizes[4] = { size0, size1, size2, size3 };
    const uint8_t* slices[4] = { slice0, slice1, slice2, slice3 };
    guest_wire_valid = count == guest_expected_count;
    for (unsigned slice = 0; slice < 4; ++slice) {
        size_t first = (size_t)slice * 256;
        size_t entries = count > first ? count - first : 0;
        if (entries > 256) entries = 256;
        if (sizes[slice] != entries * 16 || (!slices[slice] && entries)) {
            guest_wire_valid = 0; continue;
        }
        for (size_t entry = 0; entry < entries; ++entry) {
            const struct iovec* wanted = &guest_expected_vectors[first + entry];
            const uint8_t* tuple = slices[slice] + entry * 16;
            if (load_little_u64(tuple) != (uint64_t)(uintptr_t)wanted->iov_base ||
                load_little_u64(tuple + 8) != wanted->iov_len) guest_wire_valid = 0;
        }
    }
    if (guest_read_status) return guest_read_status;
    *actual = guest_actual; return 0;
}

int dserver_rpc_readonly_filesystem_seek(int fd, int64_t displacement, uint32_t origin, uint64_t* offset)
{
    ++seek_calls;
    struct lease* lease = lookup(fd);
    if (!lease)
        return -EBADF;
    *offset = UINT64_MAX;
    if (operation_error)
        return operation_error;
    if (malformed_offset)
        return 0;
    uint64_t base = origin == DSERVER_READONLY_FILESYSTEM_SEEK_BEGIN ? 0 :
        origin == DSERVER_READONLY_FILESYSTEM_SEEK_CURRENT ? lease->offset : sizeof(contents) - 1;
    if (displacement < 0 && (uint64_t)(-(displacement + 1)) + 1 > base)
        return -EINVAL;
    lease->offset = base + displacement;
    *offset = lease->offset;
    return 0;
}

int dserver_rpc_readonly_filesystem_describe(int fd, uint32_t* kind, uint32_t* uid,
    uint32_t* gid, uint32_t* mode, uint64_t* size, uint64_t* links, uint64_t* revision,
    uint64_t* offset, uint32_t* access, uint32_t* flags)
{
    ++describe_calls;
    struct lease* lease = lookup(fd);
    if (!lease)
        return -EBADF;
    metadata(kind, uid, gid, mode, size, links, revision);
    *offset = malformed_offset ? UINT64_MAX : lease->offset;
    *access = malformed_access ? 3 : DSERVER_READONLY_FILESYSTEM_ACCESS_READ;
    *flags = malformed_flags ? 2 : lease->flags;
    return operation_error;
}

static int stat_values(uint32_t* present, int32_t* device, uint64_t* inode,
    uint64_t* links, uint64_t* size, uint64_t* blocks512,
    uint64_t* block_size, uint32_t* uid, uint32_t* gid,
    uint32_t* permissions, uint32_t* flags, uint32_t* generation,
    int64_t* access_seconds, int32_t* access_nanoseconds, int64_t* modification_seconds,
    int32_t* modification_nanoseconds, int64_t* change_seconds, int32_t* change_nanoseconds,
    int64_t* birth_seconds, int32_t* birth_nanoseconds)
{
    *present = DARLING_RECORDED_STAT_ALL;
    *device = -301;
    *inode = 77;
    *links = 3;
    *size = 99;
    *blocks512 = 8;
    *block_size = 4096;
    *uid = 31;
    *gid = 47;
    *permissions = 04750;
    *flags = 0;
    *generation = 57;
    *access_seconds = -7;
    *access_nanoseconds = 123;
    *modification_seconds = 15;
    *modification_nanoseconds = 456;
    *change_seconds = 20;
    *change_nanoseconds = 789;
    *birth_seconds = -8;
    *birth_nanoseconds = 999;
    if (stat_case == 1 || stat_case == 2) {
        *present = DARLING_RECORDED_STAT_BASE;
        *birth_seconds = stat_case == 1 ? 0 : -8;
        *birth_nanoseconds = 0;
    }
    if (stat_case == 3) *present |= UINT32_C(0x80000000);
    if (stat_case == 4) *modification_nanoseconds = 1000000000;
    if (stat_case == 5) *device = 0;
    if (stat_case == 6) *permissions = 0100000;
    if (stat_case == 7) *uid = UINT32_MAX;
    if (stat_case == 8) *inode = 0;
    return operation_error;
}

int dserver_rpc_readonly_filesystem_regular_stat(int fd, uint32_t* present, int32_t* device, uint64_t* inode,
    uint64_t* links, uint64_t* size, uint64_t* blocks512,
    uint64_t* block_size, uint32_t* uid, uint32_t* gid,
    uint32_t* permissions, uint32_t* flags, uint32_t* generation,
    int64_t* access_seconds, int32_t* access_nanoseconds, int64_t* modification_seconds,
    int32_t* modification_nanoseconds, int64_t* change_seconds, int32_t* change_nanoseconds,
    int64_t* birth_seconds, int32_t* birth_nanoseconds)
{
    ++stat_calls;
    if (!lookup(fd))
        return -EBADF;
    return stat_values(present, device, inode, links, size, blocks512, block_size, uid, gid, permissions, flags, generation, access_seconds, access_nanoseconds, modification_seconds, modification_nanoseconds, change_seconds, change_nanoseconds, birth_seconds, birth_nanoseconds);
}

static unsigned path_stat_calls;
int dserver_rpc_readonly_filesystem_regular_path_stat(uint32_t path_length, const uint8_t* path,
    uint32_t* present, int32_t* device, uint64_t* inode,
    uint64_t* links, uint64_t* size, uint64_t* blocks512,
    uint64_t* block_size, uint32_t* uid, uint32_t* gid,
    uint32_t* permissions, uint32_t* flags, uint32_t* generation,
    int64_t* access_seconds, int32_t* access_nanoseconds, int64_t* modification_seconds,
    int32_t* modification_nanoseconds, int64_t* change_seconds, int32_t* change_nanoseconds,
    int64_t* birth_seconds, int32_t* birth_nanoseconds)
{
    ++path_stat_calls;
    if (path_length != strlen(expected_path) || memcmp(path, expected_path, path_length))
        return -EINVAL;
    return stat_values(present, device, inode, links, size, blocks512, block_size, uid, gid, permissions, flags, generation, access_seconds, access_nanoseconds, modification_seconds, modification_nanoseconds, change_seconds, change_nanoseconds, birth_seconds, birth_nanoseconds);
}

static unsigned typed_path_calls;
static uint32_t typed_kind = DARLING_RECORDED_KIND_DIRECTORY, observed_typed_policy;
int dserver_rpc_readonly_filesystem_path_stat(uint32_t path_length, const uint8_t* path, uint32_t policy,
    uint32_t* kind, uint32_t* present, int32_t* device, uint64_t* inode,
    uint64_t* links, uint64_t* size, uint64_t* blocks512,
    uint64_t* block_size, uint32_t* uid, uint32_t* gid,
    uint32_t* permissions, uint32_t* flags, uint32_t* generation,
    int64_t* access_seconds, int32_t* access_nanoseconds, int64_t* modification_seconds,
    int32_t* modification_nanoseconds, int64_t* change_seconds, int32_t* change_nanoseconds,
    int64_t* birth_seconds, int32_t* birth_nanoseconds)
{
    ++typed_path_calls;
    observed_typed_policy = policy;
    *kind = typed_kind;
    if (path_length != strlen(expected_path) || memcmp(path, expected_path, path_length))
        return -EINVAL;
    return stat_values(present, device, inode, links, size, blocks512, block_size, uid, gid, permissions, flags, generation, access_seconds, access_nanoseconds, modification_seconds, modification_nanoseconds, change_seconds, change_nanoseconds, birth_seconds, birth_nanoseconds);
}

static unsigned path_dispatch_calls;
static uint32_t path_dispatch_route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
static int native_tuple;
int dserver_rpc_readonly_filesystem_path_stat_dispatch(uint32_t path_length, const uint8_t* path,
    uint32_t policy, uint32_t* route, uint32_t* kind, uint32_t* present, int32_t* device,
    uint64_t* inode, uint64_t* links, uint64_t* size, uint64_t* blocks512,
    uint64_t* block_size, uint32_t* uid, uint32_t* gid, uint32_t* permissions,
    uint32_t* flags, uint32_t* generation, int64_t* access_seconds, int32_t* access_nanoseconds,
    int64_t* modification_seconds, int32_t* modification_nanoseconds, int64_t* change_seconds,
    int32_t* change_nanoseconds, int64_t* birth_seconds, int32_t* birth_nanoseconds)
{
    ++path_dispatch_calls;
    *route = path_dispatch_route;
    if (path_dispatch_route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE) {
        *inode = native_tuple ? 77 : 0;
        return operation_error;
    }
    return dserver_rpc_readonly_filesystem_path_stat(path_length, path, policy, kind, present,
        device, inode, links, size, blocks512, block_size, uid, gid, permissions, flags,
        generation, access_seconds, access_nanoseconds, modification_seconds,
        modification_nanoseconds, change_seconds, change_nanoseconds, birth_seconds, birth_nanoseconds);
}

static unsigned cwd_stat_calls, cwd_calls;
static uint32_t cwd_operation, cwd_route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
int dserver_rpc_readonly_filesystem_path_stat_cwd(uint32_t path_length, const uint8_t* path,
    uint32_t policy, uint32_t* route, uint32_t* kind, uint32_t* present, int32_t* device,
    uint64_t* inode, uint64_t* links, uint64_t* size, uint64_t* blocks512,
    uint64_t* block_size, uint32_t* uid, uint32_t* gid, uint32_t* permissions,
    uint32_t* flags, uint32_t* generation, int64_t* access_seconds, int32_t* access_nanoseconds,
    int64_t* modification_seconds, int32_t* modification_nanoseconds, int64_t* change_seconds,
    int32_t* change_nanoseconds, int64_t* birth_seconds, int32_t* birth_nanoseconds)
{
    ++cwd_stat_calls;
    return dserver_rpc_readonly_filesystem_path_stat_dispatch(path_length, path, policy,
        route, kind, present, device, inode, links, size, blocks512, block_size, uid, gid,
        permissions, flags, generation, access_seconds, access_nanoseconds,
        modification_seconds, modification_nanoseconds, change_seconds,
        change_nanoseconds, birth_seconds, birth_nanoseconds);
}

int dserver_rpc_readonly_filesystem_cwd(uint32_t operation, uint32_t length,
    const uint8_t* path, uint32_t* route)
{
    ++cwd_calls;
    cwd_operation = operation;
    if (length && (length != strlen(expected_path) || memcmp(path, expected_path, length)))
        return -EINVAL;
    *route = cwd_route;
    return operation_error;
}

int dserver_rpc_readonly_filesystem_set_flags(int fd, uint32_t flags)
{
    ++set_flags_calls;
    struct lease* lease = lookup(fd);
    if (!lease)
        return -EBADF;
    if (operation_error)
        return operation_error;
    lease->flags = flags;
    return 0;
}

static void native_controls(void)
{
    char first[] = "/tmp/darling-readonly-first-XXXXXX";
    char second[] = "/tmp/darling-readonly-second-XXXXXX";
    int original = mkstemp(first), replacement = mkstemp(second);
    if (original < 0 || replacement < 0 || unlink(first) || unlink(second) ||
        write(original, "old", 3) != 3 || write(replacement, "new", 3) != 3)
        abort();
    struct darling_readonly_operand operand = DARLING_READONLY_OPERAND_INITIALIZER;
    replace_fd = original; replacement_fd = replacement;
    check(darling_readonly_acquire(original, &operand) == 0 &&
        operand.route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE && operand.fd != original,
        "native classification owns a distinct descriptor captured before status RPC");
    char value[3];
    check(pread(operand.fd, value, sizeof(value), 0) == 3 && memcmp(value, "old", 3) == 0 &&
        pread(original, value, sizeof(value), 0) == 3 && memcmp(value, "new", 3) == 0,
        "explicit native dispatch retains object despite original-number replacement");
    unsigned before = read_calls;
    check(darling_readonly_read(&operand, value, 3) == -EOPNOTSUPP && read_calls == before,
        "managed operation on native route refuses without RPC or implicit fallback");
    check(fcntl(original, F_GETFD) == 0 && (fcntl(operand.fd, F_GETFD) & FD_CLOEXEC),
        "internal retention changes only its own alias flags");
    int retained = operand.fd;
    before = close_calls;
    darling_readonly_release(&operand);
    darling_readonly_release(&operand);
    check(close_calls == before + 1 && operand.fd == -1 && operand.route == UINT32_MAX &&
        fcntl(retained, F_GETFD) < 0 && errno == EBADF && fcntl(original, F_GETFD) == 0,
        "release closes owned alias once and preserves original descriptor");

    const int errors[] = {-EACCES, -ENXIO, -EBADF, -EIO, -EINTR};
    for (unsigned index = 0; index < sizeof(errors) / sizeof(errors[0]); ++index) {
        classify_error = errors[index];
        before = close_calls;
        check(darling_readonly_acquire(original, &operand) == errors[index] &&
            operand.fd == -1 && operand.route == UINT32_MAX && close_calls == before + 1,
            "classification refusal is terminal and releases unpublished alias");
    }
    classify_error = 0; malformed_route = 1;
    check(darling_readonly_acquire(original, &operand) == -EBADMSG && operand.fd == -1,
        "unknown successful route cannot authorize native fallback");
    malformed_route = 0; capabilities = 7;
    before = classify_calls;
    check(darling_readonly_acquire(original, &operand) == -EOPNOTSUPP &&
        operand.fd == -1 && classify_calls == before,
        "old transport is refused before appended classification RPC");
    capabilities = DSERVER_READONLY_FILESYSTEM_CAPABILITIES; status_error = -ENXIO;
    check(darling_readonly_acquire(original, &operand) == -ENXIO && operand.fd == -1,
        "unselected Process status does not grant native fallback");
    status_error = 0;
    before = status_calls;
    check(darling_readonly_acquire(-1, &operand) == -EBADF && status_calls == before,
        "invalid descriptor fails capture before any RPC");
    int ordinary_pipe[2];
    if (pipe2(ordinary_pipe, O_CLOEXEC)) abort();
    check(darling_readonly_acquire(ordinary_pipe[1], &operand) == -EBADF && operand.fd == -1,
        "unknown FIFO writer remains unsupported and never falls back");
    check(darling_readonly_acquire(ordinary_pipe[0], &operand) == -EBADF && operand.fd == -1,
        "unknown FIFO reader remains unsupported and never falls back");
    darling_readonly_release(&operand);
    close(ordinary_pipe[0]); close(ordinary_pipe[1]); close(original); close(replacement);
}

static void open_controls(void)
{
    struct darling_readonly_operand operand = DARLING_READONLY_OPERAND_INITIALIZER;
    struct darling_readonly_metadata metadata_value;
    memset(&metadata_value, 0x6d, sizeof(metadata_value));
    struct darling_readonly_metadata unchanged = metadata_value;
    unsigned before = status_calls;
    check(darling_readonly_open_absolute(NULL, 1, &operand, &metadata_value) == -EFAULT &&
        darling_readonly_open_absolute("", 0, &operand, &metadata_value) == -EINVAL &&
        darling_readonly_open_absolute("relative", 8, &operand, &metadata_value) == -EINVAL &&
        darling_readonly_open_absolute("/a\0b", 4, &operand, &metadata_value) == -EINVAL &&
        darling_readonly_open_absolute("/", SIZE_MAX, &operand, &metadata_value) == -ENAMETOOLONG &&
        status_calls == before && operand.fd == -1 &&
        memcmp(&metadata_value, &unchanged, sizeof(unchanged)) == 0,
        "invalid private path inputs preserve outputs and perform no RPC");
    open_error = -EACCES;
    check(darling_readonly_open_absolute("/object", 7, &operand, &metadata_value) == -EACCES &&
        operand.fd == -1 && memcmp(&metadata_value, &unchanged, sizeof(unchanged)) == 0,
        "managed open permission refusal is terminal and leaves outputs unchanged");
    open_error = 0; flagless_open = 1;
    check(darling_readonly_open_absolute("/object", 7, &operand, &metadata_value) == -EBADMSG &&
        operand.fd == -1 && fcntl(last_received, F_GETFD) < 0 && errno == EBADF &&
        memcmp(&metadata_value, &unchanged, sizeof(unchanged)) == 0,
        "non-CLOEXEC provider reply is closed, never repaired or adopted");
    flagless_open = 0; malformed_metadata = 1;
    check(darling_readonly_open_absolute("/object", 7, &operand, &metadata_value) == -EBADMSG &&
        operand.fd == -1 && fcntl(last_received, F_GETFD) < 0 && errno == EBADF,
        "unsupported received metadata closes its owned descriptor");
    malformed_metadata = 0; classify_error = -EBADF;
    check(darling_readonly_open_absolute("/object", 7, &operand, &metadata_value) == -EBADF &&
        operand.fd == -1 && fcntl(last_received, F_GETFD) < 0 && errno == EBADF,
        "failed received-lease classification closes its owned descriptor");
    classify_error = 0;
    capabilities &= ~DSERVER_READONLY_FILESYSTEM_CAP_OPEN_POLICY;
    before = open_calls;
    check(darling_readonly_open_absolute("/object", 7, &operand, &metadata_value) == 0 &&
        operand.route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED && metadata_value.uid == 701 &&
        metadata_value.gid == 702 && metadata_value.mode == 0400 && metadata_value.links == 2 &&
        metadata_value.content_revision == 3 && (fcntl(operand.fd, F_GETFD) & FD_CLOEXEC) &&
        open_calls == before + 1 && open_policy_calls == 0,
        "legacy open still adopts CLOEXEC metadata with its original RPC and capability contract");
    before = open_calls;
    check(darling_readonly_open_absolute("/object", 7, &operand, &metadata_value) == -EINVAL &&
        open_calls == before, "a live owned operand cannot be overwritten by a second acquisition");
    darling_readonly_release(&operand);

    memset(&metadata_value, 0x6d, sizeof(metadata_value));
    before = open_policy_calls;
    check(darling_readonly_open_absolute_policy("/object", 7,
        DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT, &operand, &metadata_value) == -EOPNOTSUPP &&
        open_policy_calls == before && operand.fd == -1 && operand.route == UINT32_MAX &&
        memcmp(&metadata_value, &unchanged, sizeof(unchanged)) == 0,
        "policy open refuses a peer without its capability before sending the appended RPC");
    capabilities = DSERVER_READONLY_FILESYSTEM_CAPABILITIES;
    before = status_calls;
    check(darling_readonly_open_absolute_policy(NULL, SIZE_MAX, UINT32_MAX,
        &operand, &metadata_value) == -EINVAL && status_calls == before && open_policy_calls == 0 &&
        operand.fd == -1 && operand.route == UINT32_MAX &&
        memcmp(&metadata_value, &unchanged, sizeof(unchanged)) == 0,
        "invalid policy is terminal before path inspection or any RPC and preserves outputs");

    const uint32_t policies[] = {DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW,
        DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT};
    before = open_calls;
    for (unsigned index = 0; index < sizeof(policies) / sizeof(policies[0]); ++index) {
        unsigned before_policy = open_policy_calls;
        check(darling_readonly_open_absolute_policy("/object", 7, policies[index],
            &operand, &metadata_value) == 0 && observed_policy == policies[index] &&
            open_policy_calls == before_policy + 1 && open_calls == before &&
            operand.route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED &&
            metadata_value.uid == 701 && metadata_value.size == sizeof(contents) - 1 &&
            (fcntl(operand.fd, F_GETFD) & FD_CLOEXEC),
            "each explicit policy uses the appended RPC and the shared owned-descriptor adoption");
        darling_readonly_release(&operand);
    }

    memset(&metadata_value, 0x6d, sizeof(metadata_value));
    open_error = -ELOOP;
    before = open_policy_calls;
    unsigned before_classify = classify_calls;
    unsigned before_legacy = open_calls;
    check(darling_readonly_open_absolute_policy("/object", 7,
        DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT, &operand, &metadata_value) == -ELOOP &&
        open_policy_calls == before + 1 && open_calls == before_legacy &&
        classify_calls == before_classify && operand.fd == -1 && operand.route == UINT32_MAX &&
        memcmp(&metadata_value, &unchanged, sizeof(unchanged)) == 0,
        "final-symlink refusal remains ELOOP with no adoption or output publication");
    open_error = 0;
    malformed_metadata = 1;
    before = close_calls;
    check(darling_readonly_open_absolute_policy("/object", 7,
        DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT, &operand, &metadata_value) == -EBADMSG &&
        operand.fd == -1 && operand.route == UINT32_MAX && close_calls == before + 1 &&
        fcntl(last_received, F_GETFD) < 0 && errno == EBADF &&
        memcmp(&metadata_value, &unchanged, sizeof(unchanged)) == 0,
        "policy open closes a malformed owned reply once and preserves caller outputs");
    malformed_metadata = 0;
}

static void guest_path_controls(void)
{
    long native_page = sysconf(_SC_PAGESIZE);
    if (native_page <= 0) abort();
    size_t page = (size_t)native_page, capacity = DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY;
    size_t allocation = 3 * page + capacity;
    char* pages = mmap(NULL, allocation, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (pages == MAP_FAILED || mprotect(pages + page, page, PROT_NONE)) abort();
    char* boundary = pages + page - 8;
    char* maximum = pages + 2 * page;
    memcpy(boundary, "/object", 8);
    memset(maximum, 'x', capacity);
    struct darling_readonly_operand operand = DARLING_READONLY_OPERAND_INITIALIZER;
    struct darling_readonly_metadata metadata_value, unchanged;
    memset(&unchanged, 0x6d, sizeof(unchanged));
    metadata_value = unchanged;
    unsigned before = status_calls, before_input = input_memory_calls;
    check(darling_readonly_open_absolute_policy_guest(NULL, page, UINT32_MAX,
        &operand, &metadata_value) == -EINVAL &&
        darling_readonly_open_absolute_policy_guest(boundary, 0, 0, &operand, &metadata_value) == -EINVAL &&
        darling_readonly_open_absolute_policy_guest(boundary, page, 0, &operand, NULL) == -EFAULT &&
        status_calls == before && input_memory_calls == before_input && operand.fd == -1 &&
        memcmp(&metadata_value, &unchanged, sizeof(unchanged)) == 0,
        "guest open validates trusted policy, page-size and output arguments before copy or RPC");

    guest_path_to_mutate = boundary;
    before = open_policy_calls;
    check(darling_readonly_open_absolute_policy_guest(boundary, page,
        DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW, &operand, &metadata_value) == 0 &&
        boundary[0] == '!' && observed_policy == DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW &&
        open_policy_calls == before + 1 && operand.route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED &&
        metadata_value.uid == 701 && (fcntl(operand.fd, F_GETFD) & FD_CLOEXEC),
        "guest open snapshots a guard-boundary path before RPC mutation and shares CLOEXEC adoption");
    guest_path_to_mutate = NULL;
    darling_readonly_release(&operand);
    boundary[0] = '/'; boundary[7] = 'x';
    const struct { const char* path; int error; } refused[] = {
        {NULL, EFAULT}, {pages + page, EFAULT}, {boundary, EFAULT},
        {"", ENOENT}, {"relative", EINVAL}, {maximum, ENAMETOOLONG},
    };
    for (unsigned index = 0; index < sizeof(refused) / sizeof(refused[0]); ++index) {
        metadata_value = unchanged;
        before = status_calls;
        unsigned before_open = open_policy_calls, before_classify = classify_calls;
        check(darling_readonly_open_absolute_policy_guest(refused[index].path, page,
            DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT, &operand, &metadata_value) == -refused[index].error &&
            status_calls == before && open_policy_calls == before_open && classify_calls == before_classify &&
            operand.fd == -1 && operand.route == UINT32_MAX &&
            memcmp(&metadata_value, &unchanged, sizeof(unchanged)) == 0,
            "faulted, incomplete, empty, relative or over-capacity guest paths refuse before any RPC or adoption");
    }

    maximum[0] = '/'; maximum[capacity - 1] = '\0';
    expected_path = maximum;
    check(darling_readonly_open_absolute_policy_guest(maximum, page,
        DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT, &operand, &metadata_value) == 0 &&
        observed_policy == DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT && operand.fd >= 0,
        "guest path terminator at the private capacity boundary is admitted intact");
    expected_path = "/object";
    darling_readonly_release(&operand);

    metadata_value = unchanged; open_error = -ELOOP;
    before = classify_calls;
    check(darling_readonly_open_absolute_policy_guest("/object", page,
        DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT, &operand, &metadata_value) == -ELOOP &&
        classify_calls == before && operand.fd == -1 &&
        memcmp(&metadata_value, &unchanged, sizeof(unchanged)) == 0,
        "guest path final-symlink refusal preserves outputs without adoption");
    open_error = 0; input_memory_error = EINTR;
    before = status_calls; before_input = input_memory_calls;
    check(darling_readonly_open_absolute_policy_guest("/object", page,
        DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT, &operand, &metadata_value) == -EINTR &&
        input_memory_calls == before_input + 1 && status_calls == before && operand.fd == -1 &&
        memcmp(&metadata_value, &unchanged, sizeof(unchanged)) == 0,
        "interrupted guest pathname acquisition is terminal before RPC or output publication");
    input_memory_error = 0;
    check(munmap(pages, allocation) == 0, "guest path controls release their native mapping");
}

static void operation_controls(void)
{
    struct darling_readonly_operand first = DARLING_READONLY_OPERAND_INITIALIZER;
    struct darling_readonly_operand alias = DARLING_READONLY_OPERAND_INITIALIZER;
    struct darling_readonly_metadata metadata_value;
    check(darling_readonly_open_absolute("/object", 7, &first, &metadata_value) == 0 &&
        darling_readonly_acquire(first.fd, &alias) == 0 &&
        alias.route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED,
        "managed alias retains the same native lease identity");
    char bytes[32]; memset(bytes, 0x61, sizeof(bytes));
    check(darling_readonly_read(&first, bytes, 3) == 3 && memcmp(bytes, "sel", 3) == 0 && bytes[3] == 0x61 &&
        darling_readonly_read(&alias, bytes, 3) == 3 && memcmp(bytes, "ect", 3) == 0,
        "sequential alias operations delegate to one server cursor and preserve output tail");
    check(darling_readonly_read_at(&alias, bytes, 3, 0) == 3 && memcmp(bytes, "sel", 3) == 0,
        "positional read is independent of the shared cursor");
    struct darling_readonly_description description;
    check(darling_readonly_describe(&first, &description) == 0 && description.offset == 6 &&
        description.metadata.uid == 701 && description.access == DSERVER_READONLY_FILESYSTEM_ACCESS_READ,
        "description exposes recorded status and cursor without native pipe substitution");
    int flags = -1;
    check(darling_readonly_get_status_flags(&first, &flags) == 0 && flags == BSD_O_RDONLY &&
        (fcntl(first.fd, F_GETFL) & O_ACCMODE) == O_WRONLY,
        "file status conversion uses server read access instead of pipe write access");
    int native_flags = fcntl(first.fd, F_GETFL), descriptor_flags = fcntl(first.fd, F_GETFD);
    check(darling_readonly_set_status_flags(&first, BSD_O_APPEND) == 0 &&
        darling_readonly_get_status_flags(&alias, &flags) == 0 && flags == BSD_O_APPEND &&
        fcntl(first.fd, F_GETFL) == native_flags && fcntl(first.fd, F_GETFD) == descriptor_flags,
        "file-status flags are shared through server and leave native alias flags untouched");
    unsigned before = set_flags_calls;
    check(darling_readonly_set_status_flags(&alias, BSD_O_NONBLOCK) == -EOPNOTSUPP &&
        darling_readonly_set_status_flags(&alias, BSD_O_WRONLY) == -EOPNOTSUPP &&
        set_flags_calls == before, "unsupported file-status semantics are explicit local refusals");
    check(darling_readonly_set_status_flags(&alias, BSD_O_RDONLY) == 0 &&
        darling_readonly_get_status_flags(&first, &flags) == 0 && flags == BSD_O_RDONLY,
        "clearing append updates the same description");
    uint64_t offset = 999;
    check(darling_readonly_seek(&alias, -2, DSERVER_READONLY_FILESYSTEM_SEEK_CURRENT, &offset) == 0 && offset == 4,
        "signed seek delegates against shared cursor");
    darling_readonly_release(&first);
    check(darling_readonly_read(&alias, bytes, 3) == 3 && memcmp(bytes, "cte", 3) == 0,
        "retained managed alias remains usable after original close");
    before = read_calls;
    check(darling_readonly_read(&alias, NULL, 0) == 0 && read_calls == before + 1,
        "zero-byte read is still an admitted server operation");
    before = read_calls;
    check(darling_readonly_read(&alias, NULL, 1) == -EFAULT &&
        darling_readonly_read(&alias, bytes, 4097) == -EINVAL &&
        darling_readonly_read_at(&alias, bytes, 1, -1) == -EINVAL && read_calls == before,
        "bounded input checks reject invalid memory/count/offset before RPC");
    before = seek_calls; offset = 999;
    check(darling_readonly_seek(&alias, 0, 3, &offset) == -EINVAL && offset == 999 &&
        darling_readonly_seek(&alias, 0, 0, NULL) == -EFAULT && seek_calls == before,
        "unsupported seek origin and absent output are rejected locally");
    operation_error = -EINTR; memset(bytes, 0x61, sizeof(bytes)); before = read_calls;
    check(darling_readonly_read(&alias, bytes, 3) == -EINTR && read_calls == before + 1 &&
        bytes[0] == 0x61 && bytes[1] == 0x61 && bytes[2] == 0x61,
        "interrupted operation is not retried and does not publish local reply bytes");
    memset(&description, 0x61, sizeof(description));
    struct darling_readonly_description unchanged = description;
    check(darling_readonly_describe(&alias, &description) == -EINTR &&
        memcmp(&description, &unchanged, sizeof(description)) == 0,
        "status refusal preserves caller tuple");
    offset = 999;
    check(darling_readonly_seek(&alias, 0, 0, &offset) == -EINTR && offset == 999,
        "seek refusal preserves caller offset");
    operation_error = 0; malformed_count = 1;
    check(darling_readonly_read_at(&alias, bytes, 3, 0) == -EBADMSG && bytes[0] == 0x61,
        "overlong reply is refused before copying bytes");
    malformed_count = 0; malformed_offset = 1;
    check(darling_readonly_seek(&alias, 0, 0, &offset) == -EBADMSG && offset == 999 &&
        darling_readonly_describe(&alias, &description) == -EBADMSG &&
        memcmp(&description, &unchanged, sizeof(description)) == 0,
        "unrepresentable offset never escapes private adapter");
    malformed_offset = 0; malformed_access = 1; flags = 444;
    check(darling_readonly_get_status_flags(&alias, &flags) == -EBADMSG && flags == 444,
        "unknown access contract preserves public-flag output");
    malformed_access = 0; malformed_flags = 1;
    check(darling_readonly_describe(&alias, &description) == -EBADMSG &&
        memcmp(&description, &unchanged, sizeof(description)) == 0,
        "unknown status bits remain terminal unsupported wire semantics");
    malformed_flags = 0;
    check(darling_readonly_seek(&alias, 0, DSERVER_READONLY_FILESYSTEM_SEEK_END, &offset) == 0 &&
        darling_readonly_read(&alias, bytes, sizeof(bytes)) == 0,
        "end-relative seek and EOF are server outcomes");
    darling_readonly_release(&alias);
    check(darling_readonly_read(&alias, bytes, 1) == -EBADF,
        "released operand cannot be reused as an authorization handle");
}

static void* delivery_page;
static size_t delivery_page_size;
static int delivery_protection;
static unsigned delivery_hooks;

static void change_delivery_mapping(void)
{
    ++delivery_hooks;
    if (mprotect(delivery_page, delivery_page_size, delivery_protection))
        abort();
    read_reply_hook = NULL;
}

static void guest_delivery_controls(void)
{
    long native_page = sysconf(_SC_PAGESIZE);
    if (native_page <= 0)
        abort();
    size_t page = (size_t)native_page;
    unsigned char* pages = mmap(NULL, 3 * page, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    unsigned char* hole = mmap(NULL, 3 * page, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (pages == MAP_FAILED || hole == MAP_FAILED || munmap(hole + page, page))
        abort();
    memset(pages, 0x6d, 3 * page);
    if (mprotect(pages + page, page, PROT_NONE))
        abort();

    struct darling_readonly_operand operand = DARLING_READONLY_OPERAND_INITIALIZER;
    struct darling_readonly_metadata metadata_value;
    uint64_t offset = 99;
    check(darling_readonly_open_absolute("/object", 7, &operand, &metadata_value) == 0 &&
        darling_readonly_seek(&operand, 4, DSERVER_READONLY_FILESYSTEM_SEEK_BEGIN, &offset) == 0 &&
        offset == 4 && darling_readonly_set_status_flags(&operand, BSD_O_APPEND) == 0,
        "guest delivery begins with an admitted descriptor and existing shared state");

    unsigned before = read_calls, before_memory = memory_calls;
    check(darling_readonly_read_at_guest(&operand, pages, 3, 1) == 3 &&
        memcmp(pages, "ele", 3) == 0 && pages[3] == 0x6d &&
        read_calls == before + 1 && memory_calls == before_memory + 1,
        "guest delivery reports actual copied positional bytes after one source RPC");
    before = read_calls; before_memory = memory_calls;
    check(darling_readonly_read_at_guest(&operand, pages + page - 5, 13, 0) == 5 &&
        memcmp(pages + page - 5, "selec", 5) == 0 &&
        pages[page - 6] == 0x6d && read_calls == before + 1 && memory_calls == before_memory + 1,
        "guard-page guest delivery returns a positive short prefix without rereading or retrying");
    before = read_calls; before_memory = memory_calls;
    check(darling_readonly_read_at_guest(&operand, pages + page - (sizeof(contents) - 1),
        DSERVER_READONLY_FILESYSTEM_READ_LIMIT, 0) == (long)(sizeof(contents) - 1) &&
        memcmp(pages + page - (sizeof(contents) - 1), contents, sizeof(contents) - 1) == 0 &&
        read_calls == before + 1 && memory_calls == before_memory + 1,
        "only actual source bytes are delivered even when the requested span reaches a guard");
    before = read_calls; before_memory = memory_calls;
    check(darling_readonly_read_at_guest(&operand, pages + page, 3, 0) == -EFAULT &&
        read_calls == before + 1 && memory_calls == before_memory + 1,
        "an inaccessible guest page returns EFAULT after one admitted positional operation");
    before = read_calls; before_memory = memory_calls;
    check(darling_readonly_read_at_guest(&operand, hole + page, 3, 0) == -EFAULT &&
        read_calls == before + 1 && memory_calls == before_memory + 1,
        "an unmapped guest page returns EFAULT without unsafe native fallback");
    if (mprotect(pages + page, page, PROT_READ))
        abort();
    before = read_calls; before_memory = memory_calls;
    check(darling_readonly_read_at_guest(&operand, pages + page, 3, 0) == -EFAULT &&
        pages[page] == 0x6d && read_calls == before + 1 && memory_calls == before_memory + 1,
        "a read-only guest page remains unchanged on failed delivery");

    before = read_calls; before_memory = memory_calls;
    check(darling_readonly_read_at_guest(&operand, NULL, 0, 0) == 0 &&
        darling_readonly_read_at_guest(&operand, (void*)UINTPTR_MAX, 0, 0) == 0 &&
        read_calls == before + 2 && memory_calls == before_memory,
        "zero-byte delivery still authenticates source operations without accessing guest addresses");
    before = read_calls;
    check(darling_readonly_read_at_guest(&operand, NULL, 7, (int64_t)sizeof(contents)) == 0 &&
        read_calls == before + 1 && memory_calls == before_memory,
        "source EOF does not probe or access an unused guest destination");
    before = read_calls;
    check(darling_readonly_read_at_guest(&operand, NULL, 0, -1) == -EINVAL &&
        darling_readonly_read_at_guest(&operand, pages, DSERVER_READONLY_FILESYSTEM_READ_LIMIT + 1, 0) == -EINVAL &&
        darling_readonly_read_at_guest(&operand, pages, SIZE_MAX, 0) == -EINVAL &&
        read_calls == before && memory_calls == before_memory,
        "negative offsets and over-limit counts are refused before transport even for zero bytes");
    struct darling_readonly_operand empty = DARLING_READONLY_OPERAND_INITIALIZER;
    check(darling_readonly_read_at_guest(&empty, NULL, 0, 0) == -EBADF &&
        darling_readonly_read_at_guest(NULL, NULL, 0, 0) == -EFAULT &&
        read_calls == before && memory_calls == before_memory,
        "zero count does not bypass operand validation");
    before = read_calls;
    check(darling_readonly_read_at_guest(&operand, (void*)(UINTPTR_MAX - 3), 13, 0) == -EFAULT &&
        read_calls == before + 1 && memory_calls == before_memory,
        "wrapping actual guest output ranges are refused after source validation without a native copy");

    const int source_errors[] = {-EACCES, -EBADF, -EIO, -EINTR, -EOPNOTSUPP, 1};
    for (unsigned index = 0; index < sizeof(source_errors) / sizeof(source_errors[0]); ++index) {
        operation_error = source_errors[index];
        memset(pages, 0x6d, 32);
        before = read_calls; before_memory = memory_calls;
        int expected = operation_error > 0 ? -EBADMSG : operation_error;
        check(darling_readonly_read_at_guest(&operand, pages, 3, 0) == expected &&
            pages[0] == 0x6d && pages[1] == 0x6d && pages[2] == 0x6d &&
            read_calls == before + 1 && memory_calls == before_memory,
            "source refusal or invalid success status leaves guest storage untouched without retry");
        before = read_calls;
        check(darling_readonly_read_at_guest(&operand, NULL, 3, 0) == expected &&
            read_calls == before + 1 && memory_calls == before_memory,
            "source refusal takes precedence without probing a null destination");
    }
    operation_error = -EACCES;
    before = read_calls; before_memory = memory_calls;
    check(darling_readonly_read_at_guest(&operand, NULL, 0, 0) == -EACCES &&
        read_calls == before + 1 && memory_calls == before_memory,
        "zero-count source admission failure remains terminal");
    operation_error = 0; malformed_count = 1;
    before = read_calls;
    check(darling_readonly_read_at_guest(&operand, pages, 3, 0) == -EBADMSG &&
        pages[0] == 0x6d && read_calls == before + 1 && memory_calls == before_memory,
        "a reply larger than the request is rejected before guest publication");
    malformed_count = 0;

    const int delivery_errors[] = {EINTR, EPERM, ENOSYS};
    for (unsigned index = 0; index < sizeof(delivery_errors) / sizeof(delivery_errors[0]); ++index) {
        memory_error = delivery_errors[index];
        before = read_calls; before_memory = memory_calls;
        check(darling_readonly_read_at_guest(&operand, pages, 3, 0) == -memory_error &&
            pages[0] == 0x6d && read_calls == before + 1 && memory_calls == before_memory + 1,
            "a native delivery refusal returns unchanged without retry or unchecked fallback");
    }
    memory_error = 0;

    delivery_page = pages + page; delivery_page_size = page;
    delivery_protection = PROT_READ | PROT_WRITE;
    read_reply_hook = change_delivery_mapping;
    before = delivery_hooks;
    check(darling_readonly_read_at_guest(&operand, delivery_page, 3, 0) == 3 &&
        memcmp(delivery_page, "sel", 3) == 0 && delivery_hooks == before + 1,
        "guest accessibility is used at delivery time after the source reply, never pre-probed");
    delivery_protection = PROT_NONE;
    read_reply_hook = change_delivery_mapping;
    before = delivery_hooks; before_memory = memory_calls;
    check(darling_readonly_read_at_guest(&operand, delivery_page, 3, 0) == -EFAULT &&
        delivery_hooks == before + 1 && memory_calls == before_memory + 1,
        "a mapping revoked during the source RPC is handled by fault-safe delivery");

    struct darling_readonly_description description;
    check(darling_readonly_describe(&operand, &description) == 0 &&
        description.offset == 4 && description.flags == DSERVER_READONLY_FILESYSTEM_FLAG_APPEND &&
        native_read_calls == 0,
        "successful, short, failed and zero guest delivery leave shared cursor/flags unchanged with no native read fallback");
    uint32_t route = operand.route;
    operand.route = DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE;
    before = read_calls; before_memory = memory_calls;
    check(darling_readonly_read_at_guest(&operand, pages, 3, 0) == -EOPNOTSUPP &&
        read_calls == before && memory_calls == before_memory && native_read_calls == 0,
        "the managed guest helper never dispatches a native route implicitly");
    operand.route = route;
    darling_readonly_release(&operand);
    check(darling_readonly_read_at_guest(&operand, NULL, 0, 0) == -EBADF,
        "a released operand remains refused for zero-byte guest delivery");
    check(munmap(pages, 3 * page) == 0 && munmap(hole, 3 * page) == 0,
        "guest delivery controls release their native mappings");
}

static void guest_open_admission_controls(void)
{
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0) abort();
    const int admitted = BSD_O_CLOEXEC;
    struct darling_readonly_operand operand = DARLING_READONLY_OPERAND_INITIALIZER;
    struct darling_readonly_metadata metadata_value, unchanged;
    memset(&unchanged, 0x6d, sizeof(unchanged));
    metadata_value = unchanged;
    unsigned status_before = status_calls, memory_before = input_memory_calls;
    unsigned limit_before = limit_calls, opens_before = open_policy_calls;
    const int unsupported[] = {0, BSD_O_NOFOLLOW, BSD_O_WRONLY | admitted,
        BSD_O_RDWR | admitted, BSD_O_CREAT | admitted, BSD_O_TRUNC | admitted,
        BSD_O_APPEND | admitted, BSD_O_DIRECTORY | admitted, BSD_O_SYMLINK | admitted,
        BSD_O_NONBLOCK | admitted, -1};
    for (unsigned index = 0; index < sizeof(unsupported) / sizeof(unsupported[0]); ++index) {
        check(darling_readonly_open_absolute_flags_guest(NULL, (size_t)page,
            unsupported[index], &operand, &metadata_value) == -EOPNOTSUPP &&
            status_calls == status_before && input_memory_calls == memory_before &&
            open_policy_calls == opens_before && limit_calls == limit_before &&
            operand.fd == -1 && operand.route == UINT32_MAX &&
            memcmp(&metadata_value, &unchanged, sizeof(unchanged)) == 0,
            "unsupported guest open flags refuse before copy, RPC, or output publication");
    }
    check(darling_readonly_open_absolute_flags_guest("/object", (size_t)page,
        admitted, NULL, &metadata_value) == -EFAULT &&
        darling_readonly_open_absolute_flags_guest("/object", (size_t)page,
        admitted, &operand, NULL) == -EFAULT &&
        status_calls == status_before && input_memory_calls == memory_before &&
        limit_calls == limit_before,
        "guest open validates publication destinations before acquiring a lease");

    check(darling_readonly_open_absolute_flags_guest("/object", (size_t)page,
        admitted, &operand, &metadata_value) == 0 &&
        observed_policy == DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW &&
        operand.fd == limit_fd && operand.route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED &&
        metadata_value.uid == 701 && limit_calls == limit_before + 1 &&
        (fcntl(operand.fd, F_GETFD) & FD_CLOEXEC),
        "supported read-only CLOEXEC open checks limit then publishes recorded metadata");
    int owned = operand.fd;
    status_before = status_calls; memory_before = input_memory_calls; limit_before = limit_calls;
    check(darling_readonly_open_absolute_flags_guest("/object", (size_t)page,
        admitted, &operand, &metadata_value) == -EINVAL &&
        operand.fd == owned && fcntl(owned, F_GETFD) >= 0 &&
        status_calls == status_before && input_memory_calls == memory_before && limit_calls == limit_before,
        "live operand is never replaced or closed by another managed open");
    darling_readonly_release(&operand);

    metadata_value = unchanged; guest_limit = 0;
    unsigned close_before = close_calls;
    check(darling_readonly_open_absolute_flags_guest("/object", (size_t)page,
        admitted | BSD_O_NOFOLLOW, &operand, &metadata_value) == -EMFILE &&
        observed_policy == DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT &&
        limit_calls == limit_before + 1 && close_calls == close_before + 1 &&
        fcntl(limit_fd, F_GETFD) < 0 && errno == EBADF &&
        operand.fd == -1 && operand.route == UINT32_MAX &&
        memcmp(&metadata_value, &unchanged, sizeof(unchanged)) == 0,
        "guest limit refusal closes exactly the unpublished received alias and preserves outputs");
    guest_limit = -1; limit_before = limit_calls;
    open_error = -ELOOP;
    check(darling_readonly_open_absolute_flags_guest("/object", (size_t)page,
        admitted | BSD_O_NOFOLLOW, &operand, &metadata_value) == -ELOOP &&
        observed_policy == DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT &&
        limit_calls == limit_before && operand.fd == -1 &&
        memcmp(&metadata_value, &unchanged, sizeof(unchanged)) == 0,
        "server final-symlink refusal is terminal before limit checking");
    open_error = 0;
    flagless_open = 1; close_before = close_calls;
    check(darling_readonly_open_absolute_flags_guest("/object", (size_t)page,
        admitted, &operand, &metadata_value) == -EBADMSG &&
        limit_calls == limit_before && close_calls == close_before + 1 &&
        fcntl(last_received, F_GETFD) < 0 && errno == EBADF && operand.fd == -1 &&
        memcmp(&metadata_value, &unchanged, sizeof(unchanged)) == 0,
        "malformed provider reply is refused before limit checking without flag repair");
    flagless_open = 0;
    status_before = status_calls;
    check(darling_readonly_open_absolute_flags_guest(NULL, (size_t)page,
        admitted, &operand, &metadata_value) == -EFAULT &&
        status_calls == status_before && limit_calls == limit_before && operand.fd == -1 &&
        memcmp(&metadata_value, &unchanged, sizeof(unchanged)) == 0,
        "guest pathname fault remains terminal before RPC and limit checking");
}

static struct iovec* vectors_to_mutate;
static void mutate_vector_array(void)
{
    vectors_to_mutate[0].iov_base = NULL;
    vectors_to_mutate[0].iov_len = 0;
    read_reply_hook = NULL;
}

static void vector_delivery_controls(void)
{
    long native_page = sysconf(_SC_PAGESIZE);
    if (native_page <= 0) abort();
    size_t page = (size_t)native_page;
    unsigned char* pages = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (pages == MAP_FAILED || mprotect(pages + page, page, PROT_NONE)) abort();
    struct darling_readonly_operand operand = DARLING_READONLY_OPERAND_INITIALIZER;
    struct darling_readonly_metadata metadata_value;
    uint64_t offset = 99;
    check(darling_readonly_open_absolute("/object", 7, &operand, &metadata_value) == 0 &&
        darling_readonly_seek(&operand, 4, DSERVER_READONLY_FILESYSTEM_SEEK_BEGIN, &offset) == 0,
        "vector fixture starts with an admitted retained descriptor");
    char first[8], last[8];
    memset(first, 0x6d, sizeof(first)); memset(last, 0x6d, sizeof(last));
    struct iovec vectors[] = {{first, 2}, {NULL, 0}, {last, 5}};
    unsigned reads = read_calls, copies = memory_calls, inputs = input_memory_calls;
    vectors_to_mutate = vectors; read_reply_hook = mutate_vector_array;
    check(darling_readonly_readv_at_guest(&operand, vectors, 3, 0) == 7 &&
        memcmp(first, "se", 2) == 0 && first[2] == 0x6d &&
        memcmp(last, "lecte", 5) == 0 && last[5] == 0x6d &&
        vectors[0].iov_base == NULL && read_calls == reads + 1 &&
        input_memory_calls == inputs + 1 && memory_calls == copies + 2,
        "vectors are captured once before RPC and filled in order from one positional reply");
    read_reply_hook = NULL;
    vectors[0] = (struct iovec){first, 2};
    vectors[1] = (struct iovec){pages + page - 2, 4};
    vectors[2] = (struct iovec){last, 2};
    memset(last, 0x6d, sizeof(last)); reads = read_calls; copies = memory_calls;
    check(darling_readonly_readv_at_guest(&operand, vectors, 3, 0) == 4 &&
        memcmp(first, "se", 2) == 0 && memcmp(pages + page - 2, "le", 2) == 0 &&
        last[0] == 0x6d && read_calls == reads + 1 && memory_calls == copies + 2,
        "positive partial vector delivery stops before later vectors without retry");
    vectors[0] = (struct iovec){pages + page, 2}; reads = read_calls; copies = memory_calls;
    check(darling_readonly_readv_at_guest(&operand, vectors, 3, 0) == -EFAULT &&
        read_calls == reads + 1 && memory_calls == copies + 1 && last[0] == 0x6d,
        "initial output fault returns terminal error without reaching later vectors");
    vectors[0] = (struct iovec){first, 2}; vectors[1] = (struct iovec){last, 5};
    memset(first, 0x6d, sizeof(first)); reads = read_calls; copies = memory_calls;
    operation_error = -EACCES;
    check(darling_readonly_readv_at_guest(&operand, vectors, 2, 0) == -EACCES &&
        read_calls == reads + 1 && memory_calls == copies && first[0] == 0x6d,
        "source refusal leaves every destination untouched");
    operation_error = 0; malformed_count = 1; reads = read_calls;
    check(darling_readonly_readv_at_guest(&operand, vectors, 2, 0) == -EBADMSG &&
        read_calls == reads + 1 && memory_calls == copies && first[0] == 0x6d,
        "malformed source count leaves vector destinations untouched");
    malformed_count = 0; reads = read_calls; inputs = input_memory_calls;
    check(darling_readonly_readv_at_guest(&operand, NULL, 0, 0) == 0 &&
        read_calls == reads + 1 && input_memory_calls == inputs && memory_calls == copies,
        "zero vector count still admits source without touching guest pointers");
    vectors[0] = (struct iovec){NULL, 7}; reads = read_calls;
    check(darling_readonly_readv_at_guest(&operand, vectors, 1, sizeof(contents)) == 0 &&
        read_calls == reads + 1 && memory_calls == copies,
        "EOF does not access unused vector destinations");
    reads = read_calls; inputs = input_memory_calls;
    check(darling_readonly_readv_at_guest(&operand, NULL, DARLING_READONLY_VECTOR_LIMIT + 1, 0) == -EINVAL &&
        darling_readonly_readv_at_guest(&operand, NULL, 0, -1) == -EINVAL &&
        read_calls == reads && input_memory_calls == inputs,
        "invalid vector count and offset are refused before capture or RPC");
    vectors[0] = (struct iovec){first, DSERVER_READONLY_FILESYSTEM_READ_LIMIT};
    vectors[1] = (struct iovec){last, 1};
    check(darling_readonly_readv_at_guest(&operand, vectors, 2, 0) == -EINVAL &&
        read_calls == reads && memory_calls == copies,
        "aggregate vector limit rejects overflow before source or destination access");
    struct iovec* guarded = (struct iovec*)(pages + page - sizeof(struct iovec));
    *guarded = (struct iovec){first, 1};
    check(darling_readonly_readv_at_guest(&operand, guarded, 2, 0) == -EFAULT &&
        read_calls == reads && memory_calls == copies,
        "incomplete vector capture is terminal before source admission");
    struct darling_readonly_description description;
    check(darling_readonly_describe(&operand, &description) == 0 && description.offset == 4 &&
        native_read_calls == 0, "all positional vector outcomes preserve cursor and forbid native fallback");
    darling_readonly_release(&operand);
    check(munmap(pages, 2 * page) == 0, "vector fixture releases its native mapping");
}

static void regular_stat_controls(void)
{
    struct darling_readonly_operand operand = DARLING_READONLY_OPERAND_INITIALIZER;
    struct darling_readonly_metadata metadata;
    struct darling_recorded_regular_stat result = {0};
    check(darling_readonly_open_absolute("/object", 7, &operand, &metadata) == 0,
        "stat fixture has a real admitted native lease");
    uint64_t offset = 0;
    check(darling_readonly_seek(&operand, 4, DSERVER_READONLY_FILESYSTEM_SEEK_BEGIN, &offset) == 0,
        "stat fixture sets a shared cursor");
    check(darling_readonly_regular_stat(&operand, &result) == 0 &&
        result.device == -301 && result.inode == 77 && result.permissions == 04750 &&
        result.uid == 31 && result.gid == 47 && result.size == 99 &&
        result.present == DARLING_RECORDED_STAT_ALL && result.birth.seconds == -8 &&
        result.birth.nanoseconds == 999,
        "metadata adapter preserves explicit guest identity, ownership and signed timestamps");
    stat_case = 1;
    check(darling_readonly_regular_stat(&operand, &result) == 0 &&
        result.present == DARLING_RECORDED_STAT_BASE && result.birth.seconds == 0 &&
        result.birth.nanoseconds == 0, "unavailable birth is not fabricated");
    unsigned char prior[sizeof(result)];
    memcpy(prior, &result, sizeof(result));
    for (stat_case = 2; stat_case <= 8; ++stat_case) {
        check(darling_readonly_regular_stat(&operand, &result) == -EBADMSG &&
            !memcmp(&result, prior, sizeof(result)),
            "malformed scalar metadata preserves trusted caller output");
    }
    stat_case = 0; operation_error = -ENODATA;
    check(darling_readonly_regular_stat(&operand, &result) == -ENODATA &&
        !memcmp(&result, prior, sizeof(result)), "unbound policy is terminal");
    operation_error = 0;
    unsigned before = stat_calls;
    capabilities &= ~DSERVER_READONLY_FILESYSTEM_CAP_REGULAR_STAT;
    check(darling_readonly_regular_stat(&operand, &result) == -EOPNOTSUPP &&
        stat_calls == before && !memcmp(&result, prior, sizeof(result)),
        "old peer is refused before the appended RPC");
    capabilities |= DSERVER_READONLY_FILESYSTEM_CAP_REGULAR_STAT;
    check(darling_readonly_regular_stat(&operand, NULL) == -EFAULT && stat_calls == before,
        "null trusted projection destination is refused locally");
    struct darling_readonly_description description;
    check(darling_readonly_describe(&operand, &description) == 0 && description.offset == 4 &&
        native_read_calls == 0, "stat operations never change cursor or dispatch native reads");
    darling_readonly_release(&operand);
    check(darling_readonly_regular_stat(&operand, &result) == -EBADF && stat_calls == before,
        "retired operand cannot query metadata");
}

static void regular_path_stat_controls(void)
{
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    char path[] = "/object";
    struct darling_recorded_regular_stat result = {0};
    unsigned before = path_stat_calls, before_open = open_calls, before_policy = open_policy_calls;
    unsigned before_classify = classify_calls;
    guest_path_to_mutate = path;
    check(darling_readonly_regular_path_stat_guest(path, page, &result) == 0 &&
        path[0] == '!' && result.device == -301 && result.uid == 31 &&
        result.gid == 47 && result.permissions == 04750 && result.inode == 77,
        "pathname stat captures text before RPC mutation and publishes recorded identity");
    guest_path_to_mutate = NULL;
    path[0] = '/';
    unsigned char prior[sizeof(result)];
    memcpy(prior, &result, sizeof(result));
    operation_error = -EACCES;
    check(darling_readonly_regular_path_stat_guest(path, page, &result) == -EACCES &&
        !memcmp(prior, &result, sizeof(result)), "terminal pathname denial preserves output");
    operation_error = 0;
    stat_case = 8;
    check(darling_readonly_regular_path_stat_guest(path, page, &result) == -EBADMSG &&
        !memcmp(prior, &result, sizeof(result)), "invalid pathname metadata never publishes");
    stat_case = 0;
    capabilities &= ~DSERVER_READONLY_FILESYSTEM_CAP_REGULAR_PATH_STAT;
    check(darling_readonly_regular_path_stat_guest(path, page, &result) == -EOPNOTSUPP &&
        path_stat_calls == before + 3, "older peer refuses before appended path RPC");
    capabilities |= DSERVER_READONLY_FILESYSTEM_CAP_REGULAR_PATH_STAT;
    unsigned before_status = status_calls;
    check(darling_readonly_regular_path_stat_guest(NULL, page, &result) == -EFAULT &&
        darling_readonly_regular_path_stat_guest("", page, &result) == -ENOENT &&
        darling_readonly_regular_path_stat_guest("relative", page, &result) == -EINVAL &&
        status_calls == before_status && path_stat_calls == before + 3 &&
        !memcmp(prior, &result, sizeof(result)), "bad guest paths refuse before negotiation");
    check(open_calls == before_open && open_policy_calls == before_policy &&
        classify_calls == before_classify, "path stat never acquires or classifies an open lease");
}

static void typed_path_controls(void)
{
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    struct darling_recorded_path_stat result = {0};
    unsigned before = typed_path_calls;
    const uint32_t follow = DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW;
    const uint32_t retain = DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN;
    check(darling_readonly_path_stat_guest("/object", page, follow, &result) == 0 &&
        result.kind == DARLING_RECORDED_KIND_DIRECTORY && observed_typed_policy == follow &&
        result.fields.uid == 31 && result.fields.inode == 77, "typed directory metadata uses recorded fields");
    typed_kind = DARLING_RECORDED_KIND_SYMLINK;
    check(darling_readonly_path_stat_guest("/object", page, retain, &result) == 0 &&
        result.kind == DARLING_RECORDED_KIND_SYMLINK && observed_typed_policy == retain,
        "typed stat retains the final symlink");
    unsigned char prior[sizeof(result)];
    memcpy(prior, &result, sizeof(result));
    typed_kind = 99;
    check(darling_readonly_path_stat_guest("/object", page, retain, &result) == -EBADMSG &&
        !memcmp(prior, &result, sizeof(result)), "unknown type preserves trusted output");
    capabilities &= ~DSERVER_READONLY_FILESYSTEM_CAP_TYPED_PATH_STAT;
    check(darling_readonly_path_stat_guest("/object", page, follow, &result) == -EOPNOTSUPP &&
        typed_path_calls == before + 3, "older server refuses before typed call");
    capabilities |= DSERVER_READONLY_FILESYSTEM_CAP_TYPED_PATH_STAT;
    unsigned status_before = status_calls;
    check(darling_readonly_path_stat_guest("/object", page, DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT,
        &result) == -EINVAL && status_calls == status_before && typed_path_calls == before + 3,
        "open-only rejection policy is not admitted as typed stat");
}

static void path_dispatch_controls(void)
{
    struct darling_recorded_path_stat result = {0}, prior;
    uint32_t route = UINT32_MAX;
    const uint32_t follow = DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW;
    typed_kind = DARLING_RECORDED_KIND_DIRECTORY;
    check(darling_readonly_path_stat_dispatch("/object", 7, follow, &route, &result) == 0 &&
        route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED && result.kind == typed_kind &&
        result.fields.inode == 77, "combined dispatch accepts explicit managed typed metadata");
    prior = result;
    capabilities &= ~DSERVER_READONLY_FILESYSTEM_CAP_PATH_STAT_DISPATCH;
    unsigned before = path_dispatch_calls;
    route = UINT32_MAX;
    check(darling_readonly_path_stat_dispatch("/object", 7, follow, &route, &result) == -EOPNOTSUPP &&
        route == UINT32_MAX && !memcmp(&prior, &result, sizeof(result)) && path_dispatch_calls == before,
        "older peer refuses before unknown appended dispatch RPC");
    capabilities = DSERVER_READONLY_FILESYSTEM_CAP_PATH_STAT_DISPATCH;
    path_dispatch_route = DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE;
    check(darling_readonly_probe() == -EOPNOTSUPP &&
        darling_readonly_path_stat_dispatch("relative", 8, follow, &route, &result) == 0 &&
        route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE && result.kind == 0 && result.fields.present == 0,
        "Legacy dispatch-only peer permits explicit native and still refuses original managed adapter");
    prior = result; route = UINT32_MAX;
    native_tuple = 1;
    check(darling_readonly_path_stat_dispatch("/object", 7, follow, &route, &result) == -EBADMSG &&
        route == UINT32_MAX && !memcmp(&prior, &result, sizeof(result)),
        "native route carrying metadata is malformed, not fallback");
    native_tuple = 0; operation_error = -EACCES;
    check(darling_readonly_path_stat_dispatch("/object", 7, follow, &route, &result) == -EACCES &&
        route == UINT32_MAX && !memcmp(&prior, &result, sizeof(result)),
        "operation refusal never publishes a native decision");
    operation_error = 0; path_dispatch_route = 99;
    check(darling_readonly_path_stat_dispatch("/object", 7, follow, &route, &result) == -EBADMSG &&
        route == UINT32_MAX && !memcmp(&prior, &result, sizeof(result)), "unknown namespace route refuses");
    path_dispatch_route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
    capabilities = DSERVER_READONLY_FILESYSTEM_CAPABILITIES;
    status_error = -ENXIO; before = path_dispatch_calls;
    check(darling_readonly_path_stat_dispatch("/object", 7, follow, &route, &result) == -ENXIO &&
        path_dispatch_calls == before && route == UINT32_MAX,
        "unadmitted status is terminal before dispatch");
    status_error = 0;
}

static void cwd_controls(void)
{
    const uint32_t process = DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR;
    const uint32_t thread = DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CHDIR;
    const uint32_t clear = DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CLEAR;
    const uint32_t native = DSERVER_READONLY_FILESYSTEM_CWD_NATIVE_ONLY;
    const uint32_t follow = DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW;
    uint32_t route = UINT32_MAX;
    unsigned before = cwd_calls, status_before = status_calls;
    check(darling_readonly_cwd(process, NULL, 3, &route) == -EFAULT &&
        darling_readonly_cwd(process, "", 0, &route) == -ENOENT &&
        darling_readonly_cwd(process, "/object", DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY, &route) == -ENAMETOOLONG &&
        darling_readonly_cwd(99, NULL, 0, &route) == -EINVAL &&
        darling_readonly_cwd(clear, "/object", 7, &route) == -EINVAL &&
        darling_readonly_cwd(native, NULL, 1, &route) == -EINVAL &&
        darling_readonly_cwd(clear, NULL, 0, NULL) == -EFAULT &&
        cwd_calls == before && status_calls == status_before && route == UINT32_MAX,
        "cwd invalid operands refuse before negotiation without output publication");
    check(darling_readonly_cwd(process, "/object", 7, &route) == 0 &&
        cwd_operation == process && route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED,
        "cwd Process change preserves explicit managed route");
    expected_path = "relative";
    check(darling_readonly_cwd(thread, expected_path, 8, &route) == 0 && cwd_operation == thread,
        "thread cwd sends relative text to authenticated Server selection");
    check(darling_readonly_cwd(clear, NULL, 0, &route) == 0 && cwd_operation == clear,
        "thread clear sends no pathname");
    route = UINT32_MAX;
    check(darling_readonly_native_path() == -EOPNOTSUPP &&
        darling_readonly_cwd(native, NULL, 0, &route) == -EOPNOTSUPP && route == UINT32_MAX,
        "managed route cannot authorize a remaining native-only path operation");
    cwd_route = DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE;
    capabilities = DSERVER_READONLY_FILESYSTEM_CAP_CWD | DSERVER_READONLY_FILESYSTEM_CAP_PATH_STAT_DISPATCH;
    check(darling_readonly_native_path() == 0 && darling_readonly_probe() == -EOPNOTSUPP,
        "Legacy cwd capability permits native-only operation without managed adapter admission");
    capabilities &= ~DSERVER_READONLY_FILESYSTEM_CAP_CWD;
    before = cwd_calls;
    check(darling_readonly_cwd(clear, NULL, 0, &route) == -EOPNOTSUPP && cwd_calls == before,
        "old peer refuses before appended cwd RPC");
    struct darling_recorded_path_stat values = {0};
    unsigned stat_before = cwd_stat_calls;
    check(darling_readonly_path_stat_cwd("relative", 8, follow, &route, &values) == -EOPNOTSUPP &&
        cwd_stat_calls == stat_before, "old peer refuses before appended relative stat RPC");
    capabilities |= DSERVER_READONLY_FILESYSTEM_CAP_CWD;
    path_dispatch_route = DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE;
    check(darling_readonly_path_stat_cwd("relative", 8, follow, &route, &values) == 0 &&
        route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE && values.kind == 0,
        "cwd-aware stat permits explicit Legacy routing");
    route = UINT32_MAX;
    cwd_route = 99;
    check(darling_readonly_cwd(clear, NULL, 0, &route) == -EBADMSG && route == UINT32_MAX,
        "malformed cwd route is terminal");
    cwd_route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
    operation_error = -ESTALE;
    before = cwd_calls;
    check(darling_readonly_cwd(process, "relative", 8, &route) == -ESTALE &&
        cwd_calls == before + 1 && route == UINT32_MAX, "failed cwd mutation is not retried or converted to native");
    operation_error = 1;
    check(darling_readonly_cwd(clear, NULL, 0, &route) == -EBADMSG && route == UINT32_MAX,
        "positive cwd status is malformed");
    operation_error = 0;
    path_dispatch_route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
    capabilities = DSERVER_READONLY_FILESYSTEM_CAPABILITIES;
    expected_path = "/object";
}

static void open_dispatch_controls(void)
{
    struct darling_readonly_operand operand = DARLING_READONLY_OPERAND_INITIALIZER;
    struct darling_readonly_metadata recorded;
    uint32_t route = UINT32_MAX;
    capabilities = DSERVER_READONLY_FILESYSTEM_CAP_OPEN_DISPATCH;
    cwd_route = DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE;
    check(darling_readonly_file_route(&route) == 0 &&
        cwd_operation == DSERVER_READONLY_FILESYSTEM_CWD_ROUTE_QUERY &&
        route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE && darling_readonly_probe() == -EOPNOTSUPP,
        "explicit Legacy open route needs no managed adapter capabilities");
    unsigned before = cwd_calls;
    capabilities = DSERVER_READONLY_FILESYSTEM_CAP_CWD;
    check(darling_readonly_file_route(&route) == -EOPNOTSUPP && cwd_calls == before,
        "old cwd peer refuses the new route operation before transport");
    before = open_cwd_calls;
    check(darling_readonly_open_cwd("relative", 8, DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW,
        &operand, &recorded) == -EOPNOTSUPP && open_cwd_calls == before,
        "cwd open requires its separately negotiated capability");
    int fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (fd < 0) abort();
    before = classify_dispatch_calls;
    check(darling_readonly_acquire_dispatch(fd, &operand) == -EOPNOTSUPP &&
        operand.fd == -1 && classify_dispatch_calls == before,
        "old descriptor peer releases capture without new classification");
    capabilities = DSERVER_READONLY_FILESYSTEM_CAP_OPEN_DISPATCH;
    check(darling_readonly_acquire_dispatch(fd, &operand) == 0 && operand.fd != fd &&
        operand.route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE,
        "new descriptor dispatch retains an explicit Native object");
    darling_readonly_release(&operand);
    int minimum = fcntl(fd, F_DUPFD_CLOEXEC, 32);
    if (minimum < 0 || close(minimum)) abort();
    check(darling_readonly_acquire_dispatch_minimum(fd, minimum, &operand) == 0 &&
        operand.fd == minimum && (fcntl(operand.fd, F_GETFD) & FD_CLOEXEC),
        "minimum-aware dispatch capture allocates the first eligible CLOEXEC alias once");
    darling_readonly_release(&operand);
    before = classify_dispatch_calls;
    check(darling_readonly_acquire_dispatch_minimum(fd, -1, &operand) == -EINVAL &&
        operand.fd == -1 && classify_dispatch_calls == before,
        "negative minimum refuses before dispatch capture or classification");
    unsigned closed = close_calls;
    classify_error = -ESTALE;
    check(darling_readonly_acquire_dispatch_minimum(fd, minimum, &operand) == -ESTALE &&
        operand.fd == -1 && close_calls == closed + 1,
        "failed minimum-aware classification closes its unpublished alias once");
    classify_error = 0;
    close(fd);
    expected_path = "relative";
    check(darling_readonly_open_cwd(expected_path, 8, DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT,
        &operand, &recorded) == 0 && observed_policy == DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT &&
        operand.route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED && (fcntl(operand.fd, F_GETFD) & FD_CLOEXEC),
        "cwd open adopts one classified CLOEXEC lease for captured relative bytes");
    darling_readonly_release(&operand);
    before = open_cwd_calls;
    check(darling_readonly_open_absolute_policy(expected_path, 8,
        DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW, &operand, &recorded) == -EINVAL &&
        open_cwd_calls == before, "older absolute open contract stays unchanged");
    expected_path = "/object";
    capabilities = DSERVER_READONLY_FILESYSTEM_CAPABILITIES;
    cwd_route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
}

static void owned_pipe_controls(void)
{
    int ends[2], unrelated[2];
    if (pipe2(ends, O_CLOEXEC) || pipe2(unrelated, O_CLOEXEC)) abort();
    struct stat original;
    if (fstat(ends[0], &original)) abort();
    owned_pipe_device = original.st_dev; owned_pipe_inode = original.st_ino;
    capabilities = DSERVER_READONLY_FILESYSTEM_CAP_OWNED_PIPE_DISPATCH;
    uint32_t route = UINT32_MAX, access = UINT32_MAX;
    check(darling_readonly_classify_owned_pipe(ends[0], &route, &access) == 0 &&
        route == DSERVER_READONLY_FILESYSTEM_ROUTE_OWNED_PIPE && access == DSERVER_READONLY_FILESYSTEM_ACCESS_READ &&
        darling_readonly_classify_owned_pipe(ends[1], &route, &access) == 0 &&
        access == DSERVER_READONLY_FILESYSTEM_ACCESS_WRITE,
        "typed pipe classification preserves the admitted endpoint direction");
    struct darling_readonly_operand operand = DARLING_READONLY_OPERAND_INITIALIZER;
    check(darling_readonly_acquire_owned_pipe(ends[0], 16, &operand) == 0 && operand.fd >= 16 &&
        operand.route == DSERVER_READONLY_FILESYSTEM_ROUTE_OWNED_PIPE &&
        fcntl(operand.fd, F_GETFD) == FD_CLOEXEC,
        "typed pipe acquisition retains one close-on-exec native endpoint");
    darling_readonly_release(&operand);
    unsigned before = owned_pipe_calls, closed = close_calls;
    capabilities = DSERVER_READONLY_FILESYSTEM_CAP_OPEN_DISPATCH;
    check(darling_readonly_acquire_owned_pipe(ends[0], 0, &operand) == -EOPNOTSUPP &&
        owned_pipe_calls == before && close_calls == closed + 1 && operand.fd == -1,
        "older peers refuse before the appended typed call and release capture");
    capabilities = DSERVER_READONLY_FILESYSTEM_CAP_OWNED_PIPE_DISPATCH;
    owned_pipe_bad_access = 1; closed = close_calls;
    check(darling_readonly_acquire_owned_pipe(ends[0], 0, &operand) == -EBADMSG &&
        operand.fd == -1 && close_calls == closed + 1,
        "a malformed endpoint direction never publishes the captured alias");
    owned_pipe_bad_access = 0; owned_pipe_route = UINT32_MAX;
    route = UINT32_MAX; access = UINT32_MAX;
    check(darling_readonly_classify_owned_pipe(ends[0], &route, &access) == -EBADMSG &&
        route == UINT32_MAX && access == UINT32_MAX, "unknown typed routes preserve output storage");
    owned_pipe_route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
    check(darling_readonly_classify_owned_pipe(ends[0], &route, &access) == 0 &&
        route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED && access == 0,
        "typed Managed lease results remain distinct from ordinary pipe results");
    owned_pipe_route = DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE;
    check(darling_readonly_classify_owned_pipe(ends[0], &route, &access) == 0 &&
        route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE && access == 0,
        "explicit typed Legacy results carry no owned pipe access");
    owned_pipe_bad_access = 1;
    check(darling_readonly_classify_owned_pipe(ends[0], &route, &access) == -EBADMSG,
        "non-pipe routes cannot carry an endpoint access value");
    owned_pipe_bad_access = 0; owned_pipe_route = DSERVER_READONLY_FILESYSTEM_ROUTE_OWNED_PIPE;
    owned_pipe_error = -ESTALE;
    check(darling_readonly_acquire_owned_pipe(ends[0], 0, &operand) == -ESTALE && operand.fd == -1,
        "typed transport failure remains terminal");
    owned_pipe_error = 1;
    check(darling_readonly_acquire_owned_pipe(ends[0], 0, &operand) == -EBADMSG && operand.fd == -1,
        "unexpected positive typed transport status is malformed");
    owned_pipe_error = 0;
    check(darling_readonly_acquire_owned_pipe(unrelated[0], 0, &operand) == -EBADF && operand.fd == -1,
        "unrelated native pipe does not acquire the registered endpoint type");
    before = owned_pipe_calls;
    check(darling_readonly_acquire_owned_pipe(ends[0], -1, &operand) == -EINVAL &&
        darling_readonly_classify_owned_pipe(ends[0], NULL, &access) == -EFAULT && owned_pipe_calls == before,
        "invalid local acquisition arguments precede the typed transport");
    replace_fd = ends[0]; replacement_fd = unrelated[0];
    check(darling_readonly_acquire_owned_pipe(ends[0], 0, &operand) == 0 &&
        operand.route == DSERVER_READONLY_FILESYSTEM_ROUTE_OWNED_PIPE &&
        write(ends[1], "p", 1) == 1, "typed acquisition classifies the retained object despite original-slot replacement");
    char byte = 0;
    check(read(operand.fd, &byte, 1) == 1 && byte == 'p', "captured pipe delivery uses the original endpoint");
    darling_readonly_release(&operand);
    close(ends[0]); close(ends[1]); close(unrelated[0]); close(unrelated[1]);
    capabilities = DSERVER_READONLY_FILESYSTEM_CAPABILITIES;
}

static void guest_read_controls(void)
{
    struct darling_readonly_operand operand = DARLING_READONLY_OPERAND_INITIALIZER;
    struct darling_readonly_metadata metadata;
    capabilities = DSERVER_READONLY_FILESYSTEM_DELIVERY_CAPABILITIES;
    check(darling_readonly_open_absolute("/object", 7, &operand, &metadata) == 0,
        "guest-delivery controls own an admitted regular lease");
    char destination[16] = {0};
    guest_actual = 131089;
    unsigned old_reads = read_calls, native_reads = native_read_calls;
    check(darling_readonly_read_guest(&operand, destination, 131089,
        DSERVER_READONLY_FILESYSTEM_READ_SEQUENTIAL, 0) == 131089 &&
        guest_requested == 131089 && guest_destination == (uint64_t)(uintptr_t)destination &&
        guest_operation == DSERVER_READONLY_FILESYSTEM_READ_SEQUENTIAL && !guest_offset &&
        read_calls == old_reads && native_read_calls == native_reads,
        "one negotiated delivery request preserves counts beyond the private 4096-byte reply limit");
    guest_actual = (uint64_t)INT_MAX + 17;
    check(darling_readonly_read_guest(&operand, destination, (size_t)guest_actual,
        DSERVER_READONLY_FILESYSTEM_READ_POSITIONAL, 9) == (long)guest_actual &&
        guest_operation == DSERVER_READONLY_FILESYSTEM_READ_POSITIONAL && guest_offset == 9,
        "positional delivery transports and returns full-width byte counts");
    unsigned before = guest_scalar_calls;
    capabilities = DSERVER_READONLY_FILESYSTEM_CAPABILITIES;
    check(darling_readonly_read_guest(&operand, NULL, 0,
        DSERVER_READONLY_FILESYSTEM_READ_SEQUENTIAL, 0) == -EOPNOTSUPP && guest_scalar_calls == before,
        "an older peer refuses even zero delivery before the appended RPC");
    capabilities = DSERVER_READONLY_FILESYSTEM_DELIVERY_CAPABILITIES;
    check(darling_readonly_read_guest(&operand, destination, (size_t)LONG_MAX + 1,
        DSERVER_READONLY_FILESYSTEM_READ_SEQUENTIAL, 0) == -EINVAL &&
        darling_readonly_read_guest(&operand, destination, 1, 7, 0) == -EINVAL &&
        darling_readonly_read_guest(&operand, destination, 1,
            DSERVER_READONLY_FILESYSTEM_READ_POSITIONAL, -1) == -EINVAL &&
        darling_readonly_read_guest(&operand, destination, 1,
            DSERVER_READONLY_FILESYSTEM_READ_SEQUENTIAL, 1) == -EINVAL && guest_scalar_calls == before,
        "invalid count mode and offsets are refused before delivery");
    check(darling_readonly_read_guest(&operand, (void*)(UINTPTR_MAX - 1), 4,
        DSERVER_READONLY_FILESYSTEM_READ_SEQUENTIAL, 0) == -EFAULT && guest_scalar_calls == before,
        "wrapped scalar address ranges are refused without a delivery call");
    guest_actual = 0;
    check(darling_readonly_read_guest(&operand, NULL, 0,
        DSERVER_READONLY_FILESYSTEM_READ_SEQUENTIAL, 0) == 0 && guest_scalar_calls == before + 1,
        "zero delivery sends the admitted operation without local destination access");
    guest_actual = 3;
    check(darling_readonly_read_guest(&operand, destination, 8,
        DSERVER_READONLY_FILESYSTEM_READ_SEQUENTIAL, 0) == 3,
        "the actual positive delivery prefix is the public adapter result");
    guest_actual = 9;
    check(darling_readonly_read_guest(&operand, destination, 8,
        DSERVER_READONLY_FILESYSTEM_READ_SEQUENTIAL, 0) == -EBADMSG,
        "a scalar actual count beyond the request is malformed");
    guest_read_status = 1;
    check(darling_readonly_read_guest(&operand, destination, 8,
        DSERVER_READONLY_FILESYSTEM_READ_SEQUENTIAL, 0) == -EBADMSG,
        "an unexpected positive delivery transport status is malformed");
    guest_read_status = -EINTR; before = guest_scalar_calls;
    check(darling_readonly_read_guest(&operand, destination, 8,
        DSERVER_READONLY_FILESYSTEM_READ_SEQUENTIAL, 0) == -EINTR && guest_scalar_calls == before + 1,
        "an interrupted delivery is not retried or switched to the old reply-copy path");
    guest_read_status = 0;

    const size_t maximum = DSERVER_READONLY_FILESYSTEM_IOV_MAX;
    struct iovec* vectors = calloc(maximum, sizeof(*vectors));
    struct iovec* snapshot = calloc(maximum, sizeof(*snapshot));
    uint8_t* storage = malloc(maximum * 128);
    if (!vectors || !snapshot || !storage) abort();
    for (size_t index = 0; index < maximum; ++index)
        vectors[index] = (struct iovec){ storage + index * 128, 128 };
    memcpy(snapshot, vectors, maximum * sizeof(*vectors));
    guest_metadata_control = 1; guest_metadata_start = vectors;
    guest_metadata_size = maximum * sizeof(*vectors);
    guest_expected_vectors = snapshot;
    guest_allocation_error = ENOMEM;
    before = guest_vector_calls; unsigned allocation_copies = input_memory_calls;
    check(darling_readonly_readv_guest(&operand, vectors, maximum,
        DSERVER_READONLY_FILESYSTEM_READ_SEQUENTIAL, 0) == -ENOMEM &&
        guest_vector_calls == before && input_memory_calls == allocation_copies && !guest_live_mappings,
        "owned metadata allocation failure precedes capture and delivery");
    guest_allocation_error = 0;
    const size_t boundaries[] = { 1, 255, 256, 257, 768, 1023, 1024 };
    for (size_t index = 0; index < sizeof(boundaries) / sizeof(boundaries[0]); ++index) {
        guest_expected_count = boundaries[index]; guest_actual = guest_expected_count * 128;
        before = guest_vector_calls; unsigned copies = input_memory_calls;
        check(darling_readonly_readv_guest(&operand, vectors, guest_expected_count,
            DSERVER_READONLY_FILESYSTEM_READ_POSITIONAL, 7) == (long)guest_actual &&
            guest_wire_valid && guest_vector_calls == before + 1 && input_memory_calls == copies + 1 &&
            guest_operation == DSERVER_READONLY_FILESYSTEM_READ_POSITIONAL && guest_offset == 7,
            "public vector slice boundary uses one complete snapshot and one canonical RPC");
    }
    guest_expected_count = 1024; guest_actual = maximum * 128; guest_mutate_vectors = vectors;
    check(darling_readonly_readv_guest(&operand, vectors, maximum,
        DSERVER_READONLY_FILESYSTEM_READ_SEQUENTIAL, 0) == (long)guest_actual && guest_wire_valid &&
        vectors[0].iov_base == (void*)1,
        "changing caller metadata during transport cannot change the captured vector request");
    memcpy(vectors, snapshot, maximum * sizeof(*vectors));
    guest_expected_count = 0; guest_actual = 0;
    before = guest_vector_calls;
    unsigned copies = input_memory_calls;
    check(darling_readonly_readv_guest(&operand, NULL, 0,
        DSERVER_READONLY_FILESYSTEM_READ_SEQUENTIAL, 0) == -EINVAL &&
        guest_vector_calls == before && input_memory_calls == copies,
        "zero vectors fail the public count contract before metadata capture or delivery");
    const struct iovec first = snapshot[0];
    vectors[0] = snapshot[0] = (struct iovec){ (void*)1, 0 };
    guest_expected_count = 1;
    check(darling_readonly_readv_guest(&operand, vectors, 1,
        DSERVER_READONLY_FILESYSTEM_READ_SEQUENTIAL, 0) == 0 && guest_wire_valid &&
        guest_vector_calls == before + 1 && input_memory_calls == copies + 1,
        "one zero-length vector preserves a canonical zero-byte delivery request");
    vectors[0] = snapshot[0] = first;
    before = guest_vector_calls;
    copies = input_memory_calls;
    check(darling_readonly_readv_guest(&operand, vectors, maximum + 1,
        DSERVER_READONLY_FILESYSTEM_READ_SEQUENTIAL, 0) == -EINVAL && guest_vector_calls == before &&
        input_memory_calls == copies, "vector counts beyond the public maximum fail before metadata capture");
    guest_metadata_limit = (long)sizeof(*vectors) - 1;
    check(darling_readonly_readv_guest(&operand, vectors, 1,
        DSERVER_READONLY_FILESYSTEM_READ_SEQUENTIAL, 0) == -EFAULT && guest_vector_calls == before,
        "a positive short metadata copy fails before any file-data operation");
    guest_metadata_limit = -1;
    check(darling_readonly_readv_guest(&operand, (void*)1, 1,
        DSERVER_READONLY_FILESYSTEM_READ_SEQUENTIAL, 0) == -EFAULT && guest_vector_calls == before,
        "inaccessible vector metadata sends no data operation");
    vectors[0] = (struct iovec){ NULL, (size_t)LONG_MAX };
    vectors[1] = (struct iovec){ NULL, 1 };
    check(darling_readonly_readv_guest(&operand, vectors, 2,
        DSERVER_READONLY_FILESYSTEM_READ_SEQUENTIAL, 0) == -EINVAL && guest_vector_calls == before,
        "the aggregate vector length must fit the guest ssize_t range");
    vectors[0] = (struct iovec){ (void*)UINTPTR_MAX, 2 };
    check(darling_readonly_readv_guest(&operand, vectors, 1,
        DSERVER_READONLY_FILESYSTEM_READ_SEQUENTIAL, 0) == -EFAULT && guest_vector_calls == before,
        "wrapped vector destination ranges are refused before delivery");
    memcpy(vectors, snapshot, maximum * sizeof(*vectors));
    guest_expected_count = 1; guest_actual = 129;
    check(darling_readonly_readv_guest(&operand, vectors, 1,
        DSERVER_READONLY_FILESYSTEM_READ_SEQUENTIAL, 0) == -EBADMSG,
        "a vector actual count cannot exceed its captured aggregate");
    guest_actual = 4;
    check(darling_readonly_readv_guest(&operand, vectors, 1,
        DSERVER_READONLY_FILESYSTEM_READ_SEQUENTIAL, 0) == 4,
        "a short vector delivery preserves the actual aggregate prefix");
    guest_read_status = -ESTALE; before = guest_vector_calls;
    check(darling_readonly_readv_guest(&operand, vectors, 1,
        DSERVER_READONLY_FILESYSTEM_READ_SEQUENTIAL, 0) == -ESTALE && guest_vector_calls == before + 1,
        "vector transport refusal is terminal without replay");
    guest_read_status = 0;
    check(!guest_live_mappings, "every completed or refused vector path releases its owned native mapping");
    guest_metadata_control = 0; guest_expected_vectors = NULL;
    free(vectors); free(snapshot); free(storage);
    darling_readonly_release(&operand);
    capabilities = DSERVER_READONLY_FILESYSTEM_CAPABILITIES;
}

#include "directory-controls.inc"
#include "enumeration-controls.inc"

int main(int argc, char** argv)
{
    if (argc == 2 && !strcmp(argv[1], "--enumeration")) {
        enumeration_controls();
        for (unsigned index = 0; index < lease_count; ++index) close(leases[index].reader);
        printf("directory enumeration adapter: %u checks, %u failures\n", checks, failures);
        return failures ? 1 : 0;
    }
    if (argc == 2 && !strcmp(argv[1], "--directories")) {
        directory_controls();
        for (unsigned index = 0; index < lease_count; ++index) close(leases[index].reader);
        printf("directory descriptor adapter: %u checks, %u failures\n", checks, failures);
        return failures ? 1 : 0;
    }
    if (argc == 2 && !strcmp(argv[1], "--owned-pipe")) {
        owned_pipe_controls();
        printf("typed pipe adapter: %u checks, %u failures\n", checks, failures);
        return failures ? 1 : 0;
    }
    if (argc == 2 && !strcmp(argv[1], "--guest-read")) {
        guest_read_controls();
        for (unsigned index = 0; index < lease_count; ++index) close(leases[index].reader);
        printf("guest delivery adapter: %u checks, %u failures\n", checks, failures);
        return failures ? 1 : 0;
    }
    native_controls();
    open_controls();
    operation_controls();
    guest_delivery_controls();
    guest_path_controls();
    guest_open_admission_controls();
    vector_delivery_controls();
    regular_stat_controls();
    regular_path_stat_controls();
    typed_path_controls();
    path_dispatch_controls();
    cwd_controls();
    open_dispatch_controls();
    owned_pipe_controls();
    guest_read_controls();
    for (unsigned index = 0; index < lease_count; ++index)
        close(leases[index].reader);
    printf("dormant readonly adapter: %u checks, %u failures\n", checks, failures);
    return failures ? 1 : 0;
}
