/* The actual preparation adapter with a controlled RPC peer and real native
 * descriptors/seals. No guest, server lifecycle or executable is run here. */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_descriptor.h>
#include <darlingserver/rpc.h>

static unsigned checks, failures, calls;
static int status_error, reply_error, missing, writable, inheritable, pipe_source;
static int last_received = -1;
static int seal_mask = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;
static uint32_t capabilities = DSERVER_READONLY_FILESYSTEM_CAP_EXEC_PREPARE;
static const char bytes[] = "prepared immutable bytes";
static uint64_t declared_size = sizeof(bytes);
static off_t source_size = sizeof(bytes);

static void check(int condition, const char* label)
{
    ++checks;
    if (!condition) { ++failures; fprintf(stderr, "FAIL: %s\n", label); }
}

long linux_syscall(long a, long b, long c, long d, long e, long f, int number)
{
    long result = syscall(number, a, b, c, d, e, f);
    return result < 0 ? -errno : result;
}

int dserver_rpc_readonly_filesystem_status(uint32_t* version, uint32_t* capacity,
    uint32_t* limit, uint32_t* features)
{
    *version = DSERVER_READONLY_FILESYSTEM_PROTOCOL_VERSION;
    *capacity = DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY;
    *limit = DSERVER_READONLY_FILESYSTEM_READ_LIMIT;
    *features = capabilities;
    return status_error;
}

int dserver_rpc_readonly_filesystem_prepare_exec(uint32_t length, const uint8_t* path,
    int* descriptor, uint64_t* size)
{
    ++calls;
    if (length != 8 || memcmp(path, "bin/tool", 8)) return -EINVAL;
    if (missing) return reply_error;
    int fd;
    if (pipe_source) {
        int pipes[2];
        if (pipe2(pipes, O_CLOEXEC)) return -errno;
        fd = pipes[0]; close(pipes[1]);
    } else {
        int source = memfd_create("exec-prepare-peer", MFD_CLOEXEC | MFD_ALLOW_SEALING);
        if (source < 0) return -errno;
        if (write(source, bytes, sizeof(bytes)) != sizeof(bytes) || ftruncate(source, source_size) ||
            fcntl(source, F_ADD_SEALS, seal_mask)) {
            int error = errno; close(source); return -error;
        }
        char name[64];
        snprintf(name, sizeof(name), "/proc/self/fd/%d", source);
        fd = open(name, (writable ? O_RDWR : O_RDONLY) | (inheritable ? 0 : O_CLOEXEC));
        int error = errno; close(source);
        if (fd < 0) return -error;
    }
    last_received = fd;
    *descriptor = fd;
    *size = declared_size;
    return reply_error;
}

static void refused(int expected, const char* label)
{
    int image = -1;
    uint64_t size = UINT64_MAX;
    last_received = -1;
    unsigned before = calls;
    int result = darling_readonly_prepare_exec("bin/tool", 8, &image, &size);
    int closed = last_received < 0 || (fcntl(last_received, F_GETFD) == -1 && errno == EBADF);
    check(result == expected && image == -1 && size == UINT64_MAX && closed &&
        calls <= before + 1, label);
}

int main(void)
{
    int image = -1;
    uint64_t size = 0;
    char content[sizeof(bytes)];
    check(!darling_readonly_prepare_exec("bin/tool", 8, &image, &size) && image >= 0 &&
        size == sizeof(bytes) && pread(image, content, sizeof(content), 0) == sizeof(content) &&
        !memcmp(content, bytes, sizeof(bytes)) && (fcntl(image, F_GETFD) & FD_CLOEXEC),
        "preparation owns the exact sealed read-only source and publishes its verified size");
    if (image >= 0) close(image);
    capabilities = 0;
    unsigned before = calls;
    refused(-EOPNOTSUPP, "missing preparation capability is terminal");
    check(calls == before, "a peer without the capability receives no appended request");
    capabilities = DSERVER_READONLY_FILESYSTEM_CAP_EXEC_PREPARE;
    status_error = -EIO;
    refused(-EIO, "status transport errors preserve outputs");
    status_error = 0;
    image = -1; size = UINT64_MAX; before = calls;
    check(darling_readonly_prepare_exec(NULL, 1, &image, &size) == -EFAULT &&
        darling_readonly_prepare_exec("", 0, &image, &size) == -ENOENT &&
        darling_readonly_prepare_exec("a\0b", 3, &image, &size) == -EINVAL &&
        darling_readonly_prepare_exec("x", DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY, &image, &size) == -ENAMETOOLONG &&
        calls == before && image == -1 && size == UINT64_MAX,
        "invalid captured paths fail before negotiation or preparation");
    image = 42;
    check(darling_readonly_prepare_exec("bin/tool", 8, &image, &size) == -EINVAL && image == 42 &&
        darling_readonly_prepare_exec("bin/tool", 8, NULL, &size) == -EFAULT &&
        darling_readonly_prepare_exec("bin/tool", 8, &image, NULL) == -EFAULT && calls == before,
        "outputs require valid storage and an empty descriptor owner");
    reply_error = -EIO;
    refused(-EIO, "transport error closes any received source without replay");
    reply_error = 1;
    refused(-EBADMSG, "nonzero success status closes the unexpected source");
    reply_error = 0; missing = 1;
    refused(-EBADMSG, "success without a source descriptor is malformed");
    missing = 0; inheritable = 1;
    refused(-EBADMSG, "inheritable source descriptors are rejected without repair");
    inheritable = 0; writable = 1;
    refused(-EBADMSG, "a writable alias is rejected even when writes are sealed");
    writable = 0;
    const int seals[] = {F_SEAL_WRITE, F_SEAL_GROW, F_SEAL_SHRINK, F_SEAL_SEAL};
    for (unsigned i = 0; i < sizeof(seals) / sizeof(seals[0]); ++i) {
        seal_mask = (F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL) & ~seals[i];
        refused(-EBADMSG, "every required immutability seal must be present");
    }
    seal_mask = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;
    declared_size = sizeof(bytes) + 1;
    refused(-EBADMSG, "reported size must match the retained descriptor");
    declared_size = (uint64_t)DSERVER_READONLY_FILESYSTEM_EXEC_IMAGE_LIMIT + 1;
    source_size = (off_t)declared_size;
    refused(-EBADMSG, "reported size must fit the bounded preparation contract");
    declared_size = 0;
    source_size = 0;
    refused(-EBADMSG, "zero reported size cannot describe prepared executable bytes");
    declared_size = sizeof(bytes); pipe_source = 1;
    refused(-EBADMSG, "a pipe cannot substitute for an immutable regular image");
    printf("exec preparation adapter: %u checks, %u failures\n", checks, failures);
    return failures ? 1 : 0;
}
