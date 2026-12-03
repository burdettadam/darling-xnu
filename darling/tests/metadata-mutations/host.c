/* Real production adapters, resolver and native syscalls. Interleavings happen
 * at the native boundary; the fixture implements no metadata mutation policy.
 * Public contract references and remaining limitations are in README.md. */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/xattr.h>
#include <unistd.h>

#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/chflags.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fchflags.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fchmodat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/chmod.h>
#include <darling/emulation/xnu_syscall/bsd/impl/xattr/setattrlistat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/xattr/setattrlist.h>
#include <darling/emulation/xnu_syscall/bsd/impl/xattr/fsetattrlist.h>

#ifndef SYS_fchmodat2
#define SYS_fchmodat2 452
#endif
#define CMN_MODTIME 0x400u
#define CMN_ACCTIME 0x1000u
#define CMN_MODE 0x20000u
#define CMN_SECURITY 0x400000u
#define CMN_UUID 0x800000u
#define CMN_GRPUUID 0x1000000u
#define FLAGS_XATTR "user.darling.bsdflags"

extern int __darling_vchroot(int fd);
extern void mutation_force_walk(int force);
extern void mutation_release_root(void);

static unsigned checks, failures, writes, time_writes;
static unsigned active_mappings, mapping_allocations, mapping_releases;
static int fail_mapping, fail_long_read, full_long_read;
static const char* fixture;
static int directory;
static struct {
    int active, object, pin, replacement_fd, changed, closes;
    int after_bind, after_stat, after_time, before_flag, unlink_original;
    int fail_resolve, fail_pin, fail_stat, fail_time, fail_mode, fail_flags;
    int missing_chmod2, missing_empty_time;
    char path[1024], retired[1024], replacement[1024];
} observation;

static _Noreturn void setup_failed(int line)
{
    fprintf(stderr, "BLOCKED: metadata fixture at line %d: %s\n", line, strerror(errno));
    exit(2);
}
#define require(value) do { if (!(value)) setup_failed(__LINE__); } while (0)

static void check(int value, const char* label)
{
    ++checks;
    if (!value) {
        ++failures;
        printf("FAIL: %s (native errno %d)\n", label, errno);
    }
}

static void reset_observation(void)
{
    memset(&observation, 0, sizeof(observation));
    observation.object = observation.pin = observation.replacement_fd = -1;
}

static const char* normalized(const char* path)
{
    while (path[0] == '/' && path[1] == '/') ++path;
    return path;
}

static void replace_path(void)
{
    if (!observation.active || observation.changed || !observation.path[0]) return;
    if (observation.unlink_original)
        require(unlink(observation.path) == 0);
    else
        require(rename(observation.path, observation.retired) == 0);
    require(symlink(observation.replacement, observation.path) == 0);
    observation.changed = 1;
}

int mutation_resolve(struct vchroot_expand_args* args, unsigned int flags)
{
    if (observation.active && observation.fail_resolve) return -EMFILE;
    int result = vchroot_resolve(args, flags);
    if (result >= 0 && observation.active) {
        observation.object = result;
        if (observation.after_bind) replace_path();
    }
    return result;
}

// The resolver's existing TEST mode uses libc syscall convention. Its native
// boundary is separate from adapter interleavings and injects only mapping or
// long-read errors needed to check temporary scratch ownership.
long mutation_resolver_native(long a1, long a2, long a3, long a4, long a5, long a6, int nr)
{
    if (fail_mapping && nr == SYS_mmap) { errno = ENOMEM; return -1; }
    // Path-only expansion reads a pathname; owned resolution reads its held
    // link with readlinkat(fd, "", ...). Keep the same long-read faults on both.
    if ((nr == SYS_readlink && a3 == 4096) || (nr == SYS_readlinkat && a4 == 4096)) {
        void* buffer = (void*)(nr == SYS_readlink ? a2 : a3);
        if (fail_long_read) { errno = EIO; return -1; }
        if (full_long_read) { memset(buffer, '.', 4096); return 4096; }
    }
    long result = syscall(nr, a1, a2, a3, a4, a5, a6);
    if (nr == SYS_mmap && result != -1) { ++active_mappings; ++mapping_allocations; }
    if (nr == SYS_munmap && result == 0) { --active_mappings; ++mapping_releases; }
    return result;
}

long linux_syscall(long a1, long a2, long a3, long a4, long a5, long a6, int nr)
{
    if (observation.active) {
        if (observation.fail_pin && nr == SYS_fcntl && a2 == F_DUPFD_CLOEXEC)
            return -EMFILE;
        if (observation.fail_stat && nr == SYS_fstat && a1 == observation.object)
            return -EIO;
        if (observation.missing_chmod2 && nr == SYS_fchmodat2)
            return observation.missing_chmod2 == 1 ? -ENOSYS : -EINVAL;
        if (observation.missing_empty_time && nr == SYS_utimensat && a2 &&
            ((const char*)a2)[0] == 0 && (a4 & AT_EMPTY_PATH)) return -EINVAL;
        if (observation.fail_time && nr == SYS_utimensat) return -EIO;
        if (observation.fail_mode && (nr == SYS_fchmod || nr == SYS_fchmodat || nr == SYS_fchmodat2))
            return -EIO;
        if (observation.fail_flags && (nr == SYS_fsetxattr || nr == SYS_setxattr ||
            nr == SYS_fremovexattr || nr == SYS_removexattr)) return -EIO;
        // The old chflags adapter used this pathname immediately, with no held
        // object. The new adapter reaches the same interleaving at its bind.
        if (observation.before_flag && nr == SYS_setxattr &&
            strcmp(normalized((const char*)a1), observation.path) == 0) replace_path();
    }
    long result = syscall(nr, a1, a2, a3, a4, a5, a6);
    int error = errno;
    if (result == 0 && (nr == SYS_fchmod || nr == SYS_fchmodat || nr == SYS_fchmodat2 ||
        nr == SYS_utimensat || nr == SYS_fsetxattr || nr == SYS_setxattr ||
        nr == SYS_fremovexattr || nr == SYS_removexattr)) ++writes;
    if (result == 0 && nr == SYS_utimensat) ++time_writes;
    if (observation.active && result >= 0) {
        if (nr == SYS_fcntl && a1 == observation.pin && a2 == F_DUPFD_CLOEXEC) {
            observation.object = result;
            if (observation.replacement_fd >= 0) {
                require(dup2(observation.replacement_fd, observation.pin) == observation.pin);
                observation.changed = 1;
            }
        }
        if (observation.after_stat && ((nr == SYS_fstat && a1 == observation.object) ||
            (nr == SYS_newfstatat && observation.path[0] &&
             strcmp(normalized((const char*)a2), observation.path) == 0))) replace_path();
        if (observation.after_time && nr == SYS_utimensat) replace_path();
    }
    return result < 0 ? -error : result;
}

long close_internal(int fd)
{
    if (observation.active && fd == observation.object) ++observation.closes;
    return close(fd) < 0 ? errno_linux_to_bsd(-errno) : 0;
}

void* _pthread_getspecific_direct(unsigned long key) { (void)key; return NULL; }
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

static int make_file(const char* name)
{
    int fd = openat(directory, name, O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600);
    require(fd >= 0 && write(fd, "x", 1) == 1);
    const struct timespec times[2] = {{111111, 111}, {222222, 222}};
    require(futimens(fd, times) == 0);
    return fd;
}

static void path_for(char* output, size_t size, const char* name)
{
    int length = snprintf(output, size, "%s/%s", fixture, name);
    require(length > 0 && (size_t)length < size);
}

static struct stat file_stat(int fd)
{
    struct stat result;
    require(fstat(fd, &result) == 0);
    return result;
}

static uint32_t file_flags(int fd)
{
    uint32_t flags = 0;
    ssize_t result = fgetxattr(fd, FLAGS_XATTR, &flags, sizeof(flags));
    require(result == sizeof(flags) || (result == -1 && errno == ENODATA));
    return flags;
}

static unsigned descriptor_count(void)
{
    DIR* descriptors = opendir("/proc/self/fd");
    require(descriptors != NULL);
    unsigned count = 0;
    struct dirent* item;
    while ((item = readdir(descriptors)))
        if (item->d_name[0] != '.') ++count;
    closedir(descriptors);
    return count;
}

static struct xnu_attrlist attributes(uint32_t common)
{
    struct xnu_attrlist result = {0};
    result.bitmapcount = 5;
    result.commonattr = common;
    return result;
}

static size_t pack_times_mode(unsigned char* buffer, uint32_t common, long atime, long mtime, uint32_t mode)
{
    size_t offset = 0;
    struct timespec modified = {mtime, 321}, accessed = {atime, 123};
    if (common & CMN_MODTIME) { memcpy(buffer + offset, &modified, sizeof(modified)); offset += sizeof(modified); }
    if (common & CMN_ACCTIME) { memcpy(buffer + offset, &accessed, sizeof(accessed)); offset += sizeof(accessed); }
    if (common & CMN_MODE) { memcpy(buffer + offset, &mode, sizeof(mode)); offset += sizeof(mode); }
    return offset;
}

static void regression_controls(void)
{
    int fd = make_file("regression");
    struct xnu_attrlist list = attributes(CMN_MODTIME | CMN_ACCTIME);
    struct timespec bad[2] = {{333333, 333}, {444444, 1000000000}};
    unsigned before = writes;
    long result = sys_setattrlistat(directory, "regression", &list, bad, sizeof(bad), 0);
    struct stat st = file_stat(fd);
    check(result == -EINVAL, "invalid later timestamp reports EINVAL");
    check(writes == before && st.st_mtim.tv_sec == 222222 && st.st_atim.tv_sec == 111111,
        "invalid later timestamp leaves both native timestamps untouched");
    check(sys_fchmodat(directory, "absent", 0640, BSD_AT_SYMLINK_NOFOLLOW) == -ENOENT,
        "no-follow chmod preserves native missing-file errno");
    check(sys_fchflags(-1, 1) == -EBADF, "fchflags preserves invalid descriptor EBADF");
    uint32_t mode = 0640;
    list = attributes(CMN_MODE);
    list.bitmapcount = 6;
    check(sys_fsetattrlist(fd, &list, &mode, sizeof(mode), 0) == -EINVAL,
        "setattrlist rejects a bitmap count above the documented value");
    list = attributes(0);
    check(sys_fsetattrlist(-1, &list, NULL, 0, 0) == -EBADF,
        "empty attribute request still requires a valid descriptor");
    require(symlinkat("regression", directory, "regression-link") == 0);
    check(sys_fchmodat(directory, "regression-link", 0600, BSD_AT_SYMLINK_NOFOLLOW) == -45,
        "unsupported symlink mode is reported instead of false success");
    close(fd);
}

static void input_controls(void)
{
    int fd = make_file("inputs");
    struct xnu_attrlist list = attributes(CMN_MODTIME | CMN_ACCTIME | CMN_MODE);
    unsigned char packed[128] = {0};
    size_t size = pack_times_mode(packed + 1, list.commonattr, 333333, 444444, 0640);
    check(sys_fsetattrlist(fd, &list, packed + 1, size, 0) == 0,
        "unaligned packed timestamps and mode are copied safely");
    struct stat st = file_stat(fd);
    check(st.st_mtim.tv_sec == 444444 && st.st_atim.tv_sec == 333333 && (st.st_mode & 0777) == 0640,
        "packed fields update the requested values");
    char absolute[1024];
    path_for(absolute, sizeof(absolute), "inputs");
    check(sys_chmod(absolute, 0600) == 0 && (file_stat(fd).st_mode & 0777) == 0600,
        "chmod wrapper uses the same held metadata operation");
    check(sys_setattrlist(absolute, &list, packed + 1, size, 0) == 0 &&
        (file_stat(fd).st_mode & 0777) == 0640,
        "setattrlist wrapper shares the setattrlistat operation");
    unsigned before = writes;
    for (size_t length = 0; length < size; ++length)
        check(sys_fsetattrlist(fd, &list, packed + 1, length, 0) == -EINVAL,
            "each short packed-buffer boundary is rejected before mutation");
    check(sys_fsetattrlist(fd, &list, NULL, size, 0) == -EFAULT &&
        sys_fsetattrlist(fd, NULL, packed, size, 0) == -EFAULT,
        "NULL attribute list and required buffer are rejected");
    check(sys_fsetattrlist(fd, &list, packed + 1, size, 2) == -EINVAL,
        "unimplemented attribute option is not silently discarded");
    const long bad_nanoseconds[] = {-1, 1000000000, 1073741822, 1073741823};
    list = attributes(CMN_ACCTIME);
    for (unsigned i = 0; i < sizeof(bad_nanoseconds) / sizeof(bad_nanoseconds[0]); ++i) {
        struct timespec bad = {333, bad_nanoseconds[i]};
        check(sys_fsetattrlist(fd, &list, &bad, sizeof(bad), 0) == -EINVAL,
            "invalid timestamp and Linux-only sentinel values are rejected");
    }
    list = attributes(CMN_MODE | CMN_SECURITY);
    uint32_t permission = 0777;
    memcpy(packed + 1, &permission, 4);
    int32_t offset = -5;
    uint32_t length = 44;
    memcpy(packed + 5, &offset, 4);
    memcpy(packed + 9, &length, 4);
    check(sys_fsetattrlist(fd, &list, packed + 1, sizeof(packed) - 1, 0) == -EINVAL,
        "backward security reference cannot write mode before validation");
    offset = INT32_MAX;
    memcpy(packed + 5, &offset, 4);
    check(sys_fsetattrlist(fd, &list, packed + 1, sizeof(packed) - 1, 0) == -EINVAL,
        "out-of-range security reference uses checked offset arithmetic");
    list = attributes(CMN_MODE | CMN_UUID | CMN_GRPUUID);
    memset(packed, 0, sizeof(packed));
    memcpy(packed, &permission, 4);
    packed[35] = 1;
    check(sys_fsetattrlist(fd, &list, packed, 36, 0) == -EPERM,
        "unsupported non-null group GUID is checked before mode mutation");
    check(writes == before, "all rejected packed inputs issued no native mutation");
    const int invalid_flags[] = {BSD_AT_EACCESS, BSD_AT_REMOVEDIR, BSD_AT_SYMLINK_FOLLOW,
        BSD_AT_SYMLINK_NOFOLLOW_ANY, BSD_AT_RESOLVE_BENEATH, BSD_AT_FDONLY, -1};
    for (unsigned i = 0; i < sizeof(invalid_flags) / sizeof(invalid_flags[0]); ++i)
        check(sys_fchmodat(directory, "inputs", 0777, invalid_flags[i]) == -EINVAL,
            "chmod rejects unrelated or unimplemented restriction flags");
    check(writes == before, "rejected chmod flags issued no mutation");
    long page = sysconf(_SC_PAGESIZE);
    require(page == 4096);
    char* guard = mmap(NULL, page * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    require(guard != MAP_FAILED && mprotect(guard + page, page, PROT_NONE) == 0);
    memset(guard, 'a', page);
    list = attributes(0);
    check(sys_chflags(guard, 1) == -63 &&
        sys_setattrlistat(directory, guard, &list, NULL, 0, 0) == -63,
        "mutation pathname preparation stops at its capacity before a guard page");
    check(sys_chflags(NULL, 1) == -EFAULT &&
        sys_setattrlistat(directory, NULL, &list, NULL, 0, 0) == -EFAULT,
        "mutation NULL pathnames report EFAULT");
    check(sys_setattrlistat(directory, "", &list, NULL, 0, 0) == -ENOENT,
        "empty pathname never binds the directory descriptor");
    check(sys_setattrlistat(-1, "inputs", &list, NULL, 0, 0) == -EBADF &&
        sys_setattrlistat(fd, "inputs", &list, NULL, 0, 0) == -ENOTDIR,
        "relative mutation preserves descriptor and directory validation");
    munmap(guard, page * 2);
    close(fd);
}

static void replacement_controls(int walk, int operation, int unlink_original)
{
    char name[64], other[80], retired[80];
    snprintf(name, sizeof(name), "replace-%d-%d-%d", walk, operation, unlink_original);
    snprintf(other, sizeof(other), "%s-new", name);
    snprintf(retired, sizeof(retired), "%s-old", name);
    int original = make_file(name), replacement = make_file(other);
    reset_observation();
    path_for(observation.path, sizeof(observation.path), name);
    path_for(observation.replacement, sizeof(observation.replacement), other);
    path_for(observation.retired, sizeof(observation.retired), retired);
    observation.active = 1;
    observation.unlink_original = unlink_original;
    // The unlinked-object cases also exercise old-kernel proc-fd fallbacks.
    observation.missing_chmod2 = unlink_original;
    observation.missing_empty_time = unlink_original;
    observation.after_stat = operation == 0;
    observation.after_time = operation == 1;
    observation.after_bind = operation == 2;
    observation.before_flag = operation == 2;
    mutation_force_walk(walk);
    long result;
    if (operation == 0) {
        result = sys_fchmodat(directory, name, 0640, BSD_AT_SYMLINK_NOFOLLOW);
    } else if (operation == 1) {
        struct xnu_attrlist list = attributes(CMN_MODTIME | CMN_ACCTIME | CMN_MODE);
        unsigned char buffer[40];
        size_t size = pack_times_mode(buffer, list.commonattr, 555555, 666666, 0640);
        unsigned old_times = time_writes;
        result = sys_setattrlistat(directory, name, &list, buffer, size, 0);
        check(time_writes == old_times + 1, "two requested timestamps are one native update");
    } else {
        result = sys_chflags(observation.path, 0x8000);
    }
    struct stat a = file_stat(original), b = file_stat(replacement);
    check(result == 0 && observation.changed && observation.closes == 1,
        "metadata mutation survives replacement and releases its held object");
    if (operation < 2) {
        check((a.st_mode & 0777) == 0640 && (b.st_mode & 0777) == 0600,
            "mode mutation changes original inode, never the replacement symlink target");
        if (operation == 1)
            check(a.st_atim.tv_sec == 555555 && a.st_mtim.tv_sec == 666666 &&
                b.st_atim.tv_sec == 111111 && b.st_mtim.tv_sec == 222222,
                "all requested timestamps remain on the held inode after replacement");
    } else {
        check(file_flags(original) == 0x8000 && file_flags(replacement) == 0,
            "BSD flag xattr mutation remains on the held inode after replacement");
    }
    reset_observation();
    close(original);
    close(replacement);
}

static void descriptor_controls(int use_path_fd, int operation)
{
    char name[64], other[80];
    snprintf(name, sizeof(name), "descriptor-%d-%d", use_path_fd, operation);
    snprintf(other, sizeof(other), "%s-new", name);
    int original = make_file(name), replacement = make_file(other);
    int borrowed = use_path_fd ? openat(directory, name, O_PATH | O_CLOEXEC) : dup(original);
    require(borrowed >= 0);
    reset_observation();
    observation.active = 1;
    observation.pin = borrowed;
    observation.replacement_fd = replacement;
    long result;
    if (operation == 0) {
        struct xnu_attrlist list = attributes(CMN_MODTIME | CMN_ACCTIME | CMN_MODE);
        unsigned char buffer[40];
        size_t size = pack_times_mode(buffer, list.commonattr, 777777, 888888, 0640);
        result = sys_fsetattrlist(borrowed, &list, buffer, size, 0);
        struct stat a = file_stat(original), b = file_stat(replacement);
        check(a.st_mtim.tv_sec == 888888 && a.st_atim.tv_sec == 777777 &&
            (a.st_mode & 0777) == 0640 && b.st_mtim.tv_sec == 222222 &&
            b.st_atim.tv_sec == 111111 && (b.st_mode & 0777) == 0600,
            "fsetattrlist pins one object despite borrowed descriptor reuse");
    } else {
        result = sys_fchflags(borrowed, 0x8000);
        check(file_flags(original) == 0x8000 && file_flags(replacement) == 0,
            "fchflags pins the original descriptor before native xattr mutation");
    }
    check(result == 0 && observation.changed && observation.closes == 1,
        "borrowed descriptor replacement does not leak the private duplicate");
    reset_observation();
    close(borrowed);
    close(original);
    close(replacement);
}

static void fallback_and_error_controls(void)
{
    int fd = make_file("fallback");
    int path_fd = openat(directory, "fallback", O_PATH | O_CLOEXEC);
    require(path_fd >= 0);
    struct xnu_attrlist list = attributes(CMN_MODTIME | CMN_ACCTIME | CMN_MODE);
    unsigned char buffer[40];
    size_t size = pack_times_mode(buffer, list.commonattr, 999999, 1234567, 0640);
    for (int missing = 1; missing <= 2; ++missing) {
        reset_observation();
        observation.active = 1;
        observation.missing_chmod2 = missing;
        observation.missing_empty_time = 1;
        check(sys_fsetattrlist(path_fd, &list, buffer, size, 0) == 0,
            "older kernel fallback uses the held non-symlink for mode and times");
        struct stat st = file_stat(fd);
        check(st.st_mtim.tv_sec == 1234567 && st.st_atim.tv_sec == 999999 &&
            (st.st_mode & 0777) == 0640, "held proc-fd fallback applies exact requested values");
    }
    reset_observation();
    require(symlinkat("fallback", directory, "fallback-link") == 0);
    int link = openat(directory, "fallback-link", O_PATH | O_NOFOLLOW | O_CLOEXEC);
    require(link >= 0);
    list = attributes(CMN_ACCTIME | CMN_MODTIME);
    size = pack_times_mode(buffer, list.commonattr, 13579, 24680, 0);
    check(sys_fsetattrlist(link, &list, buffer, size, 1) == 0,
        "descriptor timestamp operation changes the held symbolic link itself");
    struct stat ls = file_stat(link), target = file_stat(fd);
    check(ls.st_atim.tv_sec == 13579 && ls.st_mtim.tv_sec == 24680 &&
        target.st_atim.tv_sec == 999999 && target.st_mtim.tv_sec == 1234567,
        "symbolic-link timestamps never update its target");
    unsigned before = writes;
    list = attributes(CMN_ACCTIME | CMN_MODE);
    size = pack_times_mode(buffer, list.commonattr, 24680, 0, 0777);
    check(sys_fsetattrlist(link, &list, buffer, size, 1) == -45 && writes == before,
        "unsupported symbolic-link mode is rejected before a requested timestamp write");
    observation.active = 1;
    observation.missing_empty_time = 1;
    list = attributes(CMN_ACCTIME);
    size = pack_times_mode(buffer, list.commonattr, 987654, 0, 0);
    check(sys_fsetattrlist(link, &list, buffer, size, 1) == -45 && writes == before,
        "older kernel never falls back through a held symbolic link to its target");
    reset_observation();
    check(sys_fchflags(link, 1) == -45 && sys_fchflags(link, 0) == -45,
        "BSD flags refuse held symbolic links instead of following them");
    int sockets[2];
    require(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    check(sys_fchflags(sockets[0], 1) == -EINVAL, "fchflags socket error matches its documented contract");
    close(sockets[0]); close(sockets[1]);
    require(mkfifoat(directory, "metadata-fifo", 0600) == 0);
    check(sys_fchmodat(directory, "metadata-fifo", 0640, 0) == 0,
        "held O_PATH mode change does not open a FIFO for I/O");
    struct stat fifo;
    require(fstatat(directory, "metadata-fifo", &fifo, 0) == 0);
    check((fifo.st_mode & 0777) == 0640, "FIFO native mode is changed without blocking");
    for (int failure = 0; failure < 6; ++failure) {
        reset_observation();
        observation.active = 1;
        observation.pin = fd;
        observation.fail_resolve = failure == 0;
        observation.fail_pin = failure == 1;
        observation.fail_stat = failure == 2;
        observation.fail_time = failure == 3;
        observation.fail_mode = failure == 4;
        observation.fail_flags = failure == 5;
        unsigned descriptors = descriptor_count();
        long result;
        if (failure == 0 || failure == 2 || failure == 4)
            result = sys_fchmodat(directory, "fallback", 0600, 0);
        else if (failure == 1 || failure == 5)
            result = sys_fchflags(fd, 0x8000);
        else {
            list = attributes(CMN_ACCTIME);
            result = sys_fsetattrlist(fd, &list, buffer, sizeof(struct timespec), 0);
        }
        check(result == (failure < 2 ? -EMFILE : -EIO), "native allocation or mutation error is preserved");
        check(descriptor_count() == descriptors, "native failure releases every owned descriptor");
    }
    reset_observation();
    check(sys_fchflags(fd, 0x8000) == 0 && file_flags(fd) == 0x8000 &&
        sys_fchflags(fd, 0) == 0 && file_flags(fd) == 0 && sys_fchflags(fd, 0) == 0,
        "descriptor flags retain existing set, clear and absent-attribute semantics");
    require(fchmod(fd, 0) == 0);
    check(sys_fchflags(fd, 0x8000) == -EACCES,
        "BSD flag writes preserve native user-xattr permission denial");
    require(fchmod(fd, 0600) == 0);
    close(link); close(path_fd); close(fd);
}

static void long_link_controls(int regression_only)
{
    int target = make_file("long-target");
    char long_target[1024];
    for (int i = 0; i < 300; ++i) memcpy(long_target + i * 2, "./", 2);
    strcpy(long_target + 600, "long-target");
    require(symlinkat(long_target, directory, "long-link") == 0);
    struct stat expected = file_stat(target);
    for (int walk = 0; walk < 2; ++walk) {
        mutation_force_walk(walk);
        struct vchroot_expand_args args;
        require(vchroot_prepare(&args, directory, "long-link", VCHROOT_FOLLOW) == 0);
        int object = vchroot_resolve(&args, VCHROOT_FOLLOW);
        struct stat result;
        check(object >= 0 && fstat(object, &result) == 0 && result.st_dev == expected.st_dev &&
            result.st_ino == expected.st_ino,
            "long symlink target resolves completely rather than naming its truncated prefix");
        if (object >= 0) close(object);
        if (!regression_only)
            check(active_mappings == 0, "long-link resolution releases native scratch before returning its object");
    }
    // Every target fits the 4096-byte resolver capacity, including the end of
    // a 31-link chain. This also exercises the bounded recursive stack usage.
    for (int i = 0; i < 31; ++i) {
        char name[32], next[32];
        snprintf(name, sizeof(name), "long-chain-%d", i);
        if (i == 30) strcpy(next, "long-target");
        else snprintf(next, sizeof(next), "long-chain-%d", i + 1);
        strcpy(long_target + 600, next);
        require(symlinkat(long_target, directory, name) == 0);
    }
    struct vchroot_expand_args args;
    unsigned allocations = mapping_allocations, releases = mapping_releases;
    require(vchroot_prepare(&args, directory, "long-chain-0", VCHROOT_FOLLOW) == 0);
    int object = vchroot_resolve(&args, VCHROOT_FOLLOW);
    struct stat result;
    check(object >= 0 && fstat(object, &result) == 0 && result.st_ino == expected.st_ino,
        "maximum supported compatibility symlink chain keeps complete targets");
    if (object >= 0) close(object);
    if (!regression_only) {
        check(mapping_allocations == allocations + 1 && mapping_releases == releases + 1 &&
            active_mappings == 0, "31 nested long targets share and release one bounded scratch mapping");
        for (int failure = 0; failure < 3; ++failure) {
            fail_mapping = failure == 0;
            fail_long_read = failure == 1;
            full_long_read = failure == 2;
            require(vchroot_prepare(&args, directory, "long-link", VCHROOT_FOLLOW) == 0);
            object = vchroot_resolve(&args, VCHROOT_FOLLOW);
            check(object == (failure == 0 ? -ENOMEM : failure == 1 ? -EIO : -ENAMETOOLONG),
                "long target allocation, read and full-buffer failures are preserved");
            if (object >= 0) close(object);
            check(active_mappings == 0, "failed long target releases its temporary scratch mapping");
            fail_mapping = fail_long_read = full_long_read = 0;
        }
    }
    char oversized[4090];
    for (unsigned i = 0; i < sizeof(oversized) - 2; i += 2) {
        oversized[i] = 'a'; oversized[i + 1] = '/';
    }
    oversized[sizeof(oversized) - 2] = 'a';
    oversized[sizeof(oversized) - 1] = 0;
    require(vchroot_prepare(&args, directory, oversized, VCHROOT_FOLLOW) == 0);
    check(vchroot_expand(&args) == -ENAMETOOLONG,
        "expanded compatibility path overflow reports ENAMETOOLONG");
    close(target);
}

int main(int argc, char** argv)
{
    alarm(20);
    require(argc == 2 || argc == 3);
    fixture = argv[1];
    if (geteuid() == 0) {
        fprintf(stderr, "BLOCKED: native permission controls require an ordinary caller\n");
        return 2;
    }
    directory = open(fixture, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    int root = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
    require(directory >= 0 && root >= 0 && __darling_vchroot(root) == 0);
    close(root);
    int probe = make_file("xattr-probe");
    uint32_t flags = 1;
    require(fsetxattr(probe, FLAGS_XATTR, &flags, sizeof(flags), 0) == 0 &&
        fremovexattr(probe, FLAGS_XATTR) == 0);
    close(probe);
    reset_observation();
    regression_controls();
    if (argc == 2) {
        // Initialize the resolver's retained root before descriptor accounting.
        struct vchroot_expand_args args;
        require(vchroot_prepare(&args, directory, "xattr-probe", VCHROOT_FOLLOW) == 0);
        int object = vchroot_resolve(&args, VCHROOT_FOLLOW);
        require(object >= 0);
        close(object);
        unsigned before = descriptor_count();
        input_controls();
        for (int walk = 0; walk < 2; ++walk)
            for (int operation = 0; operation < 3; ++operation)
                for (int removed = 0; removed < 2; ++removed)
                    replacement_controls(walk, operation, removed);
        for (int path = 0; path < 2; ++path)
            for (int operation = 0; operation < 2; ++operation)
                descriptor_controls(path, operation);
        fallback_and_error_controls();
        check(descriptor_count() == before, "complete mutation controls retain no extra descriptors");
    } else {
        // These pathname races are safe to reproduce in the published code;
        // guarded buffer cases are intentionally reserved for the fixed code.
        for (int operation = 0; operation < 3; ++operation)
            replacement_controls(1, operation, 0);
    }
    long_link_controls(argc == 3);
    mutation_release_root();
    close(directory);
    printf("metadata mutations: %u checks, %u failures%s\n", checks, failures,
        argc == 3 ? " (safe regression subset)" : "");
    return failures ? 1 : 0;
}
