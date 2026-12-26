/* Actual resolver/metadata adapters, with real native descriptors and xattrs.
 * Only the between-call schedule, credential observation and raw syscall
 * boundary are controlled. See README.md for the qualification limits. */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include "guest-stat.h"

int fixture_set_root(int);
void fixture_force_walk(int);
void fixture_release_root(void);
int fixture_legacy_expand(struct vchroot_expand_args*);
int fixture_owned_resolve(struct vchroot_expand_args*, unsigned int);
int fixture_owned_detail(struct vchroot_expand_args*, unsigned int, int*);
int fixture_has_owned(void);
int fixture_convert_owner(uint32_t, uint32_t, int, uint32_t*, uint32_t*);

static unsigned int checks, failures;
static char prefix[4096], outside[4096], victim[4096], retired[4096];
static int root_fd, outside_fd, original_fd, last_bound_fd = -1;
static int descriptor_query_fd = -1, descriptor_held_fd = -1;
static int replace_before_pin;
static int close_calls, xattr_calls, metadata_error, reuse_on_close, reuse_fd = -1;
static int path_fd_xattr_errors, held_xattr_reads;
static int birth_error, birth_missing;
static int action_stage, unlink_action, action_count;
static void* thread_wd;
static const uint32_t first_flags = 0x8000, second_flags = 2;
static const char first_bytes[] = "retained native object\n";
static const char second_bytes[] = "replacement\n";
static const char* const api_names[] = {"stat", "stat64", "lstat", "lstat64", "fstatat", "fstatat64"};

static void require(int condition, const char* what)
{
    if (!condition) {
        fprintf(stderr, "FAIL setup: %s: %s\n", what, strerror(errno));
        exit(2);
    }
}

static void check(int condition, const char* name)
{
    ++checks;
    printf("%s %s\n", condition ? "PASS" : "FAIL", name);
    if (!condition)
        ++failures;
}

// These fixtures use ordinary files and pipes and never register /dev/bpf.
volatile int bpf_device_fd_count;
int bpf_device_stat(int fd, unsigned int* mode, int* rdev)
{
    (void)fd; (void)mode; (void)rdev;
    return 0;
}

static void named_check(int condition, const char* group, int walk, int api, const char* detail)
{
    char name[240];
    snprintf(name, sizeof(name), "%s/%s/%s: %s", group, walk ? "walk" : "fast", api_names[api], detail);
    check(condition, name);
}

static void path_join(char* output, size_t size, const char* directory, const char* name)
{
    int count = snprintf(output, size, "%s/%s", directory, name);
    require(count > 0 && (size_t)count < size, "bounded fixture path");
}

static int make_file(const char* path, const char* data, uint32_t flags)
{
    int fd = open(path, O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600);
    require(fd >= 0, "create private file");
    require(write(fd, data, strlen(data)) == (ssize_t)strlen(data), "write fixed file bytes");
    if (fsetxattr(fd, "user.darling.bsdflags", &flags, sizeof(flags), 0) != 0) {
        fprintf(stderr, "BLOCKED: fixture filesystem cannot store user BSD flags: %s\n", strerror(errno));
        exit(2);
    }
    return fd;
}

static void schedule_action(void)
{
    ++action_count;
    action_stage = 0;
    require((unlink_action ? unlink(victim) : rename(victim, retired)) == 0,
            "replace only the selected fixture name");
    int fd = make_file(victim, second_bytes, second_flags);
    close(fd);
}

int observed_expand(struct vchroot_expand_args* args)
{
    int result = fixture_legacy_expand(args);
    if (result == 0 && action_stage == 1)
        schedule_action();
    return result;
}

int observed_resolve(struct vchroot_expand_args* args, unsigned int flags)
{
    int result = fixture_owned_resolve(args, flags);
    if (result >= 0) {
        last_bound_fd = result;
        if (action_stage == 1)
            schedule_action();
    }
    return result;
}

/* This is the production raw-syscall ABI. Calls reach the real native kernel;
 * the fixture can schedule replacement and simulate missing birth metadata or EIO.
 * Resolver TEST mode issues its own unmodified native syscalls. */
long linux_syscall(long a1, long a2, long a3, long a4, long a5, long a6, int number)
{
    int metadata = number == SYS_fstat || number == SYS_newfstatat || number == SYS_lstat;
    int attribute = number == SYS_getxattr || number == SYS_lgetxattr || number == SYS_fgetxattr;
    int pin = descriptor_query_fd >= 0 && number == SYS_openat && a3 == (O_PATH | O_CLOEXEC);
    if (pin && replace_before_pin)
        require(dup2(root_fd, descriptor_query_fd) == descriptor_query_fd, "reuse descriptor before pin");
    int duplicate = descriptor_query_fd >= 0 && number == SYS_fcntl && a2 == F_DUPFD_CLOEXEC &&
                    (a1 == descriptor_query_fd || a1 == descriptor_held_fd);
    if (number == SYS_statx) {
        int selected = descriptor_query_fd >= 0 ? descriptor_held_fd : last_bound_fd;
        require(a1 == selected && a2 && !*(const char*)a2 && a3 == AT_EMPTY_PATH &&
                a4 == STATX_BTIME, "birth time uses the selected descriptor");
        if (birth_error)
            return -ENOSYS;
        if (birth_missing) {
            struct statx* st = (struct statx*)a5;
            memset(st, 0xa5, sizeof(*st));
            st->stx_mask = 0;
            return 0;
        }
    } else if (!metadata && !attribute && !pin && !duplicate && number != SYS_close) {
        fprintf(stderr, "FAIL: unexpected adapter syscall %d\n", number);
        ++failures;
        return -ENOSYS;
    }
    if (metadata && metadata_error)
        return -metadata_error;
    if (attribute)
        ++xattr_calls;
    long result = syscall(number, a1, a2, a3, a4, a5, a6);
    if (result < 0)
        result = -errno;
    if ((pin || duplicate) && result >= 0)
        descriptor_held_fd = result;
    if (number == SYS_fgetxattr && a1 == last_bound_fd && result == -EBADF)
        ++path_fd_xattr_errors;
    if (number == SYS_getxattr && last_bound_fd >= 0) {
        char held[64];
        snprintf(held, sizeof(held), "/proc/self/fd/%d", last_bound_fd);
        if (strcmp((const char*)a1, held) == 0)
            ++held_xattr_reads;
    }
    if (metadata && result == 0 && action_stage == 2)
        schedule_action();
    if (number == SYS_close && a1 == last_bound_fd) {
        ++close_calls;
        if (reuse_on_close && result == 0) {
            require(dup2(original_fd, last_bound_fd) == last_bound_fd, "reuse released descriptor number");
            reuse_fd = last_bound_fd;
        }
    }
    return result;
}

int __simple_sprintf(char* output, const char* format, ...)
{
    va_list args;
    va_start(args, format);
    int result = vsprintf(output, format, args);
    va_end(args);
    return result;
}

int __simple_snprintf(char* output, size_t size, const char* format, ...)
{
    va_list args;
    va_start(args, format);
    int result = vsnprintf(output, size, format, args);
    va_end(args);
    return result;
}

void* _pthread_getspecific_direct(unsigned long key) { (void)key; return thread_wd; }
void _pthread_setspecific_direct(unsigned long key, void* value) { (void)key; thread_wd = value; }
static unsigned pair_reads, scalar_reads;
static int32_t real_uid = 501, real_gid = 20;
long sys_getuid(void) { ++scalar_reads; return 501; }
long sys_getgid(void) { ++scalar_reads; return 20; }
void __getrealuidgid(int32_t* uid, int32_t* gid)
{
    ++pair_reads;
    *uid = real_uid;
    *gid = real_gid;
}

static void set_thread_directory(int fd)
{
    thread_wd = (void*)(intptr_t)(fd - LINUX_AT_FDCWD);
}

static long query(int api, int dirfd, const char* path, int flags, struct vch_guest_stat* output)
{
    struct vch_guest_stat64 wide;
    _Static_assert(sizeof(wide) == sizeof(*output), "fixture conversion storage sizes");
    memcpy(&wide, output, sizeof(wide));
    long result;
    switch (api) {
    case 0: return sys_stat(path, output);
    case 1: result = sys_stat64(path, &wide); break;
    case 2: return sys_lstat(path, output);
    case 3: result = sys_lstat64(path, &wide); break;
    case 4: return sys_fstatat(dirfd, path, output, flags);
    default: result = sys_fstatat64(dirfd, path, &wide, flags); break;
    }
    memcpy(output, &wide, sizeof(wide));
    return result;
}

static int same_metadata(const struct vch_guest_stat* guest, const struct stat* native)
{
    return guest->st_dev == native->st_dev && guest->st_ino == native->st_ino &&
        guest->st_mode == native->st_mode && guest->st_size == native->st_size &&
        guest->st_nlink == native->st_nlink &&
#ifdef OWNER_CONTROL
        guest->st_uid == native->st_uid &&
        guest->st_gid == native->st_gid;
#else
        guest->st_uid == (native->st_uid && native->st_uid == getuid() ? (uint32_t)real_uid : native->st_uid) &&
        guest->st_gid == (native->st_gid && native->st_gid == getgid() ? (uint32_t)real_gid : native->st_gid);
#endif
}

static void metadata_contracts(int walk)
{
    fixture_force_walk(walk);
    char target[4096], link_path[4096];
    path_join(target, sizeof(target), prefix, "target");
    path_join(link_path, sizeof(link_path), prefix, "absolute");
    struct stat native, link_info, outside_info;
    require(stat(target, &native) == 0 && lstat(link_path, &link_info) == 0 &&
            fstatat(outside_fd, "target", &outside_info, 0) == 0, "native expected metadata");
    struct statx birth = {0};
    require(statx(root_fd, "target", 0, STATX_BTIME, &birth) == 0 || errno == ENOSYS,
            "native birth-time reference");
    for (int api = 0; api < 6; ++api) {
        struct vch_guest_stat out;
        memset(&out, 0xa5, sizeof(out));
        set_thread_directory(root_fd);
        pair_reads = scalar_reads = 0;
        long result = query(api, root_fd, "/target", 0, &out);
        named_check(result == 0 && same_metadata(&out, &native) && out.st_flags == first_flags,
                    "contract", walk, api, "regular metadata, flags and existing guest owner conversion");
#ifndef OWNER_CONTROL
        named_check(result == 0 && pair_reads == 1 && scalar_reads == 0,
                    "contract", walk, api, "legacy prefix reads one guest ID pair");
#else
        named_check(result == 0 && pair_reads == 0 && scalar_reads == 0,
                    "contract", walk, api, "native owner projection never consults caller credentials");
#endif
        if (api & 1) {
            // Darwin stat(2) specifies birth time only for 64-bit inodes,
            // with zero seconds and nanoseconds when it is unavailable.
            int available = (birth.stx_mask & STATX_BTIME) != 0;
            named_check(result == 0 &&
                        out.st_birthtimespec.tv_sec == (available ? birth.stx_btime.tv_sec : 0) &&
                        out.st_birthtimespec.tv_nsec == (available ? birth.stx_btime.tv_nsec : 0),
                        "birth", walk, api, "matches native creation time");
            for (int fail = 0; fail < 2; ++fail) {
                memset(&out, 0xa5, sizeof(out));
                birth_missing = !fail;
                birth_error = fail;
                result = query(api, root_fd, "/target", 0, &out);
                birth_missing = birth_error = 0;
                named_check(result == 0 && same_metadata(&out, &native) &&
                            out.st_birthtimespec.tv_sec == 0 && out.st_birthtimespec.tv_nsec == 0,
                            "birth", walk, api, fail ? "statx unavailable" : "birth bit absent");
            }
        }
        real_uid = -2;
        real_gid = INT32_MIN;
        result = query(api, root_fd, "/target", 0, &out);
        named_check(result == 0 && same_metadata(&out, &native),
                    "contract", walk, api, "owner projection matches the selected profile after caller change");
        real_uid = 501;
        real_gid = 20;
        memset(&out, 0, sizeof(out));
        result = query(api, root_fd, "/absolute", 0, &out);
        const struct stat* expected = (api == 2 || api == 3) ? &link_info : &native;
        named_check(result == 0 && same_metadata(&out, expected) &&
                    out.st_flags == ((api == 2 || api == 3) ? 0 : first_flags),
                    "contract", walk, api, "absolute guest symlink and final-link policy");
        result = query(api, root_fd, "/MiXeD/../target", 0, &out);
        named_check(result == 0 && same_metadata(&out, &native),
                    "contract", walk, api, "walk parent component retains guest root");
        result = query(api, root_fd, "/mixed/ItEm", 0, &out);
        named_check(result == 0 && same_metadata(&out, &native),
                    "contract", walk, api, "case-insensitive directory and final component");
        result = query(api, root_fd, "/dirlink/Item", 0, &out);
        named_check(result == 0 && same_metadata(&out, &native),
                    "contract", walk, api, "relative directory symlink keeps ancestor traversal");
        struct stat relative_link, dangling_link;
        require(fstatat(root_fd, "relative", &relative_link, AT_SYMLINK_NOFOLLOW) == 0 &&
                fstatat(root_fd, "dangling", &dangling_link, AT_SYMLINK_NOFOLLOW) == 0,
                "native relative and dangling link metadata");
        result = query(api, root_fd, "/relative", 0, &out);
        expected = (api == 2 || api == 3) ? &relative_link : &native;
        named_check(result == 0 && same_metadata(&out, expected),
                    "contract", walk, api, "relative final symlink keeps follow policy");
        result = query(api, root_fd, "/dangling", 0, &out);
        named_check((api == 2 || api == 3) ? result == 0 && same_metadata(&out, &dangling_link) :
                    result == -errno_linux_to_bsd(ENOENT),
                    "contract", walk, api, "dangling final symlink distinguishes stat from lstat");
        result = query(api, root_fd, "target", 0, &out);
        named_check(result == 0 && same_metadata(&out, &native),
                    "contract", walk, api, "relative directory or per-thread cwd");
        set_thread_directory(LINUX_AT_FDCWD);
        result = query(api, BSD_AT_FDCWD, "target", 0, &out);
        named_check(result == 0 && same_metadata(&out, &outside_info),
                    "contract", walk, api, "native cwd outside prefix");
        char exported[4096];
        int length = snprintf(exported, sizeof(exported), "/Volumes/SystemRoot%s/target", outside);
        require(length > 0 && (size_t)length < sizeof(exported), "host-export path capacity");
        result = query(api, -77, exported, 0, &out);
        named_check(result == 0 && same_metadata(&out, &outside_info),
                    "contract", walk, api, "explicit host export ignores absolute-path dirfd");
        set_thread_directory(root_fd);
        result = query(api, root_fd, "/.nofollow/native-link", 0, &out);
        struct stat native_link;
        require(fstatat(root_fd, "native-link", &native_link, AT_SYMLINK_NOFOLLOW) == 0,
                "native nofollow-link metadata");
        expected = (api == 2 || api == 3) ? &native_link : &outside_info;
        named_check(result == 0 && same_metadata(&out, expected),
                    "compatibility", walk, api, "existing nofollow-prefix expansion versus native final follow");
        memset(&out, 0x5a, sizeof(out));
        struct vch_guest_stat untouched = out;
        result = query(api, root_fd, "/absent", 0, &out);
        named_check(result == -errno_linux_to_bsd(ENOENT) && !memcmp(&out, &untouched, sizeof(out)),
                    "error", walk, api, "missing object leaves output unchanged");
        named_check(query(api, root_fd, "", 0, &out) == -errno_linux_to_bsd(ENOENT) &&
                    query(api, root_fd, NULL, 0, &out) == -errno_linux_to_bsd(EFAULT),
                    "error", walk, api, "empty and null paths preserve errors");
        named_check(query(api, root_fd, "/target/child", 0, &out) == -errno_linux_to_bsd(ENOTDIR) &&
                    query(api, root_fd, "/loop-a", 0, &out) ==
                        ((api == 2 || api == 3) ? 0 : -errno_linux_to_bsd(ELOOP)),
                    "error", walk, api, "non-directory ancestor and looping final link");
    }
}

static void flag_and_descriptor_contracts(int walk)
{
    fixture_force_walk(walk);
    struct vch_guest_stat out;
    const int invalid_flags[] = {0x100000, BSD_AT_REMOVEDIR, BSD_AT_SYMLINK_FOLLOW};
    for (int api = 4; api < 6; ++api) {
        for (size_t i = 0; i < sizeof(invalid_flags) / sizeof(invalid_flags[0]); ++i) {
            int flag = invalid_flags[i];
            named_check(query(api, root_fd, "/absent", flag, &out) == -errno_linux_to_bsd(EINVAL) &&
                        query(api, -77, "target", flag, &out) == -errno_linux_to_bsd(EBADF) &&
                        query(api, root_fd, "/loop-a", flag, &out) == -errno_linux_to_bsd(ELOOP),
                        "flags", walk, api, "expansion errors precede invalid flags; absent lookup follows");
        }
        named_check(query(api, root_fd, "", BSD_AT_FDONLY, &out) == -errno_linux_to_bsd(ENOENT) &&
                    query(api, root_fd, "/absolute", BSD_AT_SYMLINK_NOFOLLOW_ANY, &out) == 0 &&
                    S_ISLNK(out.st_mode), "flags", walk, api, "existing FDONLY and NOFOLLOW_ANY limitations retained");
        named_check(query(api, original_fd, "target", 0, &out) == -errno_linux_to_bsd(ENOTDIR) &&
                    query(api, -77, "target", 0, &out) == -errno_linux_to_bsd(EBADF) &&
                    query(api, -77, "/target", 0, &out) == 0,
                    "descriptor", walk, api, "relative descriptor validation and absolute override");
        int path_directory = open(prefix, O_PATH | O_DIRECTORY | O_CLOEXEC);
        require(path_directory >= 0, "open O_PATH directory for relative metadata");
        struct stat native;
        require(fstatat(root_fd, "target", &native, 0) == 0, "native relative expected object");
        named_check(query(api, path_directory, "target", 0, &out) == 0 && same_metadata(&out, &native),
                    "descriptor", walk, api, "O_PATH directory is accepted without a read-open");
        close(path_directory);
        int pipes[2];
        require(pipe2(pipes, O_CLOEXEC) == 0, "native pipe for proc-magic metadata");
        char path[128];
        snprintf(path, sizeof(path), "/Volumes/SystemRoot/proc/self/fd/%d", pipes[0]);
        named_check(query(api, root_fd, path, 0, &out) == 0 && S_ISFIFO(out.st_mode) && out.st_flags == 0,
                    "proc", walk, api, "native pipe magic-link object without a read-open");
        named_check(query(api, root_fd, path, BSD_AT_SYMLINK_NOFOLLOW, &out) == 0 && S_ISLNK(out.st_mode),
                    "proc", walk, api, "native pipe magic-link final nofollow");
        close(pipes[0]);
        close(pipes[1]);
    }
}

static void prepare_victim(void)
{
    (void)unlink(victim);
    (void)unlink(retired);
    if (original_fd >= 0)
        close(original_fd);
    original_fd = make_file(victim, first_bytes, first_flags);
    last_bound_fd = -1;
    close_calls = xattr_calls = action_count = 0;
    path_fd_xattr_errors = held_xattr_reads = 0;
}

static void replacement_controls(int walk)
{
    fixture_force_walk(walk);
    for (int api = 0; api < 6; ++api) {
        for (int stage = 1; stage <= 2; ++stage) {
            for (int remove = 0; remove <= 1; ++remove) {
                prepare_victim();
                struct stat before;
                require(fstat(original_fd, &before) == 0, "capture original object");
                action_stage = stage;
                unlink_action = remove;
                struct vch_guest_stat out;
                long result = query(api, root_fd, "/victim", 0, &out);
                named_check(result == 0 && out.st_dev == before.st_dev && out.st_ino == before.st_ino &&
                            out.st_size == before.st_size && out.st_flags == first_flags && action_count == 1,
                            stage == 1 ? "replacement after binding" : "replacement after native stat",
                            walk, api, remove ? "unlinked original and replacement stay distinct" :
                                               "renamed original and replacement stay distinct");
                named_check(last_bound_fd >= 0 && close_calls == 1 &&
                            path_fd_xattr_errors == 1 && held_xattr_reads == 1 &&
                            fcntl(last_bound_fd, F_GETFD) == -1 && errno == EBADF,
                            "ownership", walk, api, "held O_PATH xattr read followed by one descriptor release");
            }
        }
    }
}

static void failure_and_reuse_controls(int walk)
{
    fixture_force_walk(walk);
    for (int api = 0; api < 6; ++api) {
        prepare_victim();
        metadata_error = EIO;
        struct vch_guest_stat out;
        memset(&out, 0xa5, sizeof(out));
        struct vch_guest_stat untouched = out;
        long result = query(api, root_fd, "/victim", 0, &out);
        metadata_error = 0;
        named_check(result == -errno_linux_to_bsd(EIO) && !memcmp(&out, &untouched, sizeof(out)) &&
                    xattr_calls == 0 && last_bound_fd >= 0 && close_calls == 1 &&
                    fcntl(last_bound_fd, F_GETFD) == -1 && errno == EBADF,
                    "failure", walk, api, "metadata error closes once, preserves output and skips BSD flags");
        prepare_victim();
        reuse_on_close = 1;
        reuse_fd = -1;
        result = query(api, root_fd, "/victim", 0, &out);
        reuse_on_close = 0;
        struct stat after;
        named_check(result == 0 && reuse_fd >= 0 && close_calls == 1 && fstat(reuse_fd, &after) == 0 &&
                    after.st_ino == out.st_ino,
                    "reuse", walk, api, "descriptor reused at release survives later return cleanup");
        if (reuse_fd >= 0)
            close(reuse_fd);
    }
}

static void owned_api_controls(int walk)
{
    if (!fixture_has_owned()) {
        check(0, "owned descriptor API is absent from the requested baseline");
        return;
    }
    fixture_force_walk(walk);
    struct vchroot_expand_args args = {.flags = VCHROOT_FOLLOW, .dfd = root_fd};
    strcpy(args.path, "/target");
    int used = 0;
    int fd = fixture_owned_detail(&args, VCHROOT_FOLLOW, &used);
    if (!walk && !used) {
        if (fd >= 0)
            close(fd);
        fprintf(stderr, "BLOCKED: admitted openat2 fast path is unavailable in this native fixture\n");
        exit(2);
    }
    check(fd >= 0 && used == !walk, walk ? "owned API uses complete compatibility walk" :
                                        "owned API transfers admitted native fast-path descriptor");
    if (fd >= 0) {
        char byte;
        check((fcntl(fd, F_GETFD) & FD_CLOEXEC) && (fcntl(fd, F_GETFL) & O_PATH),
              "owned API returns O_PATH and close-on-exec without a read grant");
        check(read(fd, &byte, 1) == -1 && errno == EBADF,
              "owned O_PATH reference cannot read file data");
        close(fd);
    }
    strcpy(args.path, "/absolute");
    args.flags = 0;
    fd = fixture_owned_resolve(&args, 0);
    struct stat st;
    check(fd >= 0 && fstat(fd, &st) == 0 && S_ISLNK(st.st_mode), "owned API pins final symlink itself");
    if (fd >= 0)
        close(fd);
    strcpy(args.path, "/target");
    check(fixture_owned_resolve(&args, 2) == -EINVAL, "owned API rejects unknown final policy bits");
}

static void exhausted_descriptors(int walk)
{
    fixture_force_walk(walk);
    pid_t child = fork();
    require(child >= 0, "fork bounded descriptor exhaustion control");
    if (child == 0) {
        alarm(3);
        struct rlimit limit = {.rlim_cur = 64, .rlim_max = 64};
        if (setrlimit(RLIMIT_NOFILE, &limit) != 0)
            _exit(2);
        while (dup(root_fd) >= 0) {}
        if (errno != EMFILE)
            _exit(3);
        struct vch_guest_stat out;
        memset(&out, 0x7b, sizeof(out));
        struct vch_guest_stat untouched = out;
        long result = query(4, root_fd, "/target", 0, &out);
        _exit(result == -errno_linux_to_bsd(EMFILE) && !memcmp(&out, &untouched, sizeof(out)) ? 0 : 1);
    }
    int status;
    require(waitpid(child, &status, 0) == child, "reap descriptor exhaustion control");
    check(WIFEXITED(status) && WEXITSTATUS(status) == 0, walk ?
          "walk descriptor exhaustion is explicit without pathname metadata fallback" :
          "fast descriptor exhaustion is explicit without pathname metadata fallback");
}

static void descriptor_zero(int walk)
{
    fixture_force_walk(walk);
    pid_t child = fork();
    require(child >= 0, "fork bounded descriptor-zero control");
    if (child == 0) {
        alarm(3);
        close(STDIN_FILENO);
        last_bound_fd = -1;
        close_calls = 0;
        struct vch_guest_stat out;
        long result = query(4, root_fd, "/target", 0, &out);
        _exit(result == 0 && last_bound_fd == 0 && close_calls == 1 &&
              fcntl(0, F_GETFD) == -1 && errno == EBADF ? 0 : 1);
    }
    int status;
    require(waitpid(child, &status, 0) == child, "reap descriptor-zero control");
    check(WIFEXITED(status) && WEXITSTATUS(status) == 0,
          walk ? "walk owns and releases descriptor zero" : "fast path owns and releases descriptor zero");
}

static int descriptor_count(void)
{
    DIR* directory = opendir("/proc/self/fd");
    require(directory != NULL, "count real descriptor ownership");
    int count = 0;
    struct dirent* entry;
    while ((entry = readdir(directory)))
        if (entry->d_name[0] != '.')
            ++count;
    closedir(directory);
    return count;
}

#ifdef OWNER_CONTROL
static int owner_case;
int dserver_rpc_legacy_held_owner(int fd, uint32_t* bound, uint32_t* uid, uint32_t* gid, uint32_t* permissions)
{
    if (descriptor_query_fd >= 0) {
        struct stat retained, borrowed;
        require(fd != descriptor_query_fd && fd == descriptor_held_fd && (fcntl(fd, F_GETFL) & O_PATH) &&
                (fcntl(fd, F_GETFD) & FD_CLOEXEC) != 0 &&
                fstat(fd, &retained) == 0 && fstat(descriptor_query_fd, &borrowed) == 0 &&
                retained.st_dev == borrowed.st_dev && retained.st_ino == borrowed.st_ino,
                "owner query holds a private descriptor for the same object");
    } else {
        require(fd == last_bound_fd && fcntl(fd, F_GETFD) >= 0, "owner query uses live resolved descriptor");
    }
    *bound = owner_case == 1 || owner_case == 4;
    *permissions = owner_case == 4 ? 010000 : (owner_case ? 04755 : 0);
    *uid = owner_case ? 1234 : 0;
    *gid = owner_case ? 5678 : 0;
    return owner_case == 2 ? -EACCES : 0;
}
#endif

static long descriptor_query(int wide, int fd, struct vch_guest_stat* output)
{
    descriptor_query_fd = descriptor_held_fd = fd;
    long result;
    if (wide) {
        struct vch_guest_stat64 wide_output;
        memcpy(&wide_output, output, sizeof(wide_output));
        result = sys_fstat64(fd, &wide_output);
        memcpy(output, &wide_output, sizeof(wide_output));
    } else {
        result = sys_fstat(fd, output);
    }
    descriptor_query_fd = descriptor_held_fd = -1;
    return result;
}

static void descriptor_owner_contracts(void)
{
    struct stat native;
    require(fstat(original_fd, &native) == 0, "read ordinary backing descriptor");
    for (int wide = 0; wide != 2; ++wide) {
        struct vch_guest_stat out = {0};
        int count = descriptor_count();
        struct flock lock = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
        require(fcntl(original_fd, F_SETLK, &lock) == 0, "lock descriptor before stat");
        check(descriptor_query(wide, original_fd, &out) == 0 &&
              same_metadata(&out, &native) && out.st_flags == first_flags,
              "descriptor stat preserves ordinary owner conversion and flags");
        pid_t parent = getpid(), probe = fork();
        require(probe >= 0, "start independent lock observer");
        if (!probe)
            _exit(fcntl(original_fd, F_GETLK, &lock) == 0 && lock.l_type == F_WRLCK &&
                  lock.l_pid == parent ? 0 : 1);
        int status;
        check(waitpid(probe, &status, 0) == probe && status == 0,
              "descriptor stat preserves process-owned record locks");
        lock.l_type = F_UNLCK;
        require(fcntl(original_fd, F_SETLK, &lock) == 0, "release descriptor lock");
#ifdef OWNER_CONTROL
        owner_case = 1;
        check(descriptor_query(wide, root_fd, &out) == 0 && S_ISDIR(out.st_mode) &&
              (out.st_mode & 07777) == 04755 && out.st_uid == 1234 && out.st_gid == 5678,
              "descriptor stat preserves directory type and projects declared metadata");
        int link = openat(root_fd, "relative", O_PATH | O_NOFOLLOW | O_CLOEXEC);
        struct stat link_info;
        require(link >= 0 && fstat(link, &link_info) == 0, "hold symbolic link itself");
        check(descriptor_query(wide, link, &out) == 0 && S_ISLNK(out.st_mode) &&
              out.st_ino == link_info.st_ino && out.st_uid == 1234 && out.st_gid == 5678,
              "descriptor stat uses the held link without following its target");
        close(link);
        check(descriptor_query(wide, link, &out) == -EBADF && S_ISLNK(out.st_mode),
              "closed descriptor fails before ownership lookup");
        check(descriptor_query(wide, original_fd, &out) == 0 &&
              out.st_uid == 1234 && out.st_gid == 5678 && out.st_ino == native.st_ino &&
              out.st_mode == ((native.st_mode & ~07777u) | 04755),
              "descriptor stat consumes the held object's guest ownership");
        for (owner_case = 2; owner_case <= 4; ++owner_case) {
            out.st_uid = 88;
            out.st_gid = 99;
            check(descriptor_query(wide, original_fd, &out) < 0 && out.st_uid == 88 && out.st_gid == 99,
                  "descriptor stat preserves output on refusal or a malformed owner");
        }
        int temporary = dup(original_fd);
        require(temporary >= 0, "open disposable file descriptor");
        owner_case = 1;
        replace_before_pin = 1;
        check(descriptor_query(wide, temporary, &out) == -EBADF && out.st_uid == 88 && out.st_gid == 99,
              "descriptor replacement before capture preserves output");
        replace_before_pin = 0;
        close(temporary);
        int pipes[2];
        require(pipe(pipes) == 0, "create ordinary pipe");
        struct rlimit saved_limit;
        require(getrlimit(RLIMIT_NOFILE, &saved_limit) == 0, "read descriptor limit");
        struct rlimit full = {0, saved_limit.rlim_max};
        require(setrlimit(RLIMIT_NOFILE, &full) == 0, "prevent temporary descriptor allocation");
        long pipe_result = descriptor_query(wide, pipes[0], &out);
        require(setrlimit(RLIMIT_NOFILE, &saved_limit) == 0, "restore descriptor limit");
        check(pipe_result == 0 && S_ISFIFO(out.st_mode),
              "pipe descriptor stat succeeds with no spare descriptors");
        close(pipes[0]);
        close(pipes[1]);
        owner_case = 0;
#endif
        check(descriptor_count() == count, "descriptor stat releases any private path handle");
    }
}

int main(int argc, char** argv)
{
    require(argc == 2, "private fixture directory argument");
    alarm(15);
    for (int wide = 0; wide != 2; ++wide) {
        uint32_t uid, gid;
        require(fixture_convert_owner(0, 0, wide, &uid, &gid) == 0,
                "convert native root-owned metadata");
        check(uid == 0 && gid == 0, wide ? "stat64 keeps native root ownership" :
              "stat keeps native root ownership");
        require(fixture_convert_owner(1000, 1000, wide, &uid, &gid) == 0,
                "convert ordinary native metadata");
#ifndef OWNER_CONTROL
        uint32_t other_uid = getuid() == 60010 ? 60011 : 60010;
        uint32_t other_gid = getgid() == 60020 ? 60021 : 60020;
        require(fixture_convert_owner(getuid(), getgid(), wide, &uid, &gid) == 0,
                "convert launcher backing IDs");
        check(uid == (getuid() ? 501u : 0u) && gid == (getgid() ? 20u : 0u),
              "legacy prefix maps only the ordinary launcher");
        require(fixture_convert_owner(other_uid, other_gid, wide, &uid, &gid) == 0,
                "convert private home");
        check(uid == other_uid && gid == other_gid, "foreign native home owner survives conversion");
        require(fixture_convert_owner(0, other_gid, wide, &uid, &gid) == 0, "convert mixed legacy owner");
        check(uid == 0 && gid == other_gid, "legacy owner maps independently");
        require(fixture_convert_owner(other_uid, 0, wide, &uid, &gid) == 0, "convert mixed legacy group");
        check(uid == other_uid && gid == 0, "legacy group maps independently");
#else
        check(uid == 1000 && gid == 1000, wide ? "stat64 reports native file ownership" :
              "stat reports native file ownership");
        real_uid = -2;
        real_gid = INT32_MIN;
        require(fixture_convert_owner(1000, 1000, wide, &uid, &gid) == 0,
                "convert the same object under different guest caller IDs");
        check(uid == 1000 && gid == 1000, "caller changes do not change native ownership");
        require(fixture_convert_owner(UINT32_C(0xfffffffe), UINT32_C(0x80000000),
                wide, &uid, &gid) == 0, "convert high unsigned native ownership");
        check(uid == UINT32_C(0xfffffffe) && gid == UINT32_C(0x80000000),
              "native owner conversion preserves unsigned IDs");
        require(fixture_convert_owner(0, 42, wide, &uid, &gid) == 0, "convert mixed native owner");
        check(uid == 0 && gid == 42, "owner and group map independently");
        require(fixture_convert_owner(42, 0, wide, &uid, &gid) == 0, "convert mixed native group");
        check(uid == 42 && gid == 0, "group translation does not change owner");
#endif
        real_uid = 501;
        real_gid = 20;
    }
    path_join(prefix, sizeof(prefix), argv[1], "prefix");
    path_join(outside, sizeof(outside), argv[1], "outside");
    require(mkdir(prefix, 0700) == 0 && mkdir(outside, 0700) == 0, "create private prefix and host-export trees");
    root_fd = open(prefix, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    outside_fd = open(outside, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    require(root_fd >= 0 && outside_fd >= 0, "open private roots");
    require(fixture_set_root(root_fd) == 0, "set actual resolver prefix");
    require(chdir(outside) == 0, "separate native cwd from per-thread cwd");
    char path[4096], external[4096];
    path_join(path, sizeof(path), prefix, "target");
    original_fd = make_file(path, first_bytes, first_flags);
    path_join(external, sizeof(external), outside, "target");
    int external_fd = make_file(external, second_bytes, second_flags);
    close(external_fd);
    require(mkdirat(root_fd, "MiXeD", 0700) == 0 &&
            linkat(root_fd, "target", root_fd, "MiXeD/Item", 0) == 0 &&
            symlinkat("/target", root_fd, "absolute") == 0 &&
            symlinkat("target", root_fd, "relative") == 0 &&
            symlinkat("MiXeD", root_fd, "dirlink") == 0 &&
            symlinkat("absent", root_fd, "dangling") == 0 &&
            symlinkat(external, root_fd, "native-link") == 0 &&
            symlinkat("loop-b", root_fd, "loop-a") == 0 &&
            symlinkat("loop-a", root_fd, "loop-b") == 0 &&
            mkdirat(root_fd, "Volumes", 0700) == 0 &&
            mkdirat(root_fd, "Volumes/SystemRoot", 0700) == 0, "prepare fixed names and aliases");
    path_join(victim, sizeof(victim), prefix, "victim");
    path_join(retired, sizeof(retired), prefix, "retired");
    struct vchroot_expand_args warm = {.flags = VCHROOT_FOLLOW, .dfd = root_fd};
    strcpy(warm.path, "/target");
    require(fixture_legacy_expand(&warm) == 0, "warm existing process-owned root cache");
    int descriptors_before = descriptor_count();
    descriptor_owner_contracts();
#ifdef OWNER_CONTROL
    for (int api = 0; api < 6; ++api) {
        struct vch_guest_stat out = {0};
        owner_case = 1;
        check(!query(api, root_fd, "/target", 0, &out) && out.st_uid == 1234 && out.st_gid == 5678 &&
              S_ISREG(out.st_mode) && (out.st_mode & 07777) == 04755,
              "held ownership overrides native conversion");
        for (owner_case = 2; owner_case <= 4; ++owner_case) {
            out.st_uid = 88; out.st_gid = 99;
            check(query(api, root_fd, "/target", 0, &out) < 0 && out.st_uid == 88 && out.st_gid == 99,
                  "refusal and mixed native replies preserve guest output");
        }
    }
    owner_case = 0;
#endif
    for (int walk = 0; walk <= 1; ++walk) {
        owned_api_controls(walk);
        metadata_contracts(walk);
        flag_and_descriptor_contracts(walk);
        replacement_controls(walk);
        failure_and_reuse_controls(walk);
        exhausted_descriptors(walk);
        descriptor_zero(walk);
    }
    check(descriptor_count() == descriptors_before, "metadata controls retain no extra native descriptors");
    fixture_release_root();
    close(original_fd);
    close(root_fd);
    close(outside_fd);
    printf("RESULT %u checks, %u failures\n", checks, failures);
    return failures ? 1 : 0;
}
