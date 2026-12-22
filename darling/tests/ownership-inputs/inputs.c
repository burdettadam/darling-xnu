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

#include <darlingserver/rpc.h>
#include <darlingserver/rpc-supplement.h>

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
static uint32_t credential_ids[6] = {0, 501, 0, 0, 20, 0};
static unsigned int credential_calls, invalid_credential_calls;
static int credential_status;
static const char contents[] = "ordinary ownership request fixture\n";

/* The generated matching RPC declarations are real; only transport is replaced.
 * The fixture distinguishes effective from real/saved IDs and can fail without
 * writing any output. This is not a running Process or a credential transition. */
int dserver_rpc_credentials(uint32_t operation, uint32_t first, uint32_t second,
    uint32_t* real_uid, uint32_t* effective_uid, uint32_t* saved_uid,
    uint32_t* real_gid, uint32_t* effective_gid, uint32_t* saved_gid)
{
    ++credential_calls;
    if (operation != dserver_credential_get || first || second ||
        real_uid || !effective_uid || saved_uid || real_gid || effective_gid || saved_gid) {
        ++invalid_credential_calls;
        return -EINVAL;
    }
    if (credential_status)
        return credential_status;
    *effective_uid = credential_ids[1];
    return 0;
}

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
    case SYS_statx:
        setup(a2 && !*(const char*)a2 && a3 == AT_EMPTY_PATH && a4 == STATX_BTIME,
              "statx restricted to descriptor birth time");
        break;
    case SYS_fstat:
    case SYS_newfstatat:
    case SYS_getxattr:
    case SYS_lgetxattr:
    case SYS_fgetxattr:
    case SYS_close: /* release the stat adapter's owned O_PATH reference */
        break;
    default:
        ++forbidden_native_calls;
        return -ENOSYS;
    }
    long result = syscall(nr, a1, a2, a3, a4, a5, a6);
    return result < 0 ? -errno : result;
}

/* These operations discard the stat payload. Poison it to distinguish object
 * validation from trusting a guest owner projection. The fixture does not test
 * Darwin stat conversion, virtual ownership reporting or BSD flags. */
void stat_linux_to_bsd(const struct linux_stat* from, struct stat* to)
{
    (void)from;
    (void)to;
}

void stat_linux_to_bsd64(const struct linux_stat* from, darling_stat64_t* to)
{
    (void)from;
    memset(to, 0xa5, sizeof(*to));
}

/* This fixture has no managed ownership RPC. A projection here would
 * unexpectedly substitute guest IDs during native object validation. */
void stat_set_guest_owner(struct stat* stat, unsigned int uid, unsigned int gid)
{
    (void)stat; (void)uid; (void)gid;
    abort();
}

void stat_set_guest_owner64(darling_stat64_t* stat, unsigned int uid, unsigned int gid)
{
    (void)stat; (void)uid; (void)gid;
    abort();
}

void stat_set_flags(struct stat* stat, unsigned int flags)
{
    (void)stat;
    (void)flags;
}

void stat_set_birthtime64(darling_stat64_t* stat, long long seconds, unsigned int nanoseconds)
{
    (void)stat;
    (void)seconds;
    (void)nanoseconds;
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

static int metadata_unchanged(const struct stat* before, const struct stat* after)
{
    return before->st_uid == after->st_uid && before->st_gid == after->st_gid &&
        before->st_mode == after->st_mode && before->st_size == after->st_size &&
        before->st_mtim.tv_sec == after->st_mtim.tv_sec &&
        before->st_mtim.tv_nsec == after->st_mtim.tv_nsec &&
        before->st_ctim.tv_sec == after->st_ctim.tv_sec &&
        before->st_ctim.tv_nsec == after->st_ctim.tv_nsec;
}

static void owner_requests(int directory, int regular)
{
    struct stat file_before, link_before, dangling_before, after;
    setup(fstat(regular, &file_before) == 0 &&
        fstatat(directory, "link", &link_before, AT_SYMLINK_NOFOLLOW) == 0 &&
        fstatat(directory, "dangling", &dangling_before, AT_SYMLINK_NOFOLLOW) == 0,
        "capture native targets before owner requests");
    unsigned int initial_calls = credential_calls;

    /* Real and saved root IDs are not effective-root authority. These nine
     * public entry/alias forms all request UID zero while EUID is 501. */
    expect("fchown denies ordinary give-away", sys_fchown(regular, 0, -1), -EPERM);
    expect("chown denies ordinary give-away", sys_chown("/file", 0, -1), -EPERM);
    expect("fchownat denies give-away through a hard-link alias",
        sys_fchownat(directory, "alias", 0, -1, 0), -EPERM);
    expect("chown denies give-away through a followed symlink",
        sys_chown("/link", 0, -1), -EPERM);
    expect("lchown denies changing a symlink's owner",
        sys_lchown("/link", 0, -1), -EPERM);
    expect("lchown denies changing a dangling symlink's owner",
        sys_lchown("/dangling", 0, -1), -EPERM);
    expect("fchownat denies a no-follow dangling symlink owner request",
        sys_fchownat(directory, "dangling", 0, -1, BSD_AT_SYMLINK_NOFOLLOW), -EPERM);
    expect("absolute owner request ignores invalid directory fd before denial",
        sys_fchownat(-1, "/file", 0, -1, 0), -EPERM);
    expect("current-directory owner request reaches the same denial",
        sys_fchownat(BSD_AT_FDCWD, "file", 0, -1, 0), -EPERM);
    expect("each supplied owner request reads current effective credentials",
        credential_calls - initial_calls, 9);

    expect("real and saved root IDs do not permit another non-root owner",
        sys_fchown(regular, 502, -1), -EPERM);
    expect("a group argument does not bypass owner denial",
        sys_fchown(regular, 0, 20), -EPERM);
    expect("UID equal to EUID is not rejected by the necessary check",
        sys_fchown(regular, 501, -1), 0);
    credential_ids[0] = 501;
    credential_ids[1] = 0;
    credential_ids[2] = 501;
    expect("effective root is not rejected despite ordinary real and saved IDs",
        sys_fchown(regular, 502, -1), 0);
    credential_ids[1] = 501;
    expect("a later ordinary effective UID is read instead of cached root",
        sys_fchown(regular, 502, -1), -EPERM);
    credential_ids[1] = UINT32_MAX - 1;
    expect("high unsigned UID is not mistaken for an error or unchanged sentinel",
        sys_fchown(regular, (int)(UINT32_MAX - 1), -1), 0);
    expect("different high unsigned owner remains denied",
        sys_fchown(regular, (int)(UINT32_MAX - 2), -1), -EPERM);
    credential_ids[1] = 501;
    expect("a high unsigned requested owner is not the unchanged sentinel",
        sys_fchown(regular, (int)(UINT32_MAX - 1), -1), -EPERM);

    credential_status = -EIO;
    expect("failed effective-UID read is preserved for descriptor request",
        sys_fchown(regular, 0, -1), -EIO);
    expect("failed effective-UID read is preserved for pathname request",
        sys_chown("/file", 0, -1), -EIO);
    expect("failed effective-UID read cannot approve a same-UID request",
        sys_fchown(regular, 501, -1), -EIO);
    credential_status = -EOPNOTSUPP;
    /* The production UNIX03 table maps Linux EOPNOTSUPP to Darwin 102. */
    expect("fchownat converts a credential transport error to Darwin errno",
        sys_fchownat(directory, "alias", 0, -1, 0), -102);
    expect("lchown preserves the same converted credential transport error",
        sys_lchown("/dangling", 0, -1), -102);
    credential_status = 1;
    expect("unexpected positive transport status supplies no guest identity",
        sys_fchown(regular, 0, -1), -EIO);

    initial_calls = credential_calls;
    credential_status = -EIO;
    expect("unchanged owner does not require the new credential read",
        sys_fchown(regular, -1, -1), 0);
    expect("invalid fd remains EBADF before owner denial or transport failure",
        sys_fchown(-1, 0, -1), -EBADF);
    expect("missing name remains ENOENT before owner denial or transport failure",
        sys_chown("/missing", 0, -1), -ENOENT);
    expect("followed dangling link remains ENOENT before credential read",
        sys_chown("/dangling", 0, -1), -ENOENT);
    expect("invalid flags remain EINVAL before credential read",
        sys_fchownat(directory, "file", 0, -1, BSD_AT_REMOVEDIR), -EINVAL);
    expect("unchanged or invalid targets do not query the owner precheck",
        credential_calls, initial_calls);
    credential_status = 0;

    setup(fstat(regular, &after) == 0, "read native regular target after requests");
    expect("owner requests leave native regular ownership, mode, size and timestamps intact",
        metadata_unchanged(&file_before, &after), 1);
    setup(fstatat(directory, "link", &after, AT_SYMLINK_NOFOLLOW) == 0,
        "read native symlink after requests");
    expect("owner requests leave the native symlink unchanged",
        metadata_unchanged(&link_before, &after), 1);
    setup(fstatat(directory, "dangling", &after, AT_SYMLINK_NOFOLLOW) == 0,
        "read native dangling link after requests");
    expect("owner requests leave the native dangling link unchanged",
        metadata_unchanged(&dangling_before, &after), 1);
    char bytes[sizeof(contents)];
    ssize_t count = pread(regular, bytes, sizeof(bytes), 0);
    expect("owner requests leave file data intact", count == sizeof(contents) - 1 &&
        !memcmp(bytes, contents, sizeof(contents) - 1), 1);
    expect("the only credential operation was a read of effective UID",
        invalid_credential_calls, 0);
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
    setup(write(regular, contents, sizeof(contents) - 1) == sizeof(contents) - 1,
        "write ordinary fixture data");
    setup(linkat(directory, "file", directory, "alias", 0) == 0,
        "create hard-link alias");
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

    owner_requests(directory, regular);

    setup(unlinkat(directory, "alias", 0) == 0, "unlink hard-link alias");
    setup(unlinkat(directory, "file", 0) == 0, "unlink open file");
    expect("fchown still denies give-away through a held unlinked object",
        sys_fchown(regular, 0, -1), -EPERM);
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
