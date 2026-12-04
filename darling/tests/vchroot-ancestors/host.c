#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <locale.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static long fixture_syscall(long nr, long a, long b, long c, long d, long e, long f);
// Cast at each call site before forwarding. Reading heterogeneous variadic
// syscall arguments as long would itself be undefined C behavior.
#define FC1(n) fixture_syscall((long)(n), 0, 0, 0, 0, 0, 0)
#define FC2(n,a) fixture_syscall((long)(n), (long)(a), 0, 0, 0, 0, 0)
#define FC3(n,a,b) fixture_syscall((long)(n), (long)(a), (long)(b), 0, 0, 0, 0)
#define FC4(n,a,b,c) fixture_syscall((long)(n), (long)(a), (long)(b), (long)(c), 0, 0, 0)
#define FC5(n,a,b,c,d) fixture_syscall((long)(n), (long)(a), (long)(b), (long)(c), (long)(d), 0, 0)
#define FC6(n,a,b,c,d,e) fixture_syscall((long)(n), (long)(a), (long)(b), (long)(c), (long)(d), (long)(e), 0)
#define FC7(n,a,b,c,d,e,f) fixture_syscall((long)(n), (long)(a), (long)(b), (long)(c), (long)(d), (long)(e), (long)(f))
#define FC_PICK(_1,_2,_3,_4,_5,_6,_7,NAME,...) NAME
#define syscall(...) FC_PICK(__VA_ARGS__,FC7,FC6,FC5,FC4,FC3,FC2,FC1)(__VA_ARGS__)
#include "name_equivalence.c"
#define TEST 1
#define main fixture_unused_resolver_cli
#include "resolver-body.c"
#undef main
#undef syscall

enum schedule { IDLE, SELECTED, BASE_NAME, LONG_LINK_READ, FAST_OBJECT, CASE_DIRECTORY_OPEN, FAIL_STAT, FAIL_LINK_READ };
static enum schedule schedule;
static struct stat watched;
static char watched_name[4096], replacement[4096], retired[4096];
static int fired, reuse_fd = -1;
static unsigned int checks, failures;

static void require(bool okay, const char* name)
{
    if (!okay) {
        fprintf(stderr, "FAIL fixture setup: %s (%s)\n", name, strerror(errno));
        exit(2);
    }
}

static void check(bool okay, const char* name)
{
    ++checks;
    if (!okay)
        ++failures;
    printf("%s %s\n", okay ? "PASS" : "FAIL", name);
}

static bool same(const struct stat* a, const struct stat* b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
           a->st_mode == b->st_mode && a->st_uid == b->st_uid && a->st_gid == b->st_gid;
}

static bool fd_is(int fd, const struct stat* expected)
{
    struct stat current;
    return fd >= 0 && fstat(fd, &current) == 0 && same(&current, expected);
}

static void replace_watched(void)
{
    schedule = IDLE;
    require(rename(watched_name, retired) == 0 && rename(replacement, watched_name) == 0,
            "perform one private rename/replacement");
    if (reuse_fd >= 0) {
        int fd = open(watched_name, O_PATH | O_DIRECTORY | O_CLOEXEC);
        require(fd >= 0 && dup2(fd, reuse_fd) == reuse_fd, "reuse caller base descriptor");
        if (fd != reuse_fd)
            close(fd);
    }
    ++fired;
}

static long fixture_syscall(long nr, long a, long b, long c, long d, long e, long f)
{
    if ((schedule == FAIL_STAT && nr == SYS_fstat && fd_is((int)a, &watched)) ||
        (schedule == FAIL_LINK_READ && nr == SYS_readlinkat && !*(const char*)b && fd_is((int)a, &watched))) {
        schedule = IDLE;
        ++fired;
        errno = EIO;
        return -1;
    }
    if (schedule == CASE_DIRECTORY_OPEN && nr == SYS_openat &&
        (c & O_DIRECTORY) && !(c & O_PATH) && !strcmp((const char*)b, ".") &&
        fd_is((int)a, &watched))
        replace_watched();
    long result = syscall(nr, a, b, c, d, e, f);
    int saved_errno = errno;
    if (result >= 0 && schedule != IDLE) {
        bool selected = false;
        if (schedule == SELECTED) {
            if (nr == SYS_openat && (c & O_PATH))
                selected = fd_is((int)result, &watched);
            else if (nr == SYS_lstat)
                selected = same((const struct stat*)b, &watched);
            else if (nr == SYS_newfstatat && (d & AT_SYMLINK_NOFOLLOW))
                selected = same((const struct stat*)c, &watched);
        } else if (schedule == FAST_OBJECT && nr == SYS_openat2) {
            selected = fd_is((int)result, &watched);
        } else if (schedule == BASE_NAME && (nr == SYS_readlink || nr == SYS_readlinkat)) {
            const char* path = (const char*)(nr == SYS_readlink ? a : b);
            const char* output = (const char*)(nr == SYS_readlink ? b : c);
            selected = !strncmp(path, "/proc/self/", 11) &&
                       result == (long)strlen(watched_name) && !memcmp(output, watched_name, result);
        } else if (schedule == LONG_LINK_READ && result == 512) {
            if (nr == SYS_readlink)
                selected = !strcmp((const char*)a, watched_name);
            else if (nr == SYS_readlinkat)
                selected = (!*(const char*)b && fd_is((int)a, &watched)) ||
                           !strcmp((const char*)b, watched_name);
        }
        if (selected)
            replace_watched();
    }
    errno = saved_errno;
    return result;
}

static void join(char* output, const char* parent, const char* name)
{
    int n = snprintf(output, 4096, "%s/%s", parent, name);
    require(n >= 0 && n < 4096, "bounded fixture path");
}

static void file(const char* directory, const char* name, const char* text)
{
    char path[4096];
    join(path, directory, name);
    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
    require(fd >= 0 && write(fd, text, strlen(text)) == (ssize_t)strlen(text), "create distinct native object");
    require(close(fd) == 0, "release fixture file");
}

static void link_to(const char* directory, const char* name, const char* target)
{
    char path[4096];
    join(path, directory, name);
    require(symlink(target, path) == 0, "create native symbolic link");
}

static int new_case(const char* workspace, const char* name, char* root, char* spare)
{
    char base[4096];
    join(base, workspace, name);
    require(mkdir(base, 0700) == 0, "create private case");
    join(root, base, "prefix");
    join(spare, base, "replacement");
    require(mkdir(root, 0700) == 0 && mkdir(spare, 0700) == 0, "create private prefix and replacement");
    int root_fd = open(root, O_PATH | O_DIRECTORY | O_CLOEXEC);
    require(root_fd >= 0 && __darling_vchroot(root_fd) == 0, "select actual resolver prefix");
    schedule = IDLE;
    fired = 0;
    reuse_fd = -1;
    vch_fast_off = 1;
    return root_fd;
}

static void arm(enum schedule when, const char* from, const char* substitute, const char* to)
{
    require(lstat(from, &watched) == 0, "record observed native identity");
    strcpy(watched_name, from);
    strcpy(replacement, substitute);
    strcpy(retired, to);
    fired = 0;
    schedule = when;
}

static int resolve(int base, const char* path, unsigned int flags)
{
    struct vchroot_expand_args args;
    int result = vchroot_prepare(&args, base, path, flags);
    return result < 0 ? result : vchroot_resolve(&args, flags);
}

static void expect_object(int base, const char* path, unsigned int flags, const struct stat* expected,
                          const char* label, bool interleaved)
{
    int fd = resolve(base, path, flags);
    check(fd_is(fd, expected), label);
    if (interleaved)
        check(fired == 1, "the scheduled native boundary was exercised exactly once");
    check(fd >= 0 && (fcntl(fd, F_GETFD) & FD_CLOEXEC) && (fcntl(fd, F_GETFL) & O_PATH),
          "returned object is held close-on-exec without a data-read grant");
    if (fd >= 0) {
        close(fd);
    }
    schedule = IDLE;
}

static void ancestor_case(const char* workspace, bool icase, bool relative, bool cwd, bool reuse)
{
    char root[4096], spare[4096], parent[4096], old[4096], label[80];
    snprintf(label, sizeof(label), "ancestor-%d-%d-%d-%d", icase, relative, cwd, reuse);
    int root_fd = new_case(workspace, label, root, spare);
    join(parent, root, "selected");
    join(old, root, "retired");
    require(mkdir(parent, 0700) == 0, "create selected ancestor");
    file(parent, icase ? "MiXeD" : "leaf", "original-object");
    file(spare, icase ? "MiXeD" : "leaf", "replacement-object");
    int base = open(parent, O_PATH | O_DIRECTORY | O_CLOEXEC);
    require(base >= 0, "hold caller directory");
    struct stat expected;
    require(fstatat(base, icase ? "MiXeD" : "leaf", &expected, 0) == 0, "record original child");
    int saved_cwd = -1;
    if (cwd) {
        saved_cwd = open(".", O_PATH | O_DIRECTORY | O_CLOEXEC);
        require(saved_cwd >= 0 && fchdir(base) == 0, "set private native cwd");
    }
    arm(relative ? BASE_NAME : SELECTED, parent, spare, old);
    if (reuse)
        reuse_fd = base;
    vch_fast_off = relative ? 0 : 1;
    expect_object(relative ? (cwd ? AT_FDCWD : base) : root_fd,
                  relative ? "leaf" : (icase ? "/selected/mIxEd" : "/selected/leaf"),
                  VCHROOT_FOLLOW, &expected,
                  relative ? (cwd ? "renamed cwd remains the selected base" :
                                    "renamed or reused caller dirfd remains the selected base") :
                             (icase ? "case lookup scans the held ancestor after replacement" :
                                      "selected ancestor survives pathname replacement"), true);
    if (cwd) {
        require(fchdir(saved_cwd) == 0, "restore native cwd");
        close(saved_cwd);
    }
    close(base);
    close(root_fd);
}

static void indexed_ancestor_case(const char* workspace)
{
    char root[4096], spare[4096], parent[4096], old[4096];
    int root_fd = new_case(workspace, "indexed-ancestor", root, spare);
    join(parent, root, "selected");
    join(old, root, "retired");
    require(mkdir(parent, 0700) == 0, "create indexed selected ancestor");
    file(parent, "MiXeD", "original indexed object");
    file(spare, "MiXeD", "replacement indexed object");
    struct timespec settled[2] = {{.tv_sec = 1}, {.tv_sec = 1}};
    require(utimensat(AT_FDCWD, parent, settled, 0) == 0, "settle the private directory without waiting");
    struct stat expected, directory;
    require(stat(parent, &directory) == 0 && fstatat(root_fd, "selected/MiXeD", &expected, 0) == 0,
            "record selected index and child identities");

    // Distinct absent names avoid the per-name cache. Stop one scan before
    // the real resolver builds its directory index; no index result is mocked.
    for (unsigned int i = 0; i < ICASE_INDEX_AFTER_SCANS - 1; ++i) {
        char query[80];
        snprintf(query, sizeof(query), "/selected/absent-%u", i);
        require(resolve(root_fd, query, VCHROOT_FOLLOW) == -ENOENT, "warm actual casefold scans");
    }
    bool already_indexed = false;
    for (unsigned int i = 0; i < ICASE_INDEX_SLOTS; ++i)
        already_indexed |= icase_indexes[i].valid && icase_indexes[i].meta.dev == directory.st_dev &&
                           icase_indexes[i].meta.ino == directory.st_ino;
    require(!already_indexed, "index construction is still pending at the scheduled boundary");

    // Replace the selected directory immediately before its read-open. The
    // new index must read through the already-held parent, not its old name.
    arm(CASE_DIRECTORY_OPEN, parent, spare, old);
    expect_object(root_fd, "/selected/mIxEd", VCHROOT_FOLLOW, &expected,
                  "casefold index construction reads the retained ancestor after replacement", true);
    bool indexed = false;
    for (unsigned int i = 0; i < ICASE_INDEX_SLOTS; ++i)
        indexed |= icase_indexes[i].valid && icase_indexes[i].meta.dev == directory.st_dev &&
                   icase_indexes[i].meta.ino == directory.st_ino;
    check(indexed, "the replacement control exercised the directory index rather than the linear fallback");
    close(root_fd);
}

static void link_case(const char* workspace, bool follow, bool long_link)
{
    char root[4096], spare[4096], original[4096], substitute[4096], old[4096], name[80];
    snprintf(name, sizeof(name), "link-%d-%d", follow, long_link);
    int root_fd = new_case(workspace, name, root, spare);
    file(root, "original", "selected link target");
    file(root, "other", "replacement link target");
    char target[700] = "";
    if (long_link)
        for (int i = 0; i < 300; ++i)
            strcat(target, "./");
    strcat(target, "original");
    link_to(root, "link", target);
    link_to(root, "substitute", "other");
    join(original, root, "link");
    join(substitute, root, "substitute");
    join(old, root, "retired");
    struct stat expected;
    require(fstatat(root_fd, follow ? "original" : "link", &expected, AT_SYMLINK_NOFOLLOW) == 0,
            "record link or original target");
    arm(long_link ? LONG_LINK_READ : SELECTED, original, substitute, old);
    expect_object(root_fd, "/link", follow ? VCHROOT_FOLLOW : 0, &expected,
                  long_link ? "long-link reread retains the selected link after replacement" :
                  (follow ? "readlink reads the held symlink after replacement" :
                            "final nofollow returns the selected symlink after replacement"), true);
    close(root_fd);
}

static void final_case(const char* workspace)
{
    char root[4096], spare[4096], original[4096], substitute[4096], old[4096];
    int root_fd = new_case(workspace, "final", root, spare);
    file(root, "leaf", "selected-object");
    file(root, "substitute", "replacement-object");
    join(original, root, "leaf");
    join(substitute, root, "substitute");
    join(old, root, "retired");
    arm(SELECTED, original, substitute, old);
    struct stat expected = watched;
    expect_object(root_fd, "/leaf", VCHROOT_FOLLOW, &expected,
                  "final component returns the object selected during the walk", true);
    close(root_fd);
}

static void fast_fallback_case(const char* workspace)
{
    char root[4096], spare[4096], old[4096];
    int root_fd = new_case(workspace, "fast-fallback", root, spare);
    file(root, "leaf", "selected-prefix");
    file(spare, "leaf", "replacement-prefix");
    join(old, workspace, "retired-prefix");
    arm(FAST_OBJECT, root, spare, old);
    require(fstatat(root_fd, "leaf", &watched, 0) == 0, "watch fast selected final object");
    struct stat expected = watched;
    vch_fast_off = 0;
    expect_object(root_fd, "/leaf", VCHROOT_FOLLOW, &expected,
                  "fast-path diagnostic rejection retains the operation's guest root", true);
    close(root_fd);
}

static int descriptor_count(void)
{
    DIR* directory = opendir("/proc/self/fd");
    require(directory != NULL, "count native descriptors");
    int count = 0;
    struct dirent* entry;
    while ((entry = readdir(directory)))
        if (entry->d_name[0] != '.')
            ++count;
    closedir(directory);
    return count;
}

static bool resolution_error(int base, const char* path, int expected)
{
    int result = resolve(base, path, VCHROOT_FOLLOW);
    if (result >= 0)
        close(result);
    return result == -expected;
}

static void ordinary_cases(const char* workspace)
{
    char root[4096], spare[4096], denied[4096];
    int root_fd = new_case(workspace, "ordinary", root, spare);
    file(root, "original", "native owner and mode are unchanged");
    file(root, "plain", "not a directory");
    link_to(root, "MiXeDLiNk", "/original");
    struct stat expected;
    require(fstatat(root_fd, "original", &expected, 0) == 0, "record ordinary file");
    expect_object(root_fd, "/mixedlink", VCHROOT_FOLLOW, &expected,
                  "case-matched absolute guest symlink uses the held selected link", false);
    expect_object(root_fd, "/../../original", VCHROOT_FOLLOW, &expected,
                  "parent traversal remains clamped at the selected guest root", false);
    check(resolution_error(root_fd, "/missing/../original", ENOENT),
          "parent collapse cannot erase a missing ancestor");
    check(resolution_error(root_fd, "/plain/../original", ENOTDIR),
          "parent collapse cannot erase a non-directory ancestor");
    bool dot_denied = resolution_error(root_fd, "/plain/.", ENOTDIR);
    bool slash_denied = resolution_error(root_fd, "/plain/", ENOTDIR);
    check(dot_denied && slash_denied,
          "dot and trailing slash retain the native directory requirement");
    join(denied, root, "denied");
    require(mkdir(denied, 0000) == 0, "create an ordinary denied ancestor");
    check(geteuid() != 0 && resolution_error(root_fd, "/denied/../original", EACCES),
          "parent collapse cannot erase ordinary native search denial");
    require(chmod(denied, 0700) == 0, "restore private fixture cleanup permission");
    struct vchroot_expand_args expansion;
    require(vchroot_prepare(&expansion, root_fd, "/missing/new", VCHROOT_FOLLOW) == 0, "prepare creation expansion");
    check(vchroot_expand(&expansion) == 0, "pathname-only creation expansion keeps its existing missing-path behavior");
    int before = descriptor_count();
    require(fstatat(root_fd, "original", &watched, 0) == 0, "observe stat failure identity");
    schedule = FAIL_STAT;
    fired = 0;
    int result = resolve(root_fd, "/original", VCHROOT_FOLLOW);
    check(result == -EIO && fired == 1, "selected-object stat failure is explicit");
    if (result >= 0)
        close(result);
    schedule = IDLE;
    require(fstatat(root_fd, "MiXeDLiNk", &watched, AT_SYMLINK_NOFOLLOW) == 0, "observe readlink failure identity");
    schedule = FAIL_LINK_READ;
    fired = 0;
    result = resolve(root_fd, "/MiXeDLiNk", VCHROOT_FOLLOW);
    check(result == -EIO && fired == 1, "held-link read failure is explicit");
    if (result >= 0)
        close(result);
    schedule = IDLE;
    check(descriptor_count() == before, "success and failure leave no parent, root or selected-link descriptors");
    close(root_fd);
}

static void prefix_boundary_case(const char* workspace)
{
    char root[4096], spare[4096], sibling[4096], target[4096];
    int root_fd = new_case(workspace, "prefix-boundary", root, spare);
    require(snprintf(sibling, sizeof(sibling), "%s-sibling", root) < sizeof(sibling), "bound sibling name");
    require(mkdir(sibling, 0700) == 0, "create native prefix-name sibling");
    file(sibling, "original", "native relative base");
    join(target, sibling, "original");
    link_to(sibling, "link", target);
    int base = open(sibling, O_PATH | O_DIRECTORY | O_CLOEXEC);
    struct stat expected;
    require(base >= 0 && fstatat(base, "original", &expected, 0) == 0, "record native sibling object");
    expect_object(base, "link", VCHROOT_FOLLOW, &expected,
                  "a sibling sharing the prefix text keeps native absolute-link semantics", false);
    close(base);
    close(root_fd);
}

int main(int argc, char** argv)
{
    require(argc == 2 && geteuid() != 0, "run only as an ordinary native process in a supplied private fixture");
    alarm(12);
    int before = descriptor_count();
    ancestor_case(argv[1], false, false, false, false);
    ancestor_case(argv[1], true, false, false, false);
    indexed_ancestor_case(argv[1]);
    ancestor_case(argv[1], false, true, false, false);
    ancestor_case(argv[1], false, true, false, true);
    ancestor_case(argv[1], false, true, true, false);
    link_case(argv[1], true, false);
    link_case(argv[1], false, false);
    link_case(argv[1], true, true);
    final_case(argv[1]);
    fast_fallback_case(argv[1]);
    ordinary_cases(argv[1]);
    prefix_boundary_case(argv[1]);
    vch_prefix_fd_reset();
    check(descriptor_count() == before, "the complete control retains no native descriptors");
    printf("RESULT %u checks, %u failures; ordinary host controls only\n", checks, failures);
    return failures ? 1 : 0;
}
