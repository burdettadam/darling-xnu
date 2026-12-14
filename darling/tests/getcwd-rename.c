// Run as an ordinary user from a writable scratch directory.
// Exercise the PATH_MAX lookup used by sudo after directory identity changes.
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int check_cwd(int held, const char *expected)
{
    struct stat original, current, named;
    char path[PATH_MAX + 1];
    size_t needed = strlen(expected) + 1;

    if (needed > PATH_MAX || fstat(held, &original) || stat(".", &current) ||
        current.st_dev != original.st_dev || current.st_ino != original.st_ino)
        return 1;
    memset(path, 0x5a, sizeof(path));
    if (getcwd(path, PATH_MAX) != path || memcmp(path, expected, needed) ||
        path[PATH_MAX] != 0x5a || stat(path, &named) ||
        named.st_dev != original.st_dev || named.st_ino != original.st_ino)
        return 1;
    memset(path, 0x5a, sizeof(path));
    if (getcwd(path, needed) != path || memcmp(path, expected, needed) || path[needed] != 0x5a)
        return 1;
    memset(path, 0x5a, sizeof(path));
    errno = 0;
    return getcwd(path, needed - 1) != NULL || errno != ERANGE || path[needed - 1] != 0x5a;
}

int main(void)
{
    char root[] = "cwd-XXXXXX";
    char old[PATH_MAX], moved[PATH_MAX];
    int base = open(".", O_RDONLY | O_DIRECTORY);
    int parent = -1, held = -1, failed = 1;
    const char *stage = "setup";

    if (base < 0 || !mkdtemp(root)) {
        perror(stage);
        if (base >= 0) close(base);
        return 1;
    }
    parent = open(root, O_RDONLY | O_DIRECTORY);
    if (parent < 0 || mkdirat(parent, "two words", 0700) ||
        symlinkat("two words", parent, "alias") ||
        (held = openat(parent, "alias", O_RDONLY | O_DIRECTORY)) < 0 ||
        fchdir(held) || !getcwd(old, sizeof(old)))
        goto out;
    char *leaf = strrchr(old, '/');
    stage = "physical directory name";
    if (!leaf || strcmp(leaf, "/two words") || check_cwd(held, old))
        goto out;
    int length = snprintf(moved, sizeof(moved), "%.*s/new place", (int)(leaf - old), old);
    if (length < 0 || (size_t)length >= sizeof(moved))
        goto out;
    stage = "rename while current";
    if (renameat(parent, "two words", parent, "new place") ||
        mkdirat(parent, "two words", 0700) || check_cwd(held, moved))
        goto out;
    stage = "return by descriptor";
    if (fchdir(parent) || fchdir(held) || check_cwd(held, moved))
        goto out;
    stage = "cleanup";
    failed = 0;

out:
    if (fchdir(base)) failed = 1;
    if (held >= 0 && close(held)) failed = 1;
    if (parent >= 0) {
        if (unlinkat(parent, "alias", 0) && errno != ENOENT) failed = 1;
        if (unlinkat(parent, "two words", AT_REMOVEDIR) && errno != ENOENT) failed = 1;
        if (unlinkat(parent, "new place", AT_REMOVEDIR) && errno != ENOENT) failed = 1;
        if (close(parent)) failed = 1;
    }
    if (unlinkat(base, root, AT_REMOVEDIR)) failed = 1;
    if (close(base)) failed = 1;
    if (failed)
        fprintf(stderr, "FAIL getcwd: %s\n", stage);
    else
        puts("PASS getcwd physical name, rename, fchdir, identity and buffer sizes");
    return failed;
}
