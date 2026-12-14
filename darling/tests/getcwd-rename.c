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

// Fill sudo's buffer exactly, then grow the leaf by one byte while it
// remains current. Keep parent descriptors so cleanup needs no long paths.
static int check_path_limit(int parent)
{
    enum { step = 128, levels = PATH_MAX / step + 2 };
    int dirs[levels], depth = 0, failed = 1;
    char names[levels][step * 2];
    char expected[PATH_MAX + 1], path[PATH_MAX + 1];

    if (fchdir(parent) || !getcwd(expected, PATH_MAX))
        return 1;
    size_t length = strlen(expected);
    dirs[0] = parent;
    while (length < PATH_MAX - 1) {
        size_t add = PATH_MAX - 1 - length;
        if (add >= step * 2) add = step;
        if (add < 2 || depth + 1 >= levels) goto out;
        char *name = names[depth];
        memset(name, 'a', add - 1);
        name[add - 1] = '\0';
        if (mkdirat(dirs[depth], name, 0700)) goto out;
        dirs[depth + 1] = openat(dirs[depth], name, O_RDONLY | O_DIRECTORY);
        ++depth;
        if (dirs[depth] < 0) goto out;
        expected[length] = '/';
        memcpy(expected + length + 1, name, add);
        length += add;
    }
    if (!depth || fchdir(dirs[depth]) || check_cwd(dirs[depth], expected))
        goto out;

    char *leaf = names[depth - 1];
    char longer[step * 2];
    size_t size = strlen(leaf);
    memcpy(longer, leaf, size);
    memcpy(longer + size, "x", 2);
    int above = dirs[depth - 1];
    if (renameat(above, leaf, above, longer)) goto out;
    memcpy(leaf, longer, size + 2);
    memcpy(expected + length, "x", 2);
    path[PATH_MAX] = 0x5a;
    errno = 0;
    if (getcwd(path, PATH_MAX) != NULL || errno != ERANGE || path[PATH_MAX] != 0x5a)
        goto out;
    if (getcwd(path, sizeof(path)) != path || memcmp(path, expected, sizeof(path)))
        goto out;
    failed = 0;

out:
    if (fchdir(parent)) failed = 1;
    while (depth) {
        if (dirs[depth] >= 0 && close(dirs[depth])) failed = 1;
        --depth;
        if (unlinkat(dirs[depth], names[depth], AT_REMOVEDIR)) failed = 1;
    }
    return failed;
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
    stage = "PATH_MAX boundary";
    if (check_path_limit(parent))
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
