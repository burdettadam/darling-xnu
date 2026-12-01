/*
 * Usage: stat-ownership REGULAR_FILE EXPECTED_UID EXPECTED_GID
 * Use readable fixtures with searchable parents and known native owners.
 * Run separately as an ordinary guest user and as guest root. Compile once
 * normally and once with -D_DARWIN_NO_64_BIT_INODE on x86 to test both ABIs.
 * Exit 2 denotes invalid setup; exit 1 denotes a failed API assertion.
 *
 * File ownership describes the object, independently of caller credentials.
 * getattrlist's owner/group attributes must agree with the stat fields:
 * https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/stat.2.html
 * https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/getattrlist.2.html
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/stat.h>
#include <unistd.h>

static unsigned int checks;
static unsigned int failures;

static int parse_id(const char *text, unsigned long maximum, unsigned long *value)
{
    char *end;
    if (*text < '0' || *text > '9')
        return 0;
    errno = 0;
    *value = strtoul(text, &end, 10);
    return errno == 0 && *end == '\0' && *value <= maximum;
}

static int check_call(const char *api, int result)
{
    int saved_errno = errno;
    ++checks;
    if (result == 0)
        return 1;
    fprintf(stderr, "FAIL: %s: %s\n", api, strerror(saved_errno));
    ++failures;
    return 0;
}

static void check_value(const char *api, const char *field,
    unsigned long actual, unsigned long expected)
{
    ++checks;
    if (actual != expected) {
        fprintf(stderr, "FAIL: %s: %s is %lu, expected %lu\n",
            api, field, actual, expected);
        ++failures;
    }
}

static void check_owner(const char *api, const struct stat *metadata,
    unsigned long uid, unsigned long gid)
{
    check_value(api, "owner UID", metadata->st_uid, uid);
    check_value(api, "owner GID", metadata->st_gid, gid);
}

int main(int argc, char **argv)
{
    unsigned long uid, gid;
    struct stat metadata;
    struct attrlist requested = {
        .bitmapcount = ATTR_BIT_MAP_COUNT,
        .commonattr = ATTR_CMN_OWNERID | ATTR_CMN_GRPID
    };
    /* The public attribute buffer format is length, uid_t, then gid_t. */
    uint32_t attributes[3] = {0};
    _Static_assert(sizeof(uid_t) == sizeof(uint32_t), "uid_t must be 32 bits");
    _Static_assert(sizeof(gid_t) == sizeof(uint32_t), "gid_t must be 32 bits");
    int fd;

    if (argc != 4 ||
        !parse_id(argv[2], (unsigned long)((uid_t)-1), &uid) ||
        !parse_id(argv[3], (unsigned long)((gid_t)-1), &gid)) {
        fprintf(stderr, "SETUP ERROR: usage: %s REGULAR_FILE EXPECTED_UID EXPECTED_GID\n",
            argv[0]);
        return 2;
    }
    if (lstat(argv[1], &metadata) != 0) {
        fprintf(stderr, "SETUP ERROR: lstat(%s): %s\n", argv[1], strerror(errno));
        return 2;
    }
    if (!S_ISREG(metadata.st_mode)) {
        fprintf(stderr, "SETUP ERROR: fixture must be a regular file, not a symlink\n");
        return 2;
    }
    fd = open(argv[1], O_RDONLY);
    if (fd == -1) {
        fprintf(stderr, "SETUP ERROR: open(%s): %s\n", argv[1], strerror(errno));
        return 2;
    }

    if (check_call("stat", stat(argv[1], &metadata)))
        check_owner("stat", &metadata, uid, gid);
    if (check_call("fstat", fstat(fd, &metadata)))
        check_owner("fstat", &metadata, uid, gid);
    if (check_call("lstat", lstat(argv[1], &metadata)))
        check_owner("lstat", &metadata, uid, gid);
    if (check_call("getattrlist", getattrlist(argv[1], &requested,
        attributes, sizeof(attributes), 0))) {
        check_value("getattrlist", "buffer length", attributes[0], sizeof(attributes));
        if (attributes[0] == sizeof(attributes)) {
            check_value("getattrlist", "owner UID", attributes[1], uid);
            check_value("getattrlist", "owner GID", attributes[2], gid);
        }
    }
    close(fd);

    printf("File ownership: %u checks, %u failures\n", checks, failures);
    return failures != 0;
}
