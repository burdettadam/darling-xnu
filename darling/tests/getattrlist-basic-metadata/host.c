/* Native boundary for the real getattrlist adapters; no attribute packing is
 * implemented here. See README.md for the parts this fixture does not cover. */
#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/xattr.h>
#include <unistd.h>

#include "host.h"
#include <darling/emulation/xnu_syscall/bsd/impl/xattr/getattrlist.h>
#include <darling/emulation/xnu_syscall/bsd/impl/xattr/fgetattrlist.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>

extern int __darling_vchroot(int fd);
extern int getattrlist_fixture_main(void);
extern void getattrlist_force_walk(int force);

static _Noreturn void fixture_failure(int line)
{
    fprintf(stderr, "BLOCKED: getattrlist fixture setup/boundary at line %d: %s\n", line, strerror(errno));
    exit(2);
}
#define fixture_abort() fixture_failure(__LINE__)

static int synthetic_stat;
/* Model a single-ID namespace at the native conversion boundary. */
static int map_namespace_root;
unsigned int stat_uid_linux_to_bsd(unsigned int uid)
{
    return map_namespace_root && uid == 0 ? 501 : uid;
}
unsigned int stat_gid_linux_to_bsd(unsigned int gid)
{
    return map_namespace_root && gid == 0 ? 20 : gid;
}

static const uint32_t scalar_values[] = { 0x13579bdf, 0x2468ace0, S_IFREG | 06751 };
static struct {
    int active, object, after_stat, unlink_original, directory;
    int changed, closes, fail_stat, fail_pin, fail_resolve, pin, replacement;
    const char* path;
    const char* retired;
} observation;
static void replace_observed(void);

#ifdef DARLING_HELD_PATH_METADATA
static int owner_reply, owner_fd = -1;
static unsigned int owner_calls;
static struct stat owner_backing;

int dserver_rpc_legacy_held_owner(int fd, uint32_t* bound, uint32_t* uid, uint32_t* gid, uint32_t* permissions)
{
    *bound = *uid = *gid = *permissions = 0;
    if (owner_reply == 0)
        return 0;
    ++owner_calls;
    struct stat held;
    if (fd == owner_fd || fstat(fd, &held) != 0 ||
        held.st_dev != owner_backing.st_dev || held.st_ino != owner_backing.st_ino)
        fixture_abort();
    if (owner_reply == 2)
        return -EACCES;
    *bound = owner_reply == 1;
    *uid = 601;
    *gid = 602;
    *permissions = 0444;
    return 0;
}
#endif

int observed_resolve(struct vchroot_expand_args* args, unsigned int flags)
{
    if (observation.active && observation.fail_resolve)
        return -EMFILE;
    int result = vchroot_resolve(args, flags);
    const char* native_path = args->path;
    while (native_path[0] == '/' && native_path[1] == '/') ++native_path;
    if (result >= 0 && observation.active && observation.path &&
        strcmp(native_path, observation.path) == 0) {
        observation.object = result;
        if (!observation.after_stat && !observation.fail_stat)
            replace_observed();
    }
    return result;
}

long linux_syscall(long a1, long a2, long a3, long a4, long a5, long a6, int nr)
{
    if (observation.active && observation.fail_stat && nr == SYS_fstat &&
        a1 == observation.object)
        return -EIO;
    if (observation.active && observation.fail_pin && nr == SYS_fcntl &&
        a1 == observation.pin && a2 == F_DUPFD_CLOEXEC)
        return -EMFILE;
    long result = syscall(nr, a1, a2, a3, a4, a5, a6);
    /* A separate input vector distinguishes owner/group even when the host
     * IDs match. The ordinary live-file run never enables this substitution. */
    if (result == 0 && synthetic_stat && (nr == SYS_fstat || nr == SYS_newfstatat)) {
        struct stat* st = (struct stat*)(nr == SYS_fstat ? a2 : a3);
        st->st_uid = map_namespace_root ? 0 : scalar_values[0];
        st->st_gid = map_namespace_root ? 0 : scalar_values[1];
        st->st_mode = scalar_values[2];
    }
    if (result >= 0 && observation.active && observation.pin >= 0 &&
        nr == SYS_fcntl && a1 == observation.pin && a2 == F_DUPFD_CLOEXEC) {
        observation.object = result;
        if (dup2(observation.replacement, observation.pin) != observation.pin) fixture_abort();
        observation.changed = 1;
    }
    if (result == 0 && observation.active && observation.after_stat &&
        nr == SYS_fstat && a1 == observation.object && !observation.changed)
        replace_observed();
    return result < 0 ? -errno : result;
}

/* Only the memory boundary of the production AppleDouble store is native here. */
void* sys_mmap(void* address, unsigned long length, int protection, int flags, int fd, long long offset)
{
    int native_flags = flags & ~0x1000; /* Darwin MAP_ANON */
    if (flags & 0x1000) native_flags |= MAP_ANONYMOUS;
    void* result = mmap(address, length, protection, native_flags, fd, offset);
    return result == MAP_FAILED ? (void*)(intptr_t)errno_linux_to_bsd(-errno) : result;
}

long sys_munmap(void* address, unsigned long length)
{
    return munmap(address, length) < 0 ? errno_linux_to_bsd(-errno) : 0;
}

long close_internal(int fd)
{
    if (observation.active && fd == observation.object) ++observation.closes;
    return close(fd) < 0 ? errno_linux_to_bsd(-errno) : 0;
}

void* _pthread_getspecific_direct(unsigned long key)
{
    (void)key;
    return NULL; /* The production helper's default is AT_FDCWD. */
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

static int public_result(long result)
{
    if (result < 0) {
        errno = -result; /* Keep the production adapter's Darwin errno. */
        return -1;
    }
    return (int)result;
}

int getattrlist(const char* path, struct attrlist* list, void* buffer,
    size_t size, unsigned long options)
{
    return public_result(sys_getattrlist(path, list, buffer, size, options));
}

int fgetattrlist(int fd, struct attrlist* list, void* buffer,
    size_t size, unsigned long options)
{
    return public_result(sys_fgetattrlist(fd, list, buffer, size, options));
}

/* No volume attributes are requested. Fail if these unrelated guest services
 * are reached, instead of fabricating volume metadata for the packer. */
struct bsd_statfs64;
long guest_mount_statfs(const char* path, struct bsd_statfs64* buffer)
{
    (void)path; (void)buffer;
    fixture_abort();
}

long guest_mount_statfs_fd(int fd, const char* path, struct bsd_statfs64* buffer)
{
    (void)fd; (void)path; (void)buffer;
    fixture_abort();
}

long guest_mount_volume_name(const char* path, char* name, size_t size)
{
    (void)path; (void)name; (void)size;
    fixture_abort();
}

long mount_table_lookup(const char* path, char* mount, size_t mount_size,
    char* type, size_t type_size, char* source, size_t source_size)
{
    (void)path; (void)mount; (void)mount_size; (void)type; (void)type_size;
    (void)source; (void)source_size;
    fixture_abort();
}

static int scalar_input_fixture(void)
{
    char path[] = "/tmp/darling-getattrlist-scalars.XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) {
        perror("synthetic stat fixture");
        return 2;
    }
    const uint32_t bits[] = { ATTR_CMN_OWNERID, ATTR_CMN_GRPID, ATTR_CMN_ACCESSMASK };
    unsigned checks = 0, failures = 0;
    synthetic_stat = 1;
    for (unsigned descriptor = 0; descriptor < 2; ++descriptor) {
        for (unsigned selected = 1; selected < 8; ++selected) {
            for (unsigned form = 0; form < 3; ++form) {
                struct attrlist list = { .bitmapcount = ATTR_BIT_MAP_COUNT };
                unsigned words = form ? 6 : 1;
                for (unsigned field = 0; field < 3; ++field) {
                    if (selected & (1U << field)) {
                        list.commonattr |= bits[field];
                        ++words;
                    }
                }
                if (form) list.commonattr |= ATTR_CMN_RETURNED_ATTRS;
                uint32_t output[9] = {0};
                unsigned long options = form == 2 ? FSOPT_PACK_INVAL_ATTRS : 0;
                int result = descriptor ? fgetattrlist(fd, &list, output, sizeof(output), options) :
                    getattrlist(path, &list, output, sizeof(output), options);
                int valid = result == 0 && output[0] == words * sizeof(uint32_t);
                if (form)
                    valid = valid && output[1] == list.commonattr &&
                        output[2] == 0 && output[3] == 0 && output[4] == 0 && output[5] == 0;
                unsigned position = form ? 6 : 1;
                for (unsigned field = 0; field < 3; ++field)
                    if (selected & (1U << field))
                        valid = (output[position++] == scalar_values[field]) && valid;
                ++checks;
                if (!valid) {
                    ++failures;
                    printf("FAIL: synthetic stat %s fields %u form %u\n",
                        descriptor ? "fgetattrlist" : "getattrlist", selected, form);
                }
            }
        }
    }
    map_namespace_root = 1;
    struct attrlist owners = { .bitmapcount = ATTR_BIT_MAP_COUNT,
        .commonattr = ATTR_CMN_OWNERID | ATTR_CMN_GRPID };
    uint32_t mapped[3] = {0};
    ++checks;
    if (fgetattrlist(fd, &owners, mapped, sizeof(mapped), 0) ||
        mapped[0] != sizeof(mapped) || mapped[1] != 501 || mapped[2] != 20) {
        puts("FAIL: native namespace owners must be translated");
        ++failures;
    }
    map_namespace_root = 0;
    synthetic_stat = 0;
    if (close(fd) != 0 || unlink(path) != 0) ++failures;
    printf("getattrlist synthetic stat input: %u checks, %u failures\n", checks, failures);
    return failures ? 1 : 0;
}

static unsigned object_checks, object_failures;
static void object_check(int condition, const char* label)
{
    ++object_checks;
    if (!condition) {
        ++object_failures;
        printf("FAIL: object query %s (native errno %d)\n", label, errno);
    }
}

static void observe(const char* path, const char* retired)
{
    memset(&observation, 0, sizeof(observation));
    observation.object = observation.pin = observation.replacement = -1;
    observation.path = path;
    observation.retired = retired;
    observation.active = 1;
}

static int make_metadata_file(const char* path, int replacement)
{
    int fd = open(path, O_CREAT | O_EXCL | O_RDWR, 0600);
    unsigned char finder[32];
    memset(finder, replacement ? 'R' : 'O', sizeof(finder));
    const char* resource = replacement ? "replacement" : "original resource fork";
    uint32_t flags = replacement ? 0x400 : 0x8000;
    if (fd < 0 || fchmod(fd, replacement ? 0600 : 0700) != 0 ||
        write(fd, replacement ? "new" : "old data", replacement ? 3 : 8) < 0 ||
        fsetxattr(fd, "user.com.apple.FinderInfo", finder, sizeof(finder), 0) != 0 ||
        fsetxattr(fd, "user.com.apple.ResourceFork", resource, strlen(resource), 0) != 0 ||
        fsetxattr(fd, "user.darling.bsdflags", &flags, sizeof(flags), 0) != 0) fixture_abort();
    return fd;
}

static void replace_observed(void)
{
    if (observation.unlink_original) {
        if (unlink(observation.path) != 0) fixture_abort();
    } else if (rename(observation.path, observation.retired) != 0) fixture_abort();
    if (observation.directory) {
        if (mkdir(observation.path, 0700) != 0) fixture_abort();
    } else {
        int replacement = make_metadata_file(observation.path, 1);
        close(replacement);
    }
    observation.changed = 1;
}

static struct attrlist object_attributes(void)
{
    struct attrlist list = { .bitmapcount = ATTR_BIT_MAP_COUNT };
    list.commonattr = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_OBJTYPE |
        ATTR_CMN_FNDRINFO | ATTR_CMN_OWNERID | ATTR_CMN_GRPID | ATTR_CMN_ACCESSMASK |
        0x00000200U /* birth time */ | 0x00040000U /* BSD flags */ |
        0x00200000U /* effective user access */ | 0x02000000U /* file ID */;
    list.fileattr = ATTR_FILE_RSRCLENGTH | 0x00000200U /* data length */;
    return list;
}

static int same_record(const uint32_t* first, const uint32_t* second, size_t capacity)
{
    return first[0] >= 24 && first[0] <= capacity && first[0] == second[0] &&
        memcmp(first, second, first[0]) == 0;
}

static int native_fd_count(void)
{
    DIR* directory = opendir("/proc/self/fd");
    if (!directory) fixture_abort();
    int count = 0;
    struct dirent* entry;
    while ((entry = readdir(directory)))
        if (entry->d_name[0] != '.') ++count;
    closedir(directory);
    return count;
}

static int object_binding_fixture(void)
{
    char directory[] = "/tmp/darling-getattrlist-object.XXXXXX";
    if (!mkdtemp(directory)) fixture_abort();
    char path[256], retired[256], alternate[256];
    snprintf(path, sizeof(path), "%s/item", directory);
    snprintf(retired, sizeof(retired), "%s/retired", directory);
    snprintf(alternate, sizeof(alternate), "%s/alternate", directory);
    struct attrlist list = object_attributes();
    unsigned flags = 0;
    int descriptors = native_fd_count();
    for (int walk = 0; walk < 2; ++walk) {
        getattrlist_force_walk(walk);
        for (int after_stat = 0; after_stat < 2; ++after_stat) {
            for (int unlinked = 0; unlinked < 2; ++unlinked) {
                int original = make_metadata_file(path, 0);
                uint32_t expected[64] = {0}, actual[64] = {0}, replacement[64] = {0};
                object_check(fgetattrlist(original, &list, expected, sizeof(expected), flags) == 0,
                    "reference observes the original native object");
                observe(path, retired);
                observation.after_stat = after_stat;
                observation.unlink_original = unlinked;
                int result = getattrlist(path, &list, actual, sizeof(actual), flags);
                observation.active = 0;
                object_check(result == 0 && observation.changed && same_record(expected, actual, sizeof(actual)),
                    "rename/unlink replacement cannot redirect metadata, time, access, flags or xattrs");
                object_check(observation.closes == 1 && fcntl(observation.object, F_GETFD) == -1 && errno == EBADF,
                    "query releases its owned target exactly once");
                object_check(getattrlist(path, &list, replacement, sizeof(replacement), flags) == 0 &&
                    !same_record(expected, replacement, sizeof(replacement)),
                    "later independent lookup observes the distinct replacement");
                close(original);
                if (unlink(path) != 0 || (!unlinked && unlink(retired) != 0)) fixture_abort();
            }
        }
    }
    getattrlist_force_walk(0);

    int original = make_metadata_file(path, 0);
    int replacement = make_metadata_file(alternate, 1);
    uint32_t expected[64] = {0}, actual[64] = {0};
    object_check(fgetattrlist(original, &list, expected, sizeof(expected), flags) == 0,
        "descriptor reuse reference succeeds");
    observe(NULL, NULL);
    observation.pin = original;
    observation.replacement = replacement;
    int result = fgetattrlist(original, &list, actual, sizeof(actual), flags);
    observation.active = 0;
    object_check(result == 0 && observation.changed && same_record(expected, actual, sizeof(actual)),
        "closing and reusing borrowed descriptor after pinning cannot redirect the record");
    object_check(observation.closes == 1 && fcntl(original, F_GETFD) >= 0 &&
        fcntl(replacement, F_GETFD) >= 0, "pin is released without closing either caller descriptor");
    struct stat first, second;
    object_check(fstat(original, &first) == 0 && fstat(replacement, &second) == 0 &&
        first.st_ino == second.st_ino, "borrowed descriptor really was reused during the query");
    close(original);
    close(replacement);
    if (unlink(path) != 0 || unlink(alternate) != 0) fixture_abort();

    original = make_metadata_file(path, 0);
    memset(actual, 0x5a, sizeof(actual));
    memcpy(expected, actual, sizeof(actual));
    observe(NULL, NULL);
    observation.pin = original;
    observation.fail_pin = 1;
    result = fgetattrlist(original, &list, actual, sizeof(actual), flags);
    observation.active = 0;
    object_check(result == -1 && errno == EMFILE && observation.closes == 0 &&
        memcmp(expected, actual, sizeof(actual)) == 0 && fcntl(original, F_GETFD) >= 0,
        "pin allocation failure preserves output and borrowed descriptor without fallback");
    observe(path, retired);
    observation.fail_resolve = 1;
    result = getattrlist(path, &list, actual, sizeof(actual), flags);
    observation.active = 0;
    object_check(result == -1 && errno == EMFILE && observation.closes == 0 &&
        memcmp(expected, actual, sizeof(actual)) == 0,
        "resolver allocation failure preserves output without pathname fallback");
    observe(path, retired);
    observation.fail_stat = 1;
    result = getattrlist(path, &list, actual, sizeof(actual), flags);
    observation.active = 0;
    object_check(result == -1 && errno == EIO && memcmp(expected, actual, sizeof(actual)) == 0,
        "native metadata failure preserves caller output and its error");
    object_check(observation.closes == 1 && fcntl(observation.object, F_GETFD) == -1 && errno == EBADF,
        "native metadata failure releases its held object");
    memset(actual, 0x5a, sizeof(actual));
    observe(path, retired);
    observation.after_stat = 1;
    result = getattrlist(path, &list, actual, 3, flags);
    observation.active = 0;
    object_check(result == -1 && errno == ERANGE && observation.closes == 1 &&
        memcmp(expected, actual, sizeof(actual)) == 0,
        "late packing error leaves output unchanged and releases the held object");
    close(original);
    if (unlink(path) != 0 || unlink(retired) != 0) fixture_abort();

    if (mkdir(path, 0700) != 0) fixture_abort();
    original = open(path, O_RDONLY | O_DIRECTORY);
    int inside = openat(original, "child", O_CREAT | O_EXCL | O_RDWR, 0600);
    if (inside < 0) fixture_abort();
    close(inside);
    struct attrlist directory_list = { .bitmapcount = ATTR_BIT_MAP_COUNT,
        .commonattr = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_OBJTYPE | 0x02000000U, .dirattr = 2 };
    object_check(fgetattrlist(original, &directory_list, expected, sizeof(expected), 0) == 0,
        "directory reference succeeds");
    observe(path, retired);
    observation.directory = 1;
    result = getattrlist(path, &directory_list, actual, sizeof(actual), 0);
    observation.active = 0;
    object_check(result == 0 && observation.changed && same_record(expected, actual, sizeof(actual)),
        "directory count uses the held directory after filename replacement");
    object_check(observation.closes == 1, "directory count releases its query object");
    if (unlinkat(original, "child", 0) != 0) fixture_abort();
    close(original);
    if (rmdir(path) != 0 || rmdir(retired) != 0) fixture_abort();

    original = make_metadata_file(path, 0);
    struct attrlist path_list = { .bitmapcount = ATTR_BIT_MAP_COUNT,
        .commonattr = ATTR_CMN_RETURNED_ATTRS | 0x08000000U };
    observe(path, retired);
    result = getattrlist(path, &path_list, actual, sizeof(actual), 0);
    observation.active = 0;
    const char* reference = (const char*)actual + 24;
    int32_t offset;
    memcpy(&offset, reference, sizeof(offset));
    // Compare guest namespace spellings through the existing descriptor-path
    // API; the native "/" fixture may use its host-export alias.
    char expected_path[4096];
    struct vchroot_fdpath_args expected_name = {
        .fd = original, .path = expected_path, .maxlen = sizeof(expected_path) };
    int named = vchroot_fdpath(&expected_name);
    object_check(result == 0 && observation.changed && (actual[1] & 0x08000000U) &&
        named == 0 && offset == 8 && strcmp(reference + offset, expected_path) == 0,
        "full path is obtained from the held renamed object");
    close(original);
    if (unlink(path) != 0 || unlink(retired) != 0) fixture_abort();

    original = make_metadata_file(path, 0);
    if (symlink("item", alternate) != 0) fixture_abort();
    struct attrlist link_list = { .bitmapcount = ATTR_BIT_MAP_COUNT,
        .commonattr = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_FNDRINFO,
        .fileattr = ATTR_FILE_RSRCLENGTH };
    memset(actual, 0x5a, sizeof(actual));
    result = getattrlist(alternate, &link_list, actual, sizeof(actual), FSOPT_NOFOLLOW | FSOPT_PACK_INVAL_ATTRS);
    unsigned char empty[40] = {0};
    object_check(result == 0 && actual[0] == 64 && memcmp((char*)actual + 24, empty, 40) == 0,
        "held symlink never substitutes target FinderInfo or resource fork");
    object_check(lseek(original, 3, SEEK_SET) == 3 && fcntl(original, F_SETFD, FD_CLOEXEC) == 0,
        "set caller descriptor position and flags");
    object_check(fgetattrlist(original, &list, actual, sizeof(actual), 0) == 0 &&
        lseek(original, 0, SEEK_CUR) == 3 && fcntl(original, F_GETFD) == FD_CLOEXEC,
        "metadata pinning preserves caller position and descriptor flags");
    close(original);
    if (unlink(path) != 0 || unlink(alternate) != 0) fixture_abort();

    long page = sysconf(_SC_PAGESIZE);
    if (page != 4096) fixture_abort();
    char* guard = mmap(NULL, page * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (guard == MAP_FAILED || mprotect(guard + page, page, PROT_NONE) != 0) fixture_abort();
    memset(guard, 'a', page);
    object_check(getattrlist(guard, &list, actual, sizeof(actual), 0) == -1 && errno == 63,
        "nonterminated capacity-sized pathname returns Darwin ENAMETOOLONG before guard");
    object_check(getattrlist(NULL, &list, actual, sizeof(actual), 0) == -1 && errno == EFAULT,
        "NULL pathname returns EFAULT");
    struct attrlist volume_list = { .bitmapcount = ATTR_BIT_MAP_COUNT,
        .commonattr = ATTR_CMN_RETURNED_ATTRS, .volattr = 0x00040000U /* UUID selects root */ };
    object_check(getattrlist(guard, &volume_list, actual, sizeof(actual), 0) == -1 && errno == 63,
        "volume-root path also uses bounded preparation");
    munmap(guard, page * 2);
    object_check(fgetattrlist(-1, &list, actual, sizeof(actual), 0) == -1 && errno == EBADF,
        "invalid borrowed descriptor is rejected before packing");
    object_check(native_fd_count() == descriptors, "queries retain no extra native descriptors");
    object_check(rmdir(directory) == 0, "private query fixture is removed");
    printf("getattrlist held object: %u checks, %u failures\n", object_checks, object_failures);
    return object_failures ? 1 : 0;
}

#ifdef DARLING_TEST_PUBLIC_DIRECTORY
#include <darling/emulation/xnu_syscall/bsd/helper/stat/readonly_guest_stat.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/common/user_memory.h>

/* The readonly-open fixture exercises the real status lookup. Supply distinct
 * fields here so a native lookup or swapped group is observable in the ABI. */
static int selected, lookup_error, copy_error, seen_flags;
int darling_readonly_attribute_status(int fd, int by_path, const char* path, int flags,
    struct darling_attribute_status* output)
{
    if (!selected) {
        *output = (struct darling_attribute_status){0};
        return 0;
    }
    if (lookup_error)
        return lookup_error;
    if (by_path ? !path || strcmp(path, "/recorded") : path || fd != 12345)
        return -EBADF;
    seen_flags = flags;
    *output = (struct darling_attribute_status){1, 301, 0x100000002ULL, 701, 702, 0100751, 16, 2};
    if (map_namespace_root)
        output->uid = output->gid = 0;
    return 0;
}
long darling_copyin_counted(void* out, const void* in, size_t count)
{
    if (copy_error == 1) return -EFAULT;
    memcpy(out, in, count);
    return count;
}
long darling_copyout_counted(void* out, const void* in, size_t count)
{
    if (copy_error == 2) --count;
    memcpy(out, in, count);
    return count;
}
static void recorded_attributes(void)
{
    selected = 1;
    struct attrlist list = { .bitmapcount = ATTR_BIT_MAP_COUNT,
        .commonattr = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_OBJTAG | ATTR_CMN_OWNERID |
            ATTR_CMN_GRPID | ATTR_CMN_ACCESSMASK };
    uint32_t expected[] = {40, list.commonattr, 0, 0, 0, 0, 16, 701, 702, 0100751};
    uint32_t data[10] = {0};
    object_check(getattrlist("/recorded", &list, data, sizeof(data), FSOPT_NOFOLLOW) == 0 &&
        seen_flags == BSD_AT_SYMLINK_NOFOLLOW && !memcmp(data, expected, sizeof(data)),
        "selected nofollow path reports one complete ownership tuple");
    memset(data, 0, sizeof(data));
    object_check(fgetattrlist(12345, &list, data, sizeof(data), 0) == 0 &&
        !memcmp(data, expected, sizeof(data)), "selected descriptor matches path");
    map_namespace_root = 1;
    expected[7] = expected[8] = 0;
    object_check(getattrlist("/recorded", &list, data, sizeof(data), 0) == 0 &&
        !memcmp(data, expected, sizeof(data)), "recorded path retains guest root IDs");
    memset(data, 0xff, sizeof(data));
    object_check(fgetattrlist(12345, &list, data, sizeof(data), 0) == 0 &&
        !memcmp(data, expected, sizeof(data)), "recorded descriptor retains guest root IDs");
    map_namespace_root = 0;
    list.commonattr = ATTR_CMN_DEVID | ATTR_CMN_OBJTYPE | 0x00040000U | 0x02000000U;
    uint32_t identity[] = {24, 301, 1, 16, 2, 1};
    object_check(getattrlist("/recorded", &list, data, sizeof(data), 0) == 0 &&
        seen_flags == 0 && !memcmp(data, identity, sizeof(identity)),
        "selected device, type, flags and wide file ID");
    data[1] = 43;
    object_check(fgetattrlist(12345, &list, data, 4, 0) == 0 && data[0] == 24 && data[1] == 43,
        "short attribute buffer retains full length");
    copy_error = 2;
    object_check(fgetattrlist(12345, &list, data, sizeof(data), 0) == -1 && errno == EFAULT,
        "short attribute output fails");
    copy_error = 1;
    data[0] = 42;
    object_check(fgetattrlist(12345, &list, data, sizeof(data), 0) == -1 &&
        errno == EFAULT && data[0] == 42, "failed request capture preserves output");
    copy_error = 0;
    list.commonattr = ATTR_CMN_OWNERID | ATTR_CMN_GRPID;
    list.fileattr = ATTR_FILE_LINKCOUNT;
    uint32_t links[] = {16, 701, 702, 2};
    object_check(getattrlist("/recorded", &list, data, sizeof(data), 0) == 0 &&
        !memcmp(data, links, sizeof(links)), "recorded pathname packs link count after ownership");
    list.commonattr = ATTR_CMN_RETURNED_ATTRS;
    uint32_t returned_links[] = {28, ATTR_CMN_RETURNED_ATTRS, 0, 0, ATTR_FILE_LINKCOUNT, 0, 2};
    object_check(fgetattrlist(12345, &list, data, sizeof(data), 0) == 0 &&
        !memcmp(data, returned_links, sizeof(returned_links)), "recorded descriptor returns the link count bit and value");
    list.fileattr |= ATTR_FILE_RSRCLENGTH;
    data[0] = 42;
    object_check(fgetattrlist(12345, &list, data, sizeof(data), 0) == -1 &&
        errno == 45 && data[0] == 42, "recorded links cannot mix in a native resource fork");
    list.fileattr = 0;
    list.commonattr = ATTR_CMN_NAME | ATTR_CMN_OWNERID;
    object_check(getattrlist("/recorded", &list, data, sizeof(data), 0) == -1 &&
        errno == 45 /* Darwin ENOTSUP */ && data[0] == 42, "no backing name mixed with recorded owner");
    lookup_error = -EIO;
    list.commonattr = ATTR_CMN_OWNERID;
    object_check(getattrlist("/", &list, data, sizeof(data), 0) == -1 && errno == EIO &&
        data[0] == 42, "managed failure refuses even a valid native path");
    selected = lookup_error = 0;
}
#endif

#ifdef DARLING_HELD_PATH_METADATA
static int protected_owner_fixture(void)
{
    char path[] = "/tmp/darling-attr-owner-XXXXXX";
    owner_fd = mkstemp(path);
    if (owner_fd < 0 || fchmod(owner_fd, 0600) != 0 || fstat(owner_fd, &owner_backing) != 0) fixture_abort();
    struct attrlist request = { .bitmapcount = ATTR_BIT_MAP_COUNT,
        .commonattr = ATTR_CMN_OWNERID | ATTR_CMN_GRPID | ATTR_CMN_ACCESSMASK };
    const uint32_t expected[] = {16, 601, 602, S_IFREG | 0444};
    uint32_t result[4];
    unsigned int failures_before = object_failures;
    owner_reply = 1;
    object_check(getattrlist(path, &request, result, sizeof(result), 0) == 0 &&
        !memcmp(result, expected, sizeof(result)), "pathname packs the held guest owner and group");
    object_check(fgetattrlist(owner_fd, &request, result, sizeof(result), 0) == 0 &&
        !memcmp(result, expected, sizeof(result)), "descriptor packs the same held guest owner and group");
    owner_reply = 2;
    result[0] = 42;
    object_check(fgetattrlist(owner_fd, &request, result, sizeof(result), 0) == -1 &&
        errno == EACCES && result[0] == 42, "owner refusal preserves the attribute buffer");
    owner_reply = 3;
    object_check(getattrlist(path, &request, result, sizeof(result), 0) == -1 &&
        errno == EIO && result[0] == 42, "invalid ownership preserves the attribute buffer");
    owner_reply = 1;
    request.commonattr = ATTR_CMN_ACCESSMASK;
    object_check(fgetattrlist(owner_fd, &request, result, sizeof(result), 0) == 0 &&
        result[0] == 8 && result[1] == (S_IFREG | 0444) && owner_calls == 5,
        "mode-only requests use the held permissions and preserve the file type");
    request.commonattr = ATTR_CMN_DEVID;
    object_check(fgetattrlist(owner_fd, &request, result, sizeof(result), 0) == 0 &&
        owner_calls == 5, "device-only requests need no ownership lookup");
    request.commonattr = ATTR_CMN_ACCESSMASK | ATTR_CMN_USERACCESS;
    object_check(fgetattrlist(owner_fd, &request, result, sizeof(result), 0) == 0 &&
        result[0] == 12 && result[1] == (S_IFREG | 0444) && result[2] == (R_OK | W_OK),
        "declared mode and effective access remain independent");
    if (close(owner_fd) != 0 || unlink(path) != 0) fixture_abort();
    owner_reply = 0;
    return object_failures != failures_before;
}
#endif

int main(void)
{
    alarm(15);
    int root = open("/", O_RDONLY | O_DIRECTORY);
    if (root < 0 || __darling_vchroot(root) != 0) {
        perror("host fixture root");
        return 2;
    }
    close(root);
    int scalar_result = scalar_input_fixture();
    int native_result = getattrlist_fixture_main();
#ifdef DARLING_TEST_PUBLIC_DIRECTORY
    recorded_attributes();
#endif
    int object_result = object_binding_fixture();
#ifdef DARLING_HELD_PATH_METADATA
    if (protected_owner_fixture()) return 1;
#endif
    return native_result ? native_result : scalar_result ? scalar_result : object_result;
}
