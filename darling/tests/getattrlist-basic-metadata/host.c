/* Native boundary for the real getattrlist adapters; no attribute packing is
 * implemented here. See README.md for the parts this fixture does not cover. */
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "host.h"
#include <darling/emulation/xnu_syscall/bsd/impl/xattr/getattrlist.h>
#include <darling/emulation/xnu_syscall/bsd/impl/xattr/fgetattrlist.h>

extern int __darling_vchroot(int fd);
extern int getattrlist_fixture_main(void);

static int synthetic_stat;
static const uint32_t scalar_values[] = { 0x13579bdf, 0x2468ace0, S_IFREG | 06751 };

long linux_syscall(long a1, long a2, long a3, long a4, long a5, long a6, int nr)
{
    long result = syscall(nr, a1, a2, a3, a4, a5, a6);
    /* A separate input vector distinguishes owner/group even when the host
     * IDs match. The ordinary live-file run never enables this substitution. */
    if (result == 0 && synthetic_stat && (nr == SYS_fstat || nr == SYS_newfstatat)) {
        struct stat* st = (struct stat*)(nr == SYS_fstat ? a2 : a3);
        st->st_uid = scalar_values[0];
        st->st_gid = scalar_values[1];
        st->st_mode = scalar_values[2];
    }
    return result < 0 ? -errno : result;
}

long close_internal(int fd)
{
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
    abort();
}

long guest_mount_volume_name(const char* path, char* name, size_t size)
{
    (void)path; (void)name; (void)size;
    abort();
}

long mount_table_lookup(const char* path, char* mount, size_t mount_size,
    char* type, size_t type_size, char* source, size_t source_size)
{
    (void)path; (void)mount; (void)mount_size; (void)type; (void)type_size;
    (void)source; (void)source_size;
    abort();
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
    synthetic_stat = 0;
    if (close(fd) != 0 || unlink(path) != 0) ++failures;
    printf("getattrlist synthetic stat input: %u checks, %u failures\n", checks, failures);
    return failures ? 1 : 0;
}

int main(void)
{
    int root = open("/", O_RDONLY | O_DIRECTORY);
    if (root < 0 || __darling_vchroot(root) != 0) {
        perror("host fixture root");
        return 2;
    }
    close(root);
    int scalar_result = scalar_input_fixture();
    int native_result = getattrlist_fixture_main();
    return native_result ? native_result : scalar_result;
}
