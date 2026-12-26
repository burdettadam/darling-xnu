#ifndef GETATTRLIST_BASIC_METADATA_HOST_H
#define GETATTRLIST_BASIC_METADATA_HOST_H

#include <stddef.h>
#include <stdint.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/xattr/getattrlist.h>

/* Public sys/attr.h ABI used by the same fixture on a Linux host. */
#define attrlist xnu_attrlist
typedef struct {
    uint32_t commonattr, volattr, dirattr, fileattr, forkattr;
} attribute_set_t;
typedef struct {
    int32_t attr_dataoffset;
    uint32_t attr_length;
} attrreference_t;

#define ATTR_BIT_MAP_COUNT 5
#define ATTR_CMN_NAME 0x00000001U
#define ATTR_CMN_DEVID 0x00000002U
#define ATTR_CMN_OBJTYPE 0x00000008U
#define ATTR_CMN_OBJTAG 0x00000010U
#define ATTR_CMN_OBJID 0x00000020U
#define ATTR_CMN_FNDRINFO 0x00004000U
#define ATTR_CMN_OWNERID 0x00008000U
#define ATTR_CMN_GRPID 0x00010000U
#define ATTR_CMN_ACCESSMASK 0x00020000U
#define ATTR_CMN_USERACCESS 0x00200000U
#define ATTR_CMN_RETURNED_ATTRS 0x80000000U
#define ATTR_FILE_LINKCOUNT 0x00000001U
#define ATTR_FILE_RSRCLENGTH 0x00001000U
#define FSOPT_NOFOLLOW 0x00000001U
#define FSOPT_PACK_INVAL_ATTRS 0x00000008U

/* Linux aliases ENOTSUP to EOPNOTSUPP; Darwin's ENOTSUP is separately 45. */
#define ATTRIBUTE_ERRNO(error) ((error) == ENOTSUP ? 45 : errno_linux_to_bsd(error))
#define ATTRIBUTE_FSETXATTR(fd, name, data, length) \
    fsetxattr(fd, "user." name, data, length, 0)
#define ATTRIBUTE_CHECK_NATIVE_METADATA 1

int getattrlist(const char*, struct attrlist*, void*, size_t, unsigned long);
int fgetattrlist(int, struct attrlist*, void*, size_t, unsigned long);

#endif
