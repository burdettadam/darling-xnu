#include <sys/errno.h>
#include <stddef.h>
#include <stdint.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/file_metadata.h>

extern void *memcpy(void *dest, const void *src, __SIZE_TYPE__ n);
extern long close_internal(int fd);

#define ATTR_BIT_MAP_COUNT 5

#define ATTR_CMN_CRTIME 0x200
#define ATTR_CMN_MODTIME 0x400
#define ATTR_CMN_CHGTIME 0x800
#define ATTR_CMN_ACCTIME 0x1000
#define ATTR_CMN_ACCESSMASK 0x20000
#define ATTR_CMN_EXTENDED_SECURITY 0x400000
#define ATTR_CMN_UUID 0x800000
#define ATTR_CMN_GRPUUID 0x1000000

// Only what is applied is accepted, everything else is EINVAL like an attribute that cannot be set: the access mask and
// the modification and access times, and the file's ACL and owner/group GUIDs as far as there is nothing to set:
// Linux files here have no ACL and no GUIDs of their own, so "no ACL" and "no GUID" are already what the file has
// (see setattrlist_check_security()). The other attributes macOS can set (creation time, change time, backup time,
// Finder info, owner, group, flags) are not applied.
#define COMMON_SUPPORTED (ATTR_CMN_MODTIME|ATTR_CMN_ACCTIME|ATTR_CMN_ACCESSMASK|ATTR_CMN_EXTENDED_SECURITY|ATTR_CMN_UUID|ATTR_CMN_GRPUUID)
#define VOLUME_SUPPORTED 0
#define DIR_SUPPORTED 0
#define FILE_SUPPORTED 0
#define FORK_SUPPORTED 0

#define FSOPT_NOFOLLOW 1

// struct kauth_filesec of the ATTR_CMN_EXTENDED_SECURITY value: a magic number, the GUIDs of the owner and the group
// (null: not set), and the ACL: the number of entries (KAUTH_FILESEC_NOACL: none) and flags, then the entries
// of 24 bytes each (a GUID, flags and rights).
#define KAUTH_FILESEC_MAGIC 0x012CC16DU
#define KAUTH_FILESEC_NOACL 0xffffffffU
#define KAUTH_FILESEC_HEADER_SIZE 44
#define KAUTH_ACE_SIZE 24

static int setattrlist_guid_is_null(const unsigned char* guid)
{
	for (int i = 0; i < 16; i++)
		if (guid[i])
			return 0;
	return 1;
}

// Checks an ATTR_CMN_EXTENDED_SECURITY, ATTR_CMN_UUID or ATTR_CMN_GRPUUID value that is still to be set. macOS 26.7.3
// accepts a filesec without an ACL (KAUTH_FILESEC_NOACL or no entries), with entries, and null GUIDs; it refuses with
// EINVAL a wrong magic number, an empty or too short reference, a reference that does not lie in the buffer, and more
// entries than the data holds, and a GUID that is not null with EPERM (not as root). A file here has no ACL and no
// GUIDs, which is what an empty ACL or a null GUID asks for, so those are accepted. ACL entries cannot be kept:
// ENOTSUP (macOS applies them).
static int setattrlist_check_security(const char* value, int is_reference, const char* buffer, __SIZE_TYPE__ bufferSize)
{
	if (!is_reference)
		return setattrlist_guid_is_null((const unsigned char*) value) ? 0 : -EPERM;

	int32_t offset;
	uint32_t length;
	memcpy(&offset, value, 4);
	memcpy(&length, value + 4, 4);
	if (length < KAUTH_FILESEC_HEADER_SIZE)
		return -EINVAL;
	// the reference's offset is from the reference itself
	int64_t start = (int64_t)(value - buffer) + (int64_t) offset;
	if (start < 0 || (uint64_t) start > bufferSize || length > bufferSize - (uint64_t) start)
		return -EINVAL;

	const unsigned char* filesec = (const unsigned char*) buffer + start;
	uint32_t magic, entries;
	memcpy(&magic, filesec, 4);
	memcpy(&entries, filesec + 36, 4);
	if (magic != KAUTH_FILESEC_MAGIC)
		return -EINVAL;
	if (entries != KAUTH_FILESEC_NOACL && entries > (length - KAUTH_FILESEC_HEADER_SIZE) / KAUTH_ACE_SIZE)
		return -EINVAL;
	if ((entries != KAUTH_FILESEC_NOACL && entries != 0) || !setattrlist_guid_is_null(filesec + 4) ||
		!setattrlist_guid_is_null(filesec + 20))
		return -ENOTSUP;
	return 0;
}

// The packed request can be only four-byte aligned. Copy scalars into local
// storage and validate every requested field before the first native write.
// Linux's UTIME_NOW/OMIT encodings are not setattrlist timestamp values.
static int setattrlist_time_valid(const struct darling_metadata_timespec* time)
{
	return time->tv_nsec >= 0 && time->tv_nsec < 1000000000;
}

long
FUNC_NAME(int fd,
#if HAS_PATH
const char* path,
#endif
struct xnu_attrlist* alist, void *attributeBuffer, __SIZE_TYPE__ bufferSize, unsigned long options)
{
	if (!alist)
		return -EFAULT;
	struct xnu_attrlist attributes = *alist;
	if (attributes.bitmapcount != ATTR_BIT_MAP_COUNT || (options & ~FSOPT_NOFOLLOW))
		return -EINVAL;
	if ((attributes.commonattr & ~COMMON_SUPPORTED) || attributes.volattr || attributes.dirattr ||
		attributes.fileattr || attributes.forkattr)
		return -EINVAL;

	uint32_t common = attributes.commonattr;
	if (common && !attributeBuffer)
		return -EFAULT;
	__SIZE_TYPE__ required = 0;
	if (common & ATTR_CMN_MODTIME) required += sizeof(struct darling_metadata_timespec);
	if (common & ATTR_CMN_ACCTIME) required += sizeof(struct darling_metadata_timespec);
	if (common & ATTR_CMN_ACCESSMASK) required += 4;
	if (common & ATTR_CMN_EXTENDED_SECURITY) required += 8;
	if (common & ATTR_CMN_UUID) required += 16;
	if (common & ATTR_CMN_GRPUUID) required += 16;
	if (required > bufferSize)
		return -EINVAL;

	struct darling_metadata_timespec times[2] = {
		{ 0, DARLING_METADATA_UTIME_OMIT }, { 0, DARLING_METADATA_UTIME_OMIT }
	};
	uint32_t permissions = 0;
	const char* buffer = attributeBuffer;
	__SIZE_TYPE__ offset = 0;
	if (common & ATTR_CMN_MODTIME) {
		memcpy(&times[1], buffer + offset, sizeof(times[1]));
		if (!setattrlist_time_valid(&times[1])) return -EINVAL;
		offset += sizeof(times[1]);
	}
	if (common & ATTR_CMN_ACCTIME) {
		memcpy(&times[0], buffer + offset, sizeof(times[0]));
		if (!setattrlist_time_valid(&times[0])) return -EINVAL;
		offset += sizeof(times[0]);
	}
	if (common & ATTR_CMN_ACCESSMASK) {
		memcpy(&permissions, buffer + offset, sizeof(permissions));
		offset += sizeof(permissions);
	}
	if (common & ATTR_CMN_EXTENDED_SECURITY) {
		int result = setattrlist_check_security(buffer + offset, 1, buffer, bufferSize);
		if (result < 0) return result;
		offset += 8;
	}
	if (common & ATTR_CMN_UUID) {
		int result = setattrlist_check_security(buffer + offset, 0, buffer, bufferSize);
		if (result < 0) return result;
		offset += 16;
	}
	if (common & ATTR_CMN_GRPUUID) {
		int result = setattrlist_check_security(buffer + offset, 0, buffer, bufferSize);
		if (result < 0) return result;
	}

#if HAS_PATH
	unsigned int follow = (options & FSOPT_NOFOLLOW) ? 0 : VCHROOT_FOLLOW;
	struct vchroot_expand_args vc;
	int object = vchroot_prepare(&vc, atfd(fd), path, follow);
	if (object >= 0)
		object = vchroot_resolve(&vc, follow);
#else
	int object = darling_metadata_pin(fd);
#endif
	if (object < 0)
		return darling_metadata_result_to_bsd(object);

	// Do not apply timestamps before discovering that the requested symlink
	// mode cannot be stored. Native permission/I/O failures can still leave a
	// partial request: these operations provide no multi-attribute transaction.
	long result = 0;
	if (common & ATTR_CMN_ACCESSMASK)
		result = darling_metadata_mode_supported(object);
	if (result >= 0 && (common & (ATTR_CMN_MODTIME | ATTR_CMN_ACCTIME)))
		result = darling_metadata_utimens(object, times);
	if (result >= 0 && (common & ATTR_CMN_ACCESSMASK))
		result = darling_metadata_chmod(object, permissions);
	close_internal(object);
	return darling_metadata_result_to_bsd(result);
}
