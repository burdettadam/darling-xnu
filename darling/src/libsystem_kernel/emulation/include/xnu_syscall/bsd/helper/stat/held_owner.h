#ifndef DARLING_EMULATION_STAT_HELD_OWNER_H
#define DARLING_EMULATION_STAT_HELD_OWNER_H

#include <stdint.h>
#include <darling/emulation/conversion/stat/common.h>

struct darling_held_owner {
	uint32_t bound, uid, gid, permissions;
};

#if defined(DARLING_HELD_PATH_METADATA) && !defined(VARIANT_DYLD)
#include <sys/errno.h>
#include <darling/emulation/conversion/errno.h>
#include <darlingserver/rpc.h>
#endif

static inline int darling_stat_owner_type(unsigned int native_mode)
{
#if defined(DARLING_HELD_PATH_METADATA) && !defined(VARIANT_DYLD)
	// Only regular files, directories and symlinks have installation records.
	switch (native_mode & 0170000) {
		case 0100000:
		case 0040000:
		case 0120000:
			return 1;
		default:
			return 0;
	}
#else
	(void)native_mode;
	return 0;
#endif
}

// The caller holds the descriptor through native observation and this lookup.
static inline int darling_stat_held_owner(int fd, struct linux_stat* native, struct darling_held_owner* owner)
{
	*owner = (struct darling_held_owner){0};
#if defined(DARLING_HELD_PATH_METADATA) && !defined(VARIANT_DYLD)
	int ret = dserver_rpc_legacy_held_owner(fd, &owner->bound, &owner->uid, &owner->gid, &owner->permissions);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	if (ret > 0 || owner->bound > 1 || owner->permissions > 07777 ||
			(!owner->bound && (owner->uid || owner->gid || owner->permissions)) ||
			owner->uid == UINT32_MAX || owner->gid == UINT32_MAX)
		return -EIO;
	if (owner->bound)
		native->st_mode = (native->st_mode & ~07777u) | owner->permissions;
#else
	(void)native;
	(void)fd;
#endif
	return 0;
}

#endif
