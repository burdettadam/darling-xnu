#ifndef DARLING_EMULATION_STAT_HELD_OWNER_H
#define DARLING_EMULATION_STAT_HELD_OWNER_H

#include <stdint.h>

struct darling_held_owner {
	uint32_t bound, uid, gid;
};

#if defined(DARLING_MANAGED_PATH_STAT) && !defined(VARIANT_DYLD)
#include <sys/errno.h>
#include <darling/emulation/conversion/errno.h>
#include <darlingserver/rpc.h>
#endif

static inline int darling_stat_owner_type(unsigned int native_mode)
{
#if defined(DARLING_MANAGED_PATH_STAT) && !defined(VARIANT_DYLD)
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
static inline int darling_stat_held_owner(int fd, struct darling_held_owner* owner)
{
	*owner = (struct darling_held_owner){0};
#if defined(DARLING_MANAGED_PATH_STAT) && !defined(VARIANT_DYLD)
	int ret = dserver_rpc_legacy_held_owner(fd, &owner->bound, &owner->uid, &owner->gid);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	if (ret > 0 || owner->bound > 1 || (!owner->bound && (owner->uid || owner->gid)) ||
			owner->uid == UINT32_MAX || owner->gid == UINT32_MAX)
		return -EIO;
#else
	(void)fd;
#endif
	return 0;
}

#endif
