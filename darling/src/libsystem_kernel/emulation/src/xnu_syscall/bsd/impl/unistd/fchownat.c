#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fchownat.h>

#include <sys/errno.h>
#include <sys/stat.h>

#include <darling/emulation/xnu_syscall/bsd/impl/stat/fstatat.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/ownership.h>
#include <darling/emulation/conversion/common_at.h>

long sys_fchownat(int fd, const char* path, int uid, int gid, int flag)
{
	(void)gid;
	/* Do not silently discard traversal restrictions through the generic
	 * at-flags converter. Only the documented no-follow option is supported. */
	if (flag & ~BSD_AT_SYMLINK_NOFOLLOW)
		return -EINVAL;
	/* The shared resolver accepts an empty name as cwd. fchownat has no
	 * empty-path extension here; pathname access otherwise remains in stat. */
	if (path && !path[0])
		return -ENOENT;
	/* Preserve target validation before the necessary owner-request check.
	 * Discard the stat payload; guest ownership and mutation authorization
	 * still require the shared object-authority implementation. */
	darling_stat64_t ignored;
	long result = sys_fstatat64(fd, path, &ignored, flag);
	return result < 0 ? result : ownership_check_owner_request((uint32_t)uid);
}
