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
	/* Resolving a managed PTY for metadata does not provide an
	 * authority to change its owner or group. Preserve denial precedence. */
	darling_stat64_t target;
	bool managed_terminal = false;
	long result = darling_fstatat64_classified(fd, path, &target, flag, &managed_terminal);
	if (result < 0)
		return result;
	result = ownership_check_owner_request((uint32_t)uid);
	if (!result && managed_terminal)
		return -EOPNOTSUPP;
	return result;
}
