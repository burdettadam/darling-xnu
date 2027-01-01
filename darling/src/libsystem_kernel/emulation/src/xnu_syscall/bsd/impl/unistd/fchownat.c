#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fchownat.h>

#include <sys/errno.h>
#include <sys/stat.h>
#if defined(DARLING_SUPERVISED_FORK) && !defined(VARIANT_DYLD)
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_descriptor.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/fstat.h>
int qualification_replica_slot = -1;
static bool same_replica(const darling_stat64_t* before, const darling_stat64_t* current, unsigned owner)
{
	return current->st_dev == before->st_dev && current->st_ino == before->st_ino &&
		current->st_rdev == before->st_rdev && S_ISCHR(current->st_mode) &&
		current->st_mode == before->st_mode && current->st_nlink &&
		current->st_uid == owner && current->st_gid == before->st_gid;
}
#endif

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
	if (!result && managed_terminal) {
#if defined(DARLING_SUPERVISED_FORK) && !defined(VARIANT_DYLD)
		if (uid == -1 && gid == -1) return -EOPNOTSUPP;
		/* Private acceptance assertion, require both guest stat paths to
		 * report the new owner while preserving group and object identity. */
		int replica = __atomic_load_n(&qualification_replica_slot, __ATOMIC_ACQUIRE);
		darling_stat64_t opened, named;
		if (replica < 3 || uid != 0 || gid != -1 || !target.st_uid ||
			sys_fstat64(replica, &opened) || !same_replica(&target, &opened, target.st_uid))
			return -ESTALE;
		uint32_t owner = UINT32_MAX;
		int error = darling_terminal_owner(target.st_rdev, (uint32_t)target.st_dev,
			target.st_ino, (uint32_t)uid, (uint32_t)gid, &owner);
		if (error) return errno_linux_to_bsd(error);
		if (owner != (uint32_t)uid || sys_fstatat64(fd, path, &named, flag) ||
			!same_replica(&target, &named, owner)) return -EIO;
		if (sys_fstat64(replica, &opened) || !same_replica(&target, &opened, owner))
			return -EBADF;
		return 0;
#else
		return -EOPNOTSUPP;
#endif
	}
	return result;
}
