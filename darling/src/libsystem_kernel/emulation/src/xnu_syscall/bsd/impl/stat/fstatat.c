#include <darling/emulation/xnu_syscall/bsd/impl/stat/fstatat.h>

#include <sys/errno.h>
#include <stdint.h>
#include <string.h>

#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/xnu_syscall/bsd/helper/stat/birthtime.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/bsdflags.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/other/mach/lkm.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

#if defined(DARLING_TEST_PUBLIC_DIRECTORY) && !defined(VARIANT_DYLD)
#include <darling/emulation/xnu_syscall/bsd/helper/stat/readonly_guest_stat.h>
#include <darling/emulation/linux_premigration/elfcalls_wrapper.h>
#define LINUX_SC_PAGESIZE 30
#endif

#if defined(DARLING_HELD_PATH_METADATA) && !defined(VARIANT_DYLD)
#include <darlingserver/rpc.h>
#endif

struct held_owner { uint32_t bound, uid, gid, permissions; };

// Both stat ABIs use one held object for native metadata and BSD flags. A
// pathname produced during compatibility expansion is never reopened after
// vchroot_resolve has returned its descriptor.
static int resolved_stat(int fd, const char* path, int flag,
		struct linux_stat* lstat, unsigned int* bsd_flags, struct darling_birthtime* birth, struct held_owner* owner)
{
	int ret;
	int linux_flags;
	*owner = (struct held_owner){0};

	struct vchroot_expand_args vc;
	ret = vchroot_prepare(&vc, atfd(fd), path,
		(flag & (BSD_AT_SYMLINK_NOFOLLOW | BSD_AT_SYMLINK_NOFOLLOW_ANY)) ? 0 : VCHROOT_FOLLOW);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	linux_flags = atflags_bsd_to_linux(flag);
	if (linux_flags == LINUX_AT_INVALID ||
		(linux_flags & ~(LINUX_AT_SYMLINK_NOFOLLOW | LINUX_AT_EMPTY_PATH)))
	{
		// Preserve the old precedence: expansion errors precede invalid flags,
		// while the final native lookup follows them. common_at also translates
		// flags for non-stat calls (e.g. REMOVEDIR), which fstatat rejects.
		ret = vchroot_expand(&vc);
		if (ret < 0)
			return errno_linux_to_bsd(ret);
		return -EINVAL;
	}

	int object_fd = vchroot_resolve(&vc,
		(linux_flags & LINUX_AT_SYMLINK_NOFOLLOW) ? 0 : VCHROOT_FOLLOW);
	if (object_fd < 0)
		return errno_linux_to_bsd(object_fd);

#ifdef __NR_fstat64
	ret = LINUX_SYSCALL(__NR_fstat64, object_fd, lstat);
#else
	ret = LINUX_SYSCALL(__NR_fstat, object_fd, lstat);
#endif
#if defined(DARLING_HELD_PATH_METADATA) && !defined(VARIANT_DYLD)
	if (ret == 0) {
		ret = dserver_rpc_legacy_held_owner(object_fd, &owner->bound, &owner->uid, &owner->gid, &owner->permissions);
		if (ret > 0 || (ret == 0 && (owner->bound > 1 || owner->permissions > 07777 ||
			(!owner->bound && (owner->uid || owner->gid || owner->permissions)) ||
			owner->uid == UINT32_MAX || owner->gid == UINT32_MAX))) {
			LINUX_SYSCALL(__NR_close, object_fd);
			return -EIO;
		}
		// Replace only the reported permission bits. Keep the type and
		// all other fields from the descriptor used by the server.
		if (!ret && owner->bound)
			lstat->st_mode = (lstat->st_mode & ~07777u) | owner->permissions;
	}
#endif
	if (ret == 0) {
		*bsd_flags = darling_bsdflags_applies(lstat->st_mode) ? darling_bsdflags_get_fd(object_fd) : 0;
		if (birth)
			darling_birthtime_fd(object_fd, birth);
	}
	LINUX_SYSCALL(__NR_close, object_fd);

	if (ret < 0)
		return errno_linux_to_bsd(ret);
	return 0;
}

#if defined(__aarch64__) || defined(__arm64__)
// Darwin arm64 has only the wide inode layout.
#define native_fstatat native_fstatat64
#else
static long native_fstatat(int fd, const char* path, struct stat* stat, int flag)
{
	struct linux_stat lstat;
	struct held_owner owner;
	unsigned int bsd_flags;
	int ret = resolved_stat(fd, path, flag, &lstat, &bsd_flags, NULL, &owner);
	if (ret < 0)
		return ret;
	stat_linux_to_bsd(&lstat, stat);
	if (owner.bound) stat_set_guest_owner(stat, owner.uid, owner.gid);
	stat_set_flags(stat, bsd_flags);
	return 0;
}

#endif

static long native_fstatat64(int fd, const char* path, darling_stat64_t* stat, int flag)
{
	struct linux_stat lstat;
	struct held_owner owner;
	unsigned int bsd_flags;
	struct darling_birthtime birth;
	int ret = resolved_stat(fd, path, flag, &lstat, &bsd_flags, &birth, &owner);
	if (ret < 0)
		return ret;
	stat_linux_to_bsd64(&lstat, stat);
	if (owner.bound) stat_set_guest_owner64(stat, owner.uid, owner.gid);
	stat_set_birthtime64(stat, birth.seconds, birth.nanoseconds);
	stat_set_flags64(stat, bsd_flags);
	return 0;
}

long sys_fstatat(int fd, const char* path, struct stat* stat, int flag)
{
#if defined(DARLING_TEST_PUBLIC_DIRECTORY) && !defined(VARIANT_DYLD)
	return darling_readonly_stat_at_dispatch_bsd(fd, path, (size_t)native_sysconf(LINUX_SC_PAGESIZE),
		stat, flag, native_fstatat);
#else
	return native_fstatat(fd, path, stat, flag);
#endif
}

long sys_fstatat64(int fd, const char* path, darling_stat64_t* stat, int flag)
{
#if defined(DARLING_TEST_PUBLIC_DIRECTORY) && !defined(VARIANT_DYLD)
	return darling_readonly_stat64_at_dispatch_bsd(fd, path, (size_t)native_sysconf(LINUX_SC_PAGESIZE),
		stat, flag, native_fstatat64);
#else
	return native_fstatat64(fd, path, stat, flag);
#endif
}
