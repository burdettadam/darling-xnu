#include <darling/emulation/xnu_syscall/bsd/impl/unistd/faccessat.h>

#include <sys/errno.h>

#include <darling/emulation/other/mach/lkm.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>

#if defined(DARLING_TEST_PUBLIC_PATH_QUERIES) && !defined(VARIANT_DYLD)
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_guest_path.h>
#include <darling/emulation/linux_premigration/elfcalls_wrapper.h>
#define LINUX_SC_PAGESIZE 30
#endif

static long native_faccessat(int fd, const char* filename, int amode, int flag)
{
	int ret;

	struct vchroot_expand_args vc;
	int linux_flags = 0;

	if (flag & ~(BSD_AT_SYMLINK_NOFOLLOW | BSD_AT_EACCESS | BSD_AT_SYMLINK_NOFOLLOW_ANY |
		BSD_AT_RESOLVE_BENEATH))
		return -EINVAL;

	// XNU reports a bad path pointer as EFAULT (Darwin's libsystem calls access(NULL, 0))
	if (filename == 0)
		return -EFAULT;

	/* The documented access modes are F_OK (0), R_OK (4), W_OK (2), X_OK
	 * (1). Do not silently erase restrictions supported by other *at calls. */
	if (amode & ~7)
		return -EINVAL;
	ret = vchroot_prepare(&vc, atfd(fd), filename,
		((flag & (BSD_AT_SYMLINK_NOFOLLOW | BSD_AT_SYMLINK_NOFOLLOW_ANY)) ? 0 : VCHROOT_FOLLOW) |
		atflags_bsd_to_vchroot(flag));
	if (ret < 0)
		return errno_linux_to_bsd(ret);


	ret = vchroot_expand(&vc);
	if (ret < 0)
		return errno_vchroot_to_bsd(ret);
	vchroot_rebase_beneath(&vc);

	if (flag & (BSD_AT_SYMLINK_NOFOLLOW | BSD_AT_SYMLINK_NOFOLLOW_ANY))
		linux_flags |= LINUX_AT_SYMLINK_NOFOLLOW;
	if (flag & BSD_AT_EACCESS)
		linux_flags |= 0x200; /* Linux AT_EACCESS; operation-specific, not REMOVEDIR. */
	if (linux_flags) {
		/* The raw faccessat ABI has only three arguments. faccessat2 (439
		 * on Linux x86_64/i386/ARM64) is required for these flags. Keep the
		 * pathname so native search checks still include its ancestors. */
		ret = LINUX_SYSCALL(439, vc.dfd, vc.path, amode, linux_flags);
		if (ret == -38 /* Linux ENOSYS */)
			return -ENOTSUP;
	} else {
		ret = LINUX_SYSCALL(__NR_faccessat, vc.dfd, vc.path, amode);
	}

	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}

long sys_faccessat(int fd, const char* filename, int amode, int flag)
{
#if defined(DARLING_TEST_PUBLIC_PATH_QUERIES) && !defined(VARIANT_DYLD)
	return darling_readonly_access_dispatch_bsd(fd, filename, native_sysconf(LINUX_SC_PAGESIZE),
		amode, flag, native_faccessat);
#else
	return native_faccessat(fd, filename, amode, flag);
#endif
}
