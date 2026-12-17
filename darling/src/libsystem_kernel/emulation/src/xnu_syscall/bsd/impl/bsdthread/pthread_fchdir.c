#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/pthread_fchdir.h>

#include <stddef.h>
#include <sys/fcntl.h>
#include <sys/errno.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/other/mach/lkm.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/open.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/fcntl.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/common/bsdthread/per_thread_wd.h>

#if defined(DARLING_TEST_CWD_DISPATCH) && !defined(VARIANT_DYLD)
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_guest_cwd.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_descriptor.h>
#endif

static long native_pthread_fchdir(int newfd)
{
	int oldfd = get_perthread_wd();
	if (newfd == -1)
	{
		if (oldfd == LINUX_AT_FDCWD)
			return -EBADF;
		newfd = LINUX_AT_FDCWD;
	}
	else
	{
		// Retain the exact descriptor before checking it. A failed replacement
		// must leave the current thread directory and its descriptor intact.
		newfd = sys_fcntl_nocancel(newfd, F_DUPFD_CLOEXEC, 0);
		if (newfd < 0)
			return newfd;

		// A relative lookup of "." requires a directory. Use the same Linux
		// faccessat2 ABI as faccessat.c with X_OK and AT_EACCESS, without
		// reconstructing the directory's path or changing the process cwd.
		int result = LINUX_SYSCALL(439, newfd, ".", 1, 0x200);
		if (result < 0)
		{
			sys_close_nocancel(newfd);
			return result == -38 /* Linux ENOSYS */ ? -ENOTSUP : errno_linux_to_bsd(result);
		}
	}

	set_perthread_wd(newfd);
	// A stale slot may have been reused for the new duplicate.
	if (oldfd != LINUX_AT_FDCWD && oldfd != newfd)
		close_internal(oldfd);
	return 0;
}

#if defined(DARLING_TEST_CWD_DISPATCH) && !defined(VARIANT_DYLD)
static long native_clear(const char* unused)
{
	(void)unused;
	return native_pthread_fchdir(-1);
}
#endif

long sys_pthread_fchdir(int newfd)
{
#if defined(DARLING_TEST_CWD_DISPATCH) && !defined(VARIANT_DYLD)
	if (newfd == -1)
		return darling_readonly_chdir_dispatch_bsd(NULL, 0,
			DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CLEAR, native_clear);
#if defined(DARLING_TEST_PUBLIC_DIRECTORY)
	return darling_readonly_fchdir_dispatch_bsd(newfd,
		DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CHDIR, native_pthread_fchdir);
#else
	int result = darling_readonly_native_path();
	if (result)
		return errno_linux_to_bsd(result);
#endif
#endif
	return native_pthread_fchdir(newfd);
}
