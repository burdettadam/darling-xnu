#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/pthread_fchdir.h>

#include <stddef.h>
#include <sys/fcntl.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/other/mach/lkm.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/open.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/fcntl.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/dup.h>
#include <darling/emulation/common/bsdthread/per_thread_wd.h>

#if defined(DARLING_TEST_CWD_DISPATCH) && !defined(VARIANT_DYLD)
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_guest_cwd.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_descriptor.h>
#endif

static long native_pthread_fchdir(int newfd)
{
	int fd = get_perthread_wd();

	if (fd != LINUX_AT_FDCWD)
		close_internal(fd);

	if (newfd == -1)
		newfd = LINUX_AT_FDCWD; // return to per-process wd
	else
	{
		newfd = sys_dup(newfd);
		if (newfd < 0)
			return newfd;
		sys_fcntl_nocancel(newfd, F_SETFD, FD_CLOEXEC);
	}

	set_perthread_wd(newfd);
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
