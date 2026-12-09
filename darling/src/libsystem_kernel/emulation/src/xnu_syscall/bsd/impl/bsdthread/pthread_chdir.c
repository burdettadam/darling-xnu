#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/pthread_chdir.h>

#include <stddef.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/other/mach/lkm.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/open.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>
#include <darling/emulation/common/bsdthread/per_thread_wd.h>

#if defined(DARLING_TEST_CWD_DISPATCH) && !defined(VARIANT_DYLD)
#include <darling/emulation/linux_premigration/elfcalls_wrapper.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_guest_cwd.h>
#include <darlingserver/readonly-filesystem-protocol.h>
#define LINUX_SC_PAGESIZE 30
#endif

static long native_pthread_chdir(const char* path)
{
	int newfd, oldfd;

	newfd = sys_open_nocancel(path, BSD_O_RDONLY | BSD_O_DIRECTORY | BSD_O_CLOEXEC, 0);
	if (newfd < 0)
		return newfd;

	oldfd = get_perthread_wd();
	if (oldfd != LINUX_AT_FDCWD)
		close_internal(oldfd);

	set_perthread_wd(newfd);
	return 0;
}

long sys_pthread_chdir(const char* path)
{
#if defined(DARLING_TEST_CWD_DISPATCH) && !defined(VARIANT_DYLD)
	return darling_readonly_chdir_dispatch_bsd(path, (size_t)native_sysconf(LINUX_SC_PAGESIZE),
		DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CHDIR, native_pthread_chdir);
#else
	return native_pthread_chdir(path);
#endif
}
