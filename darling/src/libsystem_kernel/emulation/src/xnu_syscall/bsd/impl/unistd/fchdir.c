#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fchdir.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

#if defined(DARLING_TEST_CWD_DISPATCH) && !defined(VARIANT_DYLD)
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_descriptor.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_guest_cwd.h>
#endif

static long native_fchdir(int fd)
{
	int ret = LINUX_SYSCALL1(__NR_fchdir, fd);
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}

long sys_fchdir(int fd)
{
#if defined(DARLING_TEST_PUBLIC_DIRECTORY) && !defined(VARIANT_DYLD)
	return darling_readonly_fchdir_dispatch_bsd(fd,
		DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR, native_fchdir);
#elif defined(DARLING_TEST_CWD_DISPATCH) && !defined(VARIANT_DYLD)
	int ret = darling_readonly_native_path();
	if (ret)
		return errno_linux_to_bsd(ret);
#endif
	return native_fchdir(fd);
}
