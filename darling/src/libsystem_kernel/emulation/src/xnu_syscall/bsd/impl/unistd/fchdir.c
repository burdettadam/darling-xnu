#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fchdir.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

#if defined(DARLING_TEST_CWD_DISPATCH) && !defined(VARIANT_DYLD)
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_descriptor.h>
#endif

long sys_fchdir(int fd)
{
	int ret;

#if defined(DARLING_TEST_CWD_DISPATCH) && !defined(VARIANT_DYLD)
	ret = darling_readonly_native_path();
	if (ret)
		return errno_linux_to_bsd(ret);
#endif
	ret = LINUX_SYSCALL1(__NR_fchdir, fd);
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}
