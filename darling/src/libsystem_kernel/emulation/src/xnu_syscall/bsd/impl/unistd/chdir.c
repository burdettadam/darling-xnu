#include <darling/emulation/xnu_syscall/bsd/impl/unistd/chdir.h>
#include <string.h>

#include <darling/emulation/other/mach/lkm.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/common/bsdthread/per_thread_wd.h>

#if defined(DARLING_TEST_CWD_DISPATCH) && !defined(VARIANT_DYLD)
#include <darling/emulation/linux_premigration/elfcalls_wrapper.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_guest_cwd.h>
#include <darlingserver/readonly-filesystem-protocol.h>
#define LINUX_SC_PAGESIZE 30
#endif

static long native_chdir(const char* path)
{
	int ret;
	struct vchroot_expand_args vc;

	vc.flags = VCHROOT_FOLLOW;
	vc.dfd = get_perthread_wd();
	
	strcpy(vc.path, path);

	ret = vchroot_expand(&vc);
	if (ret < 0)
		return errno_linux_to_bsd(ret);

	ret = LINUX_SYSCALL(__NR_chdir, vc.path);
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}

long sys_chdir(const char* path)
{
#if defined(DARLING_TEST_CWD_DISPATCH) && !defined(VARIANT_DYLD)
	return darling_readonly_chdir_dispatch_bsd(path, (size_t)native_sysconf(LINUX_SC_PAGESIZE),
		DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR, native_chdir);
#else
	return native_chdir(path);
#endif
}
