#include <darling/emulation/xnu_syscall/bsd/impl/unistd/readlinkat.h>

#include <darling/emulation/other/mach/lkm.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/readlink.h>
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

extern __SIZE_TYPE__ strlen(const char* str);
extern char* (strcpy)(char* dst, const char* src);

static long native_readlinkat(int fd, const char* path, char* buf, __SIZE_TYPE__ count)

{
	long ret;
	struct vchroot_expand_args vc;

	vc.flags = 0;
	vc.dfd = atfd(fd);
	
	strcpy(vc.path, path);

	ret = vchroot_expand(&vc);
	if (ret < 0)
		return errno_linux_to_bsd(ret);

	ret = LINUX_SYSCALL(__NR_readlinkat, vc.dfd, vc.path, buf, count);
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}

long sys_readlinkat(int fd, const char* path, char* buf, __SIZE_TYPE__ count)
{
#if defined(DARLING_TEST_PUBLIC_PATH_QUERIES) && !defined(VARIANT_DYLD)
	return darling_readonly_readlink_dispatch_bsd(fd, path, native_sysconf(LINUX_SC_PAGESIZE),
		buf, count, native_readlinkat);
#else
	return native_readlinkat(fd, path, buf, count);
#endif
}
