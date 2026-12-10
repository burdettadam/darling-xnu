#include <darling/emulation/xnu_syscall/bsd/impl/unistd/access.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/faccessat.h>
#include <darling/emulation/common/bsdthread/per_thread_wd.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/conversion/common_at.h>

long sys_access(const char* filename, int amode)
{
#if defined(DARLING_TEST_PUBLIC_PATH_QUERIES) && !defined(VARIANT_DYLD)
	return sys_faccessat(BSD_AT_FDCWD, filename, amode, 0);
#else
	return sys_faccessat(get_perthread_wd(), filename, amode, 0);
#endif
}
