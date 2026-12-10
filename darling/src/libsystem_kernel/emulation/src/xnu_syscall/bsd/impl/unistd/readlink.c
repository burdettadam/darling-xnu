#include <darling/emulation/xnu_syscall/bsd/impl/unistd/readlink.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/readlinkat.h>
#include <darling/emulation/common/bsdthread/per_thread_wd.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/conversion/common_at.h>

extern __SIZE_TYPE__ strlen(const char* str);

long sys_readlink(const char* path, char* buf, int count)
{
#if defined(DARLING_TEST_PUBLIC_PATH_QUERIES) && !defined(VARIANT_DYLD)
	/* The raw legacy syscall keeps its signed int ABI. Negative values reach
	 * the selected range check without narrowing readlinkat's size_t count. */
	return sys_readlinkat(BSD_AT_FDCWD, path, buf, (__SIZE_TYPE__)count);
#else
	return sys_readlinkat(get_perthread_wd(), path, buf, count);
#endif
}
