#include <darling/emulation/xnu_syscall/bsd/impl/stat/stat.h>

#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/fstatat.h>
#include <darling/emulation/common/bsdthread/per_thread_wd.h>

#if defined(DARLING_TEST_PATH_STAT_DISPATCH) && !defined(VARIANT_DYLD)
#include <darling/emulation/linux_premigration/elfcalls_wrapper.h>
#include <darling/emulation/xnu_syscall/bsd/helper/stat/readonly_guest_stat.h>
#include <darlingserver/readonly-filesystem-protocol.h>

/* native_sysconf uses the Linux libc selector, not Darwin's _SC_PAGESIZE. */
#define LINUX_SC_PAGESIZE 30
static long native_stat(const char* path, struct stat* output)
{
	return sys_fstatat(get_perthread_wd(), path, output, 0);
}
static long native_stat64(const char* path, darling_stat64_t* output)
{
	return sys_fstatat64(get_perthread_wd(), path, output, 0);
}
#endif

long sys_stat(const char* path, struct stat* stat)
{
#if defined(DARLING_TEST_PATH_STAT_DISPATCH) && !defined(VARIANT_DYLD)
	return darling_readonly_stat_path_dispatch_bsd(path, (size_t)native_sysconf(LINUX_SC_PAGESIZE),
		DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW, stat, native_stat);
#else
	return sys_fstatat(get_perthread_wd(), path, stat, 0);
#endif
}

long sys_stat64(const char* path, darling_stat64_t* stat)
{
#if defined(DARLING_TEST_PATH_STAT_DISPATCH) && !defined(VARIANT_DYLD)
	return darling_readonly_stat64_path_dispatch_bsd(path, (size_t)native_sysconf(LINUX_SC_PAGESIZE),
		DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW, stat, native_stat64);
#else
	return sys_fstatat64(get_perthread_wd(), path, stat, 0);
#endif
}
