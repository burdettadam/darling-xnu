#include <darling/emulation/xnu_syscall/bsd/impl/stat/lstat.h>

#include <darling/emulation/xnu_syscall/bsd/impl/stat/fstatat.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/common/bsdthread/per_thread_wd.h>

long sys_lstat(const char* path, struct stat* stat)
{
	return sys_fstatat(get_perthread_wd(), path, stat, BSD_AT_SYMLINK_NOFOLLOW);
}

long sys_lstat64(const char* path, darling_stat64_t* stat)
{
	return sys_fstatat64(get_perthread_wd(), path, stat, BSD_AT_SYMLINK_NOFOLLOW);
}
