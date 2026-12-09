/* Gate-off and dyld controls compile the actual public wrappers with no
 * namespace adapter linked. They must delegate directly to native fstatat. */
#include <stdint.h>
#include <stdio.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/stat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/lstat.h>

static const char path[] = "relative";
static unsigned calls;
static int observed_flags;
void* _pthread_getspecific_direct(unsigned long key)
{
	(void)key;
	return (void*)(intptr_t)(19 - LINUX_AT_FDCWD);
}
long sys_fstatat(int fd, const char* selected, struct stat* output, int flags)
{
	++calls;
	observed_flags = flags;
	return fd == 19 && selected == path && !output ? -63 : -1;
}
long sys_fstatat64(int fd, const char* selected, darling_stat64_t* output, int flags)
{
	return sys_fstatat(fd, selected, (struct stat*)output, flags);
}
int main(void)
{
	int passed = sys_stat(path, NULL) == -63 && observed_flags == 0 &&
		sys_stat64(path, NULL) == -63 && observed_flags == 0 &&
		sys_lstat(path, NULL) == -63 && observed_flags == BSD_AT_SYMLINK_NOFOLLOW &&
		sys_lstat64(path, NULL) == -63 && observed_flags == BSD_AT_SYMLINK_NOFOLLOW && calls == 4;
	printf("public native stat wrappers: %s\n", passed ? "PASS" : "FAIL");
	return passed ? 0 : 1;
}
