#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fchown.h>

#include <sys/stat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/fstat.h>

long sys_fchown(int fd, int uid, int gid)
{
	(void)uid;
	(void)gid;
	/* Ownership changes remain unimplemented. Even unchanged-ID requests
	 * require a valid object; never apply the request to native ownership. */
	darling_stat64_t ignored;
	return sys_fstat64(fd, &ignored);
}
