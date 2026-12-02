#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fchown.h>

#include <sys/stat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/fstat.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/ownership.h>

long sys_fchown(int fd, int uid, int gid)
{
	(void)gid;
	/* Even unchanged-ID requests require a valid object. Discard the stat
	 * payload; it is not authoritative guest ownership. No native ownership
	 * change is enabled by the necessary request check. */
	darling_stat64_t ignored;
	long result = sys_fstat64(fd, &ignored);
	return result < 0 ? result : ownership_check_owner_request((uint32_t)uid);
}
