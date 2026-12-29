#include <darling/emulation/xnu_syscall/bsd/impl/unistd/settid.h>

#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/duct_errno.h>

int __identity_assumed = 0;

long sys_settid(int uid, int gid)
{
	// pthread_setugid_np changes only the calling thread's credentials; a
	// process-wide setter cannot implement it. See bsd/man/man2/pthread_setugid_np.2.
	// Reject even (-1, -1), which the old uidgid RPC would accept as a query.
	(void)uid;
	(void)gid;
	return errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
}
