#include <darling/emulation/xnu_syscall/bsd/impl/network/socketpair.h>

#include <sys/socket.h>
#include <sys/errno.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/common/user_memory.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/network/duct.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/duct.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/nofile_limit.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/nosigpipe.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>

long sys_socketpair(int domain, int type, int protocol, int sv[2])
{
	int ret, ends[2];
	int linux_domain;

	switch (domain)
	{
		case PF_LOCAL:
			linux_domain = LINUX_PF_LOCAL; break;
		case PF_INET:
			linux_domain = LINUX_PF_INET; break;
		case PF_IPX:
			linux_domain = LINUX_PF_IPX; break;
		case PF_INET6:
			linux_domain = LINUX_PF_INET6; break;
		default:
			return -EINVAL;
	}

	// As with pipe, a guest limit refusal must leave the caller's array
	// unchanged even when Linux has room for both descriptors.
#ifdef __NR_socketcall
	ret = LINUX_SOCKETCALL(LINUX_SYS_SOCKETPAIR, linux_domain, type, protocol, ends);
#else
	ret = LINUX_SYSCALL(__NR_socketpair, linux_domain, type, protocol, ends);
#endif
	if (ret < 0)
		return errno_linux_to_bsd(ret);

	ends[0] = (int) linux_le32(ends[0]);
	ends[1] = (int) linux_le32(ends[1]);
	if (nofile_limit_exceeded(ends[0]) || nofile_limit_exceeded(ends[1]))
		ret = -EMFILE;
	else if (!darling_copyout_complete(sv, ends, sizeof(ends)))
		ret = -EFAULT;
	if (ret < 0) {
		close_internal(ends[0]);
		close_internal(ends[1]);
		return ret;
	}

	nosigpipe_created(ends[0]);
	nosigpipe_created(ends[1]);
	return 0;
}
