#include <darling/emulation/conversion/duct_errno.h>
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

#if defined(DARLING_SUPERVISED_FORK) && defined(DARLING_TEST_PUBLIC_DIRECTORY) && !defined(VARIANT_DYLD)
#include <darling/emulation/conversion/fcntl/fcntl.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/conversion/network/getsockopt.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_descriptor.h>

/* Cookies distinguish local pair slots from reused descriptors. A cookie
 * alone never authorizes I/O. Stream reads also require server peer checks. */
static uint64_t pair_cookies[DARWIN_OPEN_MAX];

static uint64_t pair_cookie(int fd)
{
	enum { LINUX_SO_COOKIE = 57 };
	uint64_t value = 0;
	unsigned int length = sizeof(value);
#ifdef __NR_socketcall
	long ret = LINUX_SOCKETCALL(LINUX_SYS_GETSOCKOPT, fd, LINUX_SOL_SOCKET,
		LINUX_SO_COOKIE, &value, &length, 0);
#else
	long ret = LINUX_SYSCALL(__NR_getsockopt, fd, LINUX_SOL_SOCKET,
		LINUX_SO_COOKIE, &value, &length);
#endif
	return !ret && length == sizeof(value) ? value : 0;
}

static bool pair_slot_matches(int fd, uint64_t cookie)
{
	if (!cookie || pair_cookie(fd) != cookie) return false;
#ifdef __NR_fcntl64
	long flags = LINUX_SYSCALL(__NR_fcntl64, fd, LINUX_F_GETFD, 0);
#else
	long flags = LINUX_SYSCALL(__NR_fcntl, fd, LINUX_F_GETFD, 0);
#endif
	return flags == FD_CLOEXEC && pair_cookie(fd) == cookie;
}

bool darling_pair_read_matches(int fd, int retained)
{
    if (fd < 0 || fd >= DARWIN_OPEN_MAX) return false;
    uint64_t cookie = __atomic_load_n(&pair_cookies[fd], __ATOMIC_ACQUIRE);
    return cookie && pair_slot_matches(retained, cookie) && pair_slot_matches(fd, cookie) &&
        __atomic_load_n(&pair_cookies[fd], __ATOMIC_ACQUIRE) == cookie;
}

int darling_pair_cloexec_set(int fd, bool* handled)
{
    if (!handled) return -LINUX_EINVAL;
    *handled = false;
    if (fd < 0 || fd >= DARWIN_OPEN_MAX) return 0;
    uint64_t cookie = __atomic_load_n(&pair_cookies[fd], __ATOMIC_ACQUIRE);
    if (!cookie || pair_cookie(fd) != cookie) return 0;
    *handled = true;
#ifdef __NR_fcntl64
    long flags = LINUX_SYSCALL(__NR_fcntl64, fd, LINUX_F_GETFD, 0);
#else
    long flags = LINUX_SYSCALL(__NR_fcntl, fd, LINUX_F_GETFD, 0);
#endif
    if (flags < 0) return (int)flags;
    if (flags & ~FD_CLOEXEC) return -LINUX_EINVAL;
#ifdef __NR_fcntl64
    long result = LINUX_SYSCALL(__NR_fcntl64, fd, LINUX_F_SETFD, flags | FD_CLOEXEC);
#else
    long result = LINUX_SYSCALL(__NR_fcntl, fd, LINUX_F_SETFD, flags | FD_CLOEXEC);
#endif
    if (result < 0) return (int)result;
    if (__atomic_load_n(&pair_cookies[fd], __ATOMIC_ACQUIRE) != cookie ||
            !pair_slot_matches(fd, cookie)) return -LINUX_ESTALE;
    return 0;
}


#endif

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

#if defined(DARLING_SUPERVISED_FORK) && defined(DARLING_TEST_PUBLIC_DIRECTORY) && !defined(VARIANT_DYLD)
	bool managed_pair = false, tracked_pair = false;
	uint64_t cookies[2] = {0};
	if (domain == PF_LOCAL && type == SOCK_STREAM && !protocol) {
		uint32_t route = UINT32_MAX;
		ret = darling_readonly_file_route(&route);
		if (ret) return errno_linux_to_bsd(ret);
		if (route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED) {
            tracked_pair = true;
			ret = darling_assigned_terminal_available(&managed_pair);
			if (ret) return errno_linux_to_bsd(ret);
			if (managed_pair) type |= LINUX_O_CLOEXEC;
		} else if (route != DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE) return -EIO;
	}
#endif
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
#if defined(DARLING_SUPERVISED_FORK) && defined(DARLING_TEST_PUBLIC_DIRECTORY) && !defined(VARIANT_DYLD)
	else if (tracked_pair) {
		if ((unsigned)ends[0] >= DARWIN_OPEN_MAX || (unsigned)ends[1] >= DARWIN_OPEN_MAX)
			ret = -EMFILE;
		else {
			cookies[0] = pair_cookie(ends[0]);
			cookies[1] = pair_cookie(ends[1]);
			if (!cookies[0] || !cookies[1] || cookies[0] == cookies[1] ||
                pair_cookie(ends[0]) != cookies[0] || pair_cookie(ends[1]) != cookies[1] ||
                (managed_pair && (!pair_slot_matches(ends[0], cookies[0]) ||
                    !pair_slot_matches(ends[1], cookies[1])))) ret = -EIO;
			else for (unsigned i = 0; i < 2; ++i)
				__atomic_store_n(&pair_cookies[ends[i]], cookies[i], __ATOMIC_RELEASE);
		}
	}
#endif
	if (!ret && !darling_copyout_complete(sv, ends, sizeof(ends)))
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
