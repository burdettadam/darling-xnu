#include <darling/emulation/xnu_syscall/bsd/impl/unistd/writev.h>

#include <sys/errno.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/iovec.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/cancelable.h>
#if defined(DARLING_TEST_STARTUP_PIPE_STREAMS) && !defined(VARIANT_DYLD)
#include <darling/emulation/xnu_syscall/bsd/helper/misc/owned_pipe.h>
#endif
#include <darling/emulation/xnu_syscall/bsd/helper/network/nosigpipe.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/sendmsg.h>

static long sys_writev_common(int fd, struct iovec* iovp, unsigned int len, bool cancelable);

long sys_writev(int fd, struct iovec* iovp, unsigned int len)
{
	CANCELATION_POINT();
	return sys_writev_common(fd, iovp, len, true);
}

long sys_writev_nocancel(int fd, struct iovec* iovp, unsigned int len)
{
	return sys_writev_common(fd, iovp, len, false);
}

static long native_writev_common(int fd, struct iovec* iovp, unsigned int len, bool cancelable)
{
	int ret;

	if (nosigpipe_get(fd))
	{
		// See sys_write_common(). sendmsg() limits the vector to IOV_MAX
		// entries with EMSGSIZE where writev() fails with EINVAL.
		struct bsd_msghdr msg = { .msg_iov = iovp, .msg_iovlen = len };
		long sent = cancelable ? sys_sendmsg(fd, &msg, 0) : sys_sendmsg_nocancel(fd, &msg, 0);
		if (sent != -ENOTSOCK)
			return sent;
		nosigpipe_close(fd);
	}

	struct linux_iovec_copy copy;
	void* liov;

	ret = iovec_to_linux(iovp, len, &copy, &liov);
	if (ret < 0)
		return ret;

	ret = LINUX_SYSCALL_C(cancelable, __NR_writev, fd, liov, len);
	iovec_linux_release(&copy);
	if (ret < 0)
		return errno_linux_to_bsd(ret);

	return ret;
}

#if defined(DARLING_TEST_STARTUP_PIPE_STREAMS) && !defined(VARIANT_DYLD)
struct writev_context { struct iovec* vectors; unsigned int count; bool cancelable; };
static long native_writev_callback(int fd, void* opaque)
{
	struct writev_context* c = opaque;
	return native_writev_common(fd, c->vectors, c->count, c->cancelable);
}
#endif

static long sys_writev_common(int fd, struct iovec* iovp, unsigned int len, bool cancelable)
{
#if defined(DARLING_TEST_STARTUP_PIPE_STREAMS) && !defined(VARIANT_DYLD)
	struct writev_context context = { iovp, len, cancelable };
#if defined(DARLING_TEST_PUBLIC_FILE_READ)
	return darling_owned_descriptor_dispatch_bsd(fd, DARLING_OWNED_PIPE_WRITE, 0,
		native_writev_callback, NULL, &context);
#else
	return darling_owned_pipe_dispatch_bsd(fd, DARLING_OWNED_PIPE_OBJECT, 0,
		native_writev_callback, &context);
#endif
#else
	return native_writev_common(fd, iovp, len, cancelable);
#endif
}
