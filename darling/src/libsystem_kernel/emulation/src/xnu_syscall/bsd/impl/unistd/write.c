#include <darling/emulation/xnu_syscall/bsd/impl/unistd/write.h>

#include <stddef.h>
#include <sys/errno.h>
#include <sys/uio.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/linux_premigration/signal/sigexc.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/cancelable.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bpf/bpf_device.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/nosigpipe.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/route_socket.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/sendto.h>
#if defined(DARLING_TEST_STARTUP_PIPE_STREAMS) && !defined(VARIANT_DYLD)
#include <darling/emulation/xnu_syscall/bsd/helper/misc/owned_pipe.h>
#endif
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/writev.h>

static long sys_write_common(int fd, const void* mem, int len, bool cancelable);

long sys_write(int fd, const void* mem, int len)
{
	CANCELATION_POINT();
	return sys_write_common(fd, mem, len, true);
}

__attribute__((visibility("default")))
long __write_for_xtrace(int fd, const void* mem, int len)
{
	return sys_write_nocancel(fd, mem, len);
}


long sys_write_nocancel(int fd, const void* mem, int len)
{
	return sys_write_common(fd, mem, len, false);
}

static long native_write_common(int fd, const void* mem, int len, bool cancelable)
{
	uintptr_t interruptions = sigexc_interruptions();
	long ret = sys_write_once(fd, mem, len, cancelable);

	if (ret > 0 && ret < len)
	{
		struct iovec all = { (void*) mem, len };
		ret = iovec_write_rest(fd, &all, 1, ret, IOVEC_NO_SOCKET, cancelable, interruptions);
	}
	return ret;
}

long sys_write_once(int fd, const void* mem, int len, bool cancelable)
{
	int ret;
	long bpf_ret;

	if (bpf_device_fd_count && bpf_device_write(fd, mem, len, &bpf_ret))
		return bpf_ret;

	if (nosigpipe_get(fd))
	{
		// A socket with SO_NOSIGPIPE: send() is write() plus the flag that
		// keeps SIGPIPE from being raised.
		long sent = cancelable ? sys_sendto(fd, mem, len, 0, NULL, 0)
			: sys_sendto_nocancel(fd, mem, len, 0, NULL, 0);
		if (sent != -ENOTSOCK)
			return sent;

		// F_SETNOSIGPIPE on a descriptor that is no socket
		struct nosigpipe_guard guard;
		nosigpipe_guard_begin(&guard);
		ret = LINUX_SYSCALL_C(cancelable, __NR_write, fd, mem, len);
		nosigpipe_guard_end(&guard, ret != len);
	}
	else
		ret = LINUX_SYSCALL_C(cancelable, __NR_write, fd, mem, len);
	if (ret < 0)
		return errno_linux_to_bsd(ret);

	route_socket_written(fd);
	return ret;
}

#if defined(DARLING_TEST_STARTUP_PIPE_STREAMS) && !defined(VARIANT_DYLD)
struct write_context { const void* memory; int length; bool cancelable; };
static long native_write_callback(int fd, void* opaque)
{
	struct write_context* context = opaque;
	return native_write_common(fd, context->memory, context->length, context->cancelable);
}
#endif

static long sys_write_common(int fd, const void* mem, int len, bool cancelable)
{
#if defined(DARLING_TEST_STARTUP_PIPE_STREAMS) && !defined(VARIANT_DYLD)
	struct write_context context = { mem, len, cancelable };
#if defined(DARLING_TEST_PUBLIC_FILE_READ)
	return darling_owned_descriptor_dispatch_bsd(fd, DARLING_OWNED_PIPE_WRITE, 0,
		native_write_callback, NULL, &context);
#else
	return darling_owned_pipe_dispatch_bsd(fd, DARLING_OWNED_PIPE_OBJECT, 0,
		native_write_callback, &context);
#endif
#else
	return native_write_common(fd, mem, len, cancelable);
#endif
}
