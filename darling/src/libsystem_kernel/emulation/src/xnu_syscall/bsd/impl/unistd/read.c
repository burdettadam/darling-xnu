#include <darling/emulation/xnu_syscall/bsd/impl/unistd/read.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/cancelable.h>
#include <darling/emulation/linux_premigration/misc/ioctl.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/conversion/ioctl/termios.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bpf/bpf_device.h>
#if (defined(DARLING_TEST_PUBLIC_FILE_OPEN) || defined(DARLING_TEST_STARTUP_PIPE_STREAMS)) && !defined(VARIANT_DYLD)
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_guest_file.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/owned_pipe.h>
#if defined(DARLING_TEST_PUBLIC_FILE_READ)
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_descriptor.h>
#endif
#endif

#define LINUX_TCGETA 0x5405

static long sys_read_common(int fd, void* mem, size_t len, bool cancelable);

// Linux reports the closed other side of a pseudo-terminal with EIO where macOS reads an EOF:
// on the master once the slave is closed, and on the slave once the master is closed. A read
// from the controlling terminal by a background process group that ignores or blocks SIGTTIN
// fails with EIO on both systems, so that one stays an error.
static bool eio_means_eof(int fd)
{
	unsigned int ptyno;
	if (__real_ioctl(fd, LINUX_TIOCGPTN, &ptyno) == 0) // only a master answers TIOCGPTN
		return true;

	int pgrp;
	if (__real_ioctl(fd, LINUX_TIOCGPGRP, &pgrp) == 0) // the caller's controlling terminal
		return pgrp == LINUX_SYSCALL(__NR_getpgid, 0);

	// Not making this static makes everything go boom. Do we have a too small stack somewhere?
	static char termio[18];
	return __real_ioctl(fd, LINUX_TCGETA, termio) == 0; // any other terminal
}

long sys_read(int fd, void* mem, size_t len)
{
	CANCELATION_POINT();
	return sys_read_common(fd, mem, len, true);
}

long sys_read_nocancel(int fd, void* mem, size_t len)
{
	return sys_read_common(fd, mem, len, false);
}

static long native_read_common(int fd, void* mem, size_t len, bool cancelable)
{
	long ret;
	long bpf_ret;

	if (bpf_device_fd_count && bpf_device_read(fd, mem, len, &bpf_ret))
		return bpf_ret;

	ret = LINUX_SYSCALL_C(cancelable, __NR_read, fd, mem, len);
	if (ret < 0)
	{
		if (ret == -LINUX_EIO && eio_means_eof(fd))
			return 0;
		return errno_linux_to_bsd(ret);
	}

	return ret;
}

#if (defined(DARLING_TEST_PUBLIC_FILE_OPEN) || defined(DARLING_TEST_STARTUP_PIPE_STREAMS)) && !defined(VARIANT_DYLD)
struct read_context { void* memory; size_t length; bool cancelable; };
static long native_read_callback(int descriptor, void* opaque)
{
	struct read_context* context = opaque;
	return native_read_common(descriptor, context->memory, context->length, context->cancelable);
}
#if defined(DARLING_TEST_PUBLIC_FILE_READ)
static long managed_read_callback(const struct darling_readonly_operand* operand, void* opaque)
{
	struct read_context* context = opaque;
	long result = darling_readonly_read_guest(operand,
		context->memory, context->length, DSERVER_READONLY_FILESYSTEM_READ_SEQUENTIAL, 0);
	return result < 0 ? errno_linux_to_bsd((int)result) : result;
}
#endif
#endif

static long sys_read_common(int fd, void* mem, size_t len, bool cancelable)
{
#if (defined(DARLING_TEST_PUBLIC_FILE_OPEN) || defined(DARLING_TEST_STARTUP_PIPE_STREAMS)) && !defined(VARIANT_DYLD)
	struct read_context context = { mem, len, cancelable };
#if defined(DARLING_TEST_PUBLIC_FILE_READ)
	return darling_owned_descriptor_dispatch_bsd(fd, DARLING_OWNED_PIPE_OBJECT,
		0, native_read_callback, managed_read_callback, &context);
#elif defined(DARLING_TEST_STARTUP_PIPE_STREAMS)
	return darling_owned_pipe_dispatch_bsd(fd, DARLING_OWNED_PIPE_OBJECT,
		0, native_read_callback, &context);
#else
	return darling_readonly_descriptor_dispatch_bsd(fd, DARLING_READONLY_FD_NATIVE_ONLY,
		0, native_read_callback, &context);
#endif
#else
	return native_read_common(fd, mem, len, cancelable);
#endif
}
