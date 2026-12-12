#include <darling/emulation/xnu_syscall/bsd/impl/unistd/readv.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/iovec.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/cancelable.h>
#if (defined(DARLING_TEST_PUBLIC_FILE_OPEN) || defined(DARLING_TEST_STARTUP_PIPE_STREAMS)) && !defined(VARIANT_DYLD)
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_guest_file.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/owned_pipe.h>
#if defined(DARLING_TEST_PUBLIC_FILE_READ)
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_descriptor.h>
#endif
#endif

static long sys_readv_common(int fd, struct iovec* iovp, unsigned int len, bool cancelable);

long sys_readv(int fd, struct iovec* iovp, unsigned int len)
{
	CANCELATION_POINT();
	return sys_readv_common(fd, iovp, len, true);
}

long sys_readv_nocancel(int fd, struct iovec* iovp, unsigned int len)
{
	return sys_readv_common(fd, iovp, len, false);
}

static long native_readv_common(int fd, struct iovec* iovp, unsigned int len, bool cancelable)
{
	int ret;

	struct linux_iovec_copy copy;
	void* liov;

	ret = iovec_to_linux(iovp, len, &copy, &liov);
	if (ret < 0)
		return ret;

	ret = LINUX_SYSCALL_C(cancelable, __NR_readv, fd, liov, len);
	iovec_linux_release(&copy);
	if (ret < 0)
		return errno_linux_to_bsd(ret);

	return ret;
}

#if (defined(DARLING_TEST_PUBLIC_FILE_OPEN) || defined(DARLING_TEST_STARTUP_PIPE_STREAMS)) && !defined(VARIANT_DYLD)
struct readv_context { struct iovec* vectors; unsigned int count; bool cancelable; };
static long native_readv_callback(int descriptor, void* opaque)
{
	struct readv_context* context = opaque;
	return native_readv_common(descriptor, context->vectors, context->count, context->cancelable);
}
#if defined(DARLING_TEST_PUBLIC_FILE_READ)
static long managed_readv_callback(const struct darling_readonly_operand* operand, void* opaque)
{
	struct readv_context* context = opaque;
	long result = darling_readonly_readv_guest(operand,
		context->vectors, context->count, DSERVER_READONLY_FILESYSTEM_READ_SEQUENTIAL, 0);
	return result < 0 ? errno_linux_to_bsd((int)result) : result;
}
#endif
#endif

static long sys_readv_common(int fd, struct iovec* iovp, unsigned int len, bool cancelable)
{
#if (defined(DARLING_TEST_PUBLIC_FILE_OPEN) || defined(DARLING_TEST_STARTUP_PIPE_STREAMS)) && !defined(VARIANT_DYLD)
	struct readv_context context = { iovp, len, cancelable };
#if defined(DARLING_TEST_PUBLIC_FILE_READ)
	return darling_owned_descriptor_dispatch_bsd(fd, DARLING_OWNED_PIPE_READ,
		0, native_readv_callback, managed_readv_callback, &context);
#elif defined(DARLING_TEST_STARTUP_PIPE_STREAMS)
	return darling_owned_pipe_dispatch_bsd(fd, DARLING_OWNED_PIPE_OBJECT,
		0, native_readv_callback, &context);
#else
	return darling_readonly_descriptor_dispatch_bsd(fd, DARLING_READONLY_FD_NATIVE_ONLY,
		0, native_readv_callback, &context);
#endif
#else
	return native_readv_common(fd, iovp, len, cancelable);
#endif
}
