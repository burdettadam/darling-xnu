#include <darling/emulation/xnu_syscall/bsd/impl/unistd/pwritev.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/iovec.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/cancelable.h>
#if defined(DARLING_TEST_STARTUP_PIPE_STREAMS) && !defined(VARIANT_DYLD)
#include <darling/emulation/xnu_syscall/bsd/helper/misc/owned_pipe.h>
#endif

static long sys_pwritev_common(int fd, struct iovec* iovp, unsigned int len, long long ofs, bool cancelable);

long sys_pwritev(int fd, struct iovec* iovp, unsigned int len, long long ofs)
{
	CANCELATION_POINT();
	return sys_pwritev_common(fd, iovp, len, ofs, true);
}

long sys_pwritev_nocancel(int fd, struct iovec* iovp, unsigned int len, long long ofs)
{
	return sys_pwritev_common(fd, iovp, len, ofs, false);
}

static long native_pwritev_common(int fd, struct iovec* iovp, unsigned int len, long long ofs, bool cancelable)
{
	long ret;

	struct linux_iovec_copy copy;
	void* liov;

	ret = iovec_to_linux(iovp, len, &copy, &liov);
	if (ret < 0)
		return ret;

	ret = LINUX_SYSCALL_C(cancelable, __NR_pwritev, fd, liov, len, LL_ARG(ofs));
	iovec_linux_release(&copy);
	if (ret < 0)
		return errno_linux_to_bsd(ret);

	return ret;
}

#if defined(DARLING_TEST_STARTUP_PIPE_STREAMS) && !defined(VARIANT_DYLD)
struct pwritev_context { struct iovec* vectors; unsigned int count; long long offset; bool cancelable; };
static long native_pwritev_callback(int fd, void* opaque)
{
	struct pwritev_context* c = opaque;
	return native_pwritev_common(fd, c->vectors, c->count, c->offset, c->cancelable);
}
#endif

static long sys_pwritev_common(int fd, struct iovec* iovp, unsigned int len, long long ofs, bool cancelable)
{
#if defined(DARLING_TEST_STARTUP_PIPE_STREAMS) && !defined(VARIANT_DYLD)
	struct pwritev_context context = { iovp, len, ofs, cancelable };
#if defined(DARLING_TEST_PUBLIC_FILE_READ)
	return darling_owned_descriptor_dispatch_bsd(fd, DARLING_OWNED_PIPE_WRITE, 0,
		native_pwritev_callback, NULL, &context);
#else
	return darling_owned_pipe_dispatch_bsd(fd, DARLING_OWNED_PIPE_OBJECT, 0,
		native_pwritev_callback, &context);
#endif
#else
	return native_pwritev_common(fd, iovp, len, ofs, cancelable);
#endif
}
