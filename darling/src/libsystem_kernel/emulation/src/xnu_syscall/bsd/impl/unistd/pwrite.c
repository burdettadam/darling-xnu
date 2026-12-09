#include <darling/emulation/xnu_syscall/bsd/impl/unistd/pwrite.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/cancelable.h>
#if defined(DARLING_TEST_STARTUP_PIPE_STREAMS) && !defined(VARIANT_DYLD)
#include <darling/emulation/xnu_syscall/bsd/helper/misc/owned_pipe.h>
#endif

static long sys_pwrite_common(int fd, const void* mem, int len, long long ofs, bool cancelable);

long sys_pwrite(int fd, const void* mem, int len, long long ofs)
{
	CANCELATION_POINT();
	return sys_pwrite_common(fd, mem, len, ofs, true);
}

long sys_pwrite_nocancel(int fd, const void* mem, int len, long long ofs)
{
	return sys_pwrite_common(fd, mem, len, ofs, false);
}

static long native_pwrite_common(int fd, const void* mem, int len, long long ofs, bool cancelable)
{
	int ret;

	ret = LINUX_SYSCALL_C(cancelable, __NR_pwrite64, fd, mem, len, LL_ARG(ofs));
	if (ret < 0)
		return errno_linux_to_bsd(ret);

	return ret;
}

#if defined(DARLING_TEST_STARTUP_PIPE_STREAMS) && !defined(VARIANT_DYLD)
struct pwrite_context { const void* memory; int length; long long offset; bool cancelable; };
static long native_pwrite_callback(int fd, void* opaque)
{
	struct pwrite_context* c = opaque;
	return native_pwrite_common(fd, c->memory, c->length, c->offset, c->cancelable);
}
#endif

static long sys_pwrite_common(int fd, const void* mem, int len, long long ofs, bool cancelable)
{
#if defined(DARLING_TEST_STARTUP_PIPE_STREAMS) && !defined(VARIANT_DYLD)
	struct pwrite_context context = { mem, len, ofs, cancelable };
#if defined(DARLING_TEST_PUBLIC_FILE_READ)
	return darling_owned_descriptor_dispatch_bsd(fd, DARLING_OWNED_PIPE_WRITE, 0,
		native_pwrite_callback, NULL, &context);
#else
	return darling_owned_pipe_dispatch_bsd(fd, DARLING_OWNED_PIPE_OBJECT, 0,
		native_pwrite_callback, &context);
#endif
#else
	return native_pwrite_common(fd, mem, len, ofs, cancelable);
#endif
}
