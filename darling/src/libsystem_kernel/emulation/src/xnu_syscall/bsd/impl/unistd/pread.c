#include <darling/emulation/xnu_syscall/bsd/impl/unistd/pread.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/cancelable.h>
#if (defined(DARLING_TEST_PUBLIC_FILE_OPEN) || defined(DARLING_TEST_STARTUP_PIPE_STREAMS)) && !defined(VARIANT_DYLD)
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_guest_file.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/owned_pipe.h>
#if defined(DARLING_TEST_PUBLIC_FILE_READ)
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_descriptor.h>
#endif
#endif

static long sys_pread_common(int fd, void* mem, size_t len, long long ofs, bool cancelable);

long sys_pread(int fd, void* mem, size_t len, long long ofs)
{
	CANCELATION_POINT();
	return sys_pread_common(fd, mem, len, ofs, true);
}

long sys_pread_nocancel(int fd, void* mem, size_t len, long long ofs)
{
	return sys_pread_common(fd, mem, len, ofs, false);
}

static long native_pread_common(int fd, void* mem, size_t len, long long ofs, bool cancelable)
{
	long ret;

	ret = LINUX_SYSCALL_C(cancelable, __NR_pread64, fd, mem, len, LL_ARG(ofs));
	if (ret < 0)
		return errno_linux_to_bsd(ret);

	return ret;
}

#if (defined(DARLING_TEST_PUBLIC_FILE_OPEN) || defined(DARLING_TEST_STARTUP_PIPE_STREAMS)) && !defined(VARIANT_DYLD)
struct pread_context { void* memory; size_t length; long long offset; bool cancelable; };
static long native_pread_callback(int descriptor, void* opaque)
{
	struct pread_context* context = opaque;
	return native_pread_common(descriptor, context->memory, context->length, context->offset, context->cancelable);
}
#if defined(DARLING_TEST_PUBLIC_FILE_READ)
static long managed_pread_callback(const struct darling_readonly_operand* operand, void* opaque)
{
	struct pread_context* context = opaque;
	long result = darling_readonly_read_guest(operand,
		context->memory, context->length, DSERVER_READONLY_FILESYSTEM_READ_POSITIONAL, context->offset);
	return result < 0 ? errno_linux_to_bsd((int)result) : result;
}
#endif
#endif

static long sys_pread_common(int fd, void* mem, size_t len, long long ofs, bool cancelable)
{
#if (defined(DARLING_TEST_PUBLIC_FILE_OPEN) || defined(DARLING_TEST_STARTUP_PIPE_STREAMS)) && !defined(VARIANT_DYLD)
	struct pread_context context = { mem, len, ofs, cancelable };
#if defined(DARLING_TEST_PUBLIC_FILE_READ)
	return darling_owned_descriptor_dispatch_bsd(fd, DARLING_OWNED_PIPE_OBJECT,
		0, native_pread_callback, managed_pread_callback, &context);
#elif defined(DARLING_TEST_STARTUP_PIPE_STREAMS)
	return darling_owned_pipe_dispatch_bsd(fd, DARLING_OWNED_PIPE_OBJECT,
		0, native_pread_callback, &context);
#else
	return darling_readonly_descriptor_dispatch_bsd(fd, DARLING_READONLY_FD_NATIVE_ONLY,
		0, native_pread_callback, &context);
#endif
#else
	return native_pread_common(fd, mem, len, ofs, cancelable);
#endif
}
