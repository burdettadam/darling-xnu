#include <stdint.h>
#include <sys/errno.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/pipe.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/common/user_memory.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/nofile_limit.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/nosigpipe.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>

#if defined(DARLING_TEST_STARTUP_PIPE_STREAMS) && !defined(VARIANT_DYLD)
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_descriptor.h>
#endif

struct pipe_result {
	int reader;
	int writer;
};

// Keep the temporary array and its stack protector in a separate frame.
// The guest stub needs both return registers intact after the C epilogue.
static __attribute__((noinline)) struct pipe_result create_pipe(int fd[2], int guest)
{
	int ret, ends[2];

#if defined(DARLING_TEST_STARTUP_PIPE_STREAMS) && !defined(VARIANT_DYLD)
	uint32_t route = DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE;
	ret = guest ? darling_readonly_create_pipe(ends, &route) : 0;
	if (ret < 0)
		return (struct pipe_result){ errno_linux_to_bsd(ret), -1 };
	if (route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE)
#else
	(void)guest;
#endif
	{
#if defined(__NR_pipe)
		ret = LINUX_SYSCALL(__NR_pipe, ends);
#else
		ret = LINUX_SYSCALL(__NR_pipe2, ends, 0);
#endif
	}
	if (ret < 0)
		return (struct pipe_result){ errno_linux_to_bsd(ret), -1 };

	// Keep both ends private until the guest limit admits the whole pair.
	if (nofile_limit_exceeded(ends[0]) || nofile_limit_exceeded(ends[1]))
		ret = -EMFILE;
	else if (!darling_copyout_complete(fd, ends, sizeof(ends)))
		ret = -EFAULT;
	if (ret < 0) {
		close_internal(ends[0]);
		close_internal(ends[1]);
		return (struct pipe_result){ ret, -1 };
	}
	nosigpipe_created(ends[0]);
	nosigpipe_created(ends[1]);
	return (struct pipe_result){ ends[0], ends[1] };
}

long sys_pipe_native(int fd[2])
{
	return create_pipe(fd, 0).reader;
}

long sys_pipe(int fd[2])
{
	struct pipe_result result = create_pipe(fd, 1);
	if (result.reader < 0)
		return result.reader;

#if defined(__x86_64__)
	// The x86_64 __pipe stub stores %eax and %edx through %rdi after the
	// syscall, relying on %rdi being preserved as a kernel would; the code
	// above may have clobbered it.
	__asm__ __volatile__("movl %0, %%edx\n\tmovq %1, %%rdi" :: "r"(result.writer), "r"(fd) : "edx", "rdi");
#elif defined(__i386__)
	__asm__ __volatile__("movl %0, %%edx" :: "r"(result.writer) : "edx");
#elif defined(__aarch64__) || defined(__arm64__)
	__asm__ __volatile__("mov x1, %0" :: "r"((unsigned long)(unsigned int)result.writer) : "x1");
#elif defined(__ppc__)
	// the ppc __pipe stub takes the second descriptor from r4
	__asm__ __volatile__("mr r4, %0" :: "r"(result.writer) : "r4");
#else
#	warning Missing assembly!
#endif
	return result.reader;
}
