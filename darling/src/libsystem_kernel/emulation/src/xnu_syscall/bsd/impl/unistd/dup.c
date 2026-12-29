#include <darling/emulation/xnu_syscall/bsd/impl/unistd/dup.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/nofile_limit.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bpf/bpf_device.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/fd_confined.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/nosigpipe.h>
#if (defined(DARLING_TEST_PUBLIC_FILE_OPEN) || defined(DARLING_TEST_STARTUP_PIPE_STREAMS)) && !defined(VARIANT_DYLD)
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_guest_file.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/owned_pipe.h>
#endif
#include <darling/emulation/xnu_syscall/bsd/helper/network/route_socket.h>

__attribute__((weak))
__attribute__((visibility("default")))
void kqueue_dup(int oldfd, int newfd) { }

static long native_dup(int fd, int state_fd)
{
	int ret;

	ret = LINUX_SYSCALL1(__NR_dup, fd);
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);
	else {
		ret = nofile_limit_check_new(ret);
		if (ret >= 0) {
			kqueue_dup(state_fd, ret);
			bpf_device_dup(state_fd, ret);
			nosigpipe_dup(state_fd, ret);
			route_socket_dup(state_fd, ret);
			fd_confined_dup(state_fd, ret);
		}
	}

	return ret;
}

#if (defined(DARLING_TEST_PUBLIC_FILE_OPEN) || defined(DARLING_TEST_STARTUP_PIPE_STREAMS)) && !defined(VARIANT_DYLD)
static long native_dup_callback(int descriptor, void* context)
{
	return native_dup(descriptor, *(int*)context);
}
#endif

long sys_dup(int fd)
{
#if (defined(DARLING_TEST_PUBLIC_FILE_OPEN) || defined(DARLING_TEST_STARTUP_PIPE_STREAMS)) && !defined(VARIANT_DYLD)
#if defined(DARLING_TEST_PUBLIC_FILE_READ)
	return darling_owned_descriptor_dispatch_bsd(fd, DARLING_OWNED_PIPE_DUP,
		0, native_dup_callback, NULL, &fd);
#elif defined(DARLING_TEST_STARTUP_PIPE_STREAMS)
	return darling_owned_pipe_dispatch_bsd(fd, DARLING_OWNED_PIPE_DUP,
		0, native_dup_callback, &fd);
#else
	return darling_readonly_descriptor_dispatch_bsd(fd, DARLING_READONLY_FD_NATIVE_ONLY,
		0, native_dup_callback, &fd);
#endif
#else
	return native_dup(fd, fd);
#endif
}
