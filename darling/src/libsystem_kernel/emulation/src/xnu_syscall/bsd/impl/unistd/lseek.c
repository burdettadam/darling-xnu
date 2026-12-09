#include <darling/emulation/xnu_syscall/bsd/impl/unistd/lseek.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#if (defined(DARLING_TEST_PUBLIC_FILE_OPEN) || defined(DARLING_TEST_STARTUP_PIPE_STREAMS)) && !defined(VARIANT_DYLD)
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_guest_file.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/owned_pipe.h>
#endif

static long long native_lseek(int fd, long long offset, int whence)
{
	long long ret;

#ifdef __NR__llseek
	// The plain lseek takes and returns a 32-bit off_t on 32-bit Linux;
	// _llseek takes the offset as two halves and stores the 64-bit result.
	long long roff;
	ret = LINUX_SYSCALL(__NR__llseek, fd, (unsigned int)((unsigned long long)offset >> 32),
			(unsigned int)offset, &roff, whence);

	if (ret >= 0)
		ret = roff;
#else
	ret = LINUX_SYSCALL(__NR_lseek, fd, offset, whence);
#endif
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}

long long sys_lseek(int fd, long long offset, int whence)
{
#if (defined(DARLING_TEST_PUBLIC_FILE_OPEN) || defined(DARLING_TEST_STARTUP_PIPE_STREAMS)) && !defined(VARIANT_DYLD)
#if defined(DARLING_TEST_PUBLIC_FILE_READ)
	return darling_owned_descriptor_seek_bsd(fd, offset, whence, native_lseek);
#elif defined(DARLING_TEST_STARTUP_PIPE_STREAMS)
	return darling_owned_pipe_seek_bsd(fd, offset, whence, native_lseek);
#else
	return darling_readonly_seek_dispatch_bsd(fd, offset, whence, native_lseek);
#endif
#else
	return native_lseek(fd, offset, whence);
#endif
}
