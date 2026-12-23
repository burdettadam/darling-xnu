#include <darling/emulation/xnu_syscall/bsd/impl/stat/fstat.h>

#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/xnu_syscall/bsd/helper/stat/birthtime.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/bsdflags.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bpf/bpf_device.h>
#if (defined(DARLING_TEST_PUBLIC_FILE_OPEN) || defined(DARLING_TEST_STARTUP_PIPE_STREAMS) || (defined(DARLING_TEST_PATH_STAT_DISPATCH) && !defined(DARLING_TEST_CWD_DISPATCH))) && !defined(VARIANT_DYLD)
#include <darling/emulation/xnu_syscall/bsd/helper/stat/readonly_guest_stat.h>
#endif

// An open /dev/bpfN is a packet socket underneath; report the character
// device it stands for.
static void bpf_fstat_fixup(int fd, struct linux_stat* lstat)
{
	unsigned int bpf_mode;
	int bpf_rdev;

	if (bpf_device_fd_count && bpf_device_stat(fd, &bpf_mode, &bpf_rdev)) {
		lstat->st_mode = bpf_mode;
		lstat->st_rdev = bpf_rdev;
		lstat->st_size = 0;
	}
}

#if defined(__aarch64__) || defined(__arm64__)
// Darwin arm64 has only the wide inode layout.
#define native_fstat native_fstat64
#else
static long native_fstat(int fd, int state_fd, struct stat* stat)
{
	int ret;
	struct linux_stat lstat;

#ifdef __NR_fstat64
	ret = LINUX_SYSCALL(__NR_fstat64, fd, &lstat);
#else
	ret = LINUX_SYSCALL(__NR_fstat, fd, &lstat);
#endif

	if (ret < 0)
		return errno_linux_to_bsd(ret);

	bpf_fstat_fixup(state_fd, &lstat);
	stat_linux_to_bsd(&lstat, stat);
	if (darling_bsdflags_applies(lstat.st_mode))
		stat_set_flags(stat, darling_bsdflags_get_fd(fd));

	return 0;
}

#endif

static long native_fstat64(int fd, int state_fd, darling_stat64_t* stat)
{
	int ret;
	struct linux_stat lstat;

#ifdef __NR_fstat64
	ret = LINUX_SYSCALL(__NR_fstat64, fd, &lstat);
#else
	ret = LINUX_SYSCALL(__NR_fstat, fd, &lstat);
#endif

	if (ret < 0)
		return errno_linux_to_bsd(ret);

	bpf_fstat_fixup(state_fd, &lstat);
	stat_linux_to_bsd64(&lstat, stat);
	struct darling_birthtime birth;
	darling_birthtime_fd(fd, &birth);
	stat_set_birthtime64(stat, birth.seconds, birth.nanoseconds);
	if (darling_bsdflags_applies(lstat.st_mode))
		stat_set_flags64(stat, darling_bsdflags_get_fd(fd));

	return 0;
}


long sys_fstat(int fd, struct stat* stat)
{
#if defined(DARLING_TEST_PATH_STAT_DISPATCH) && !defined(DARLING_TEST_CWD_DISPATCH) && !defined(VARIANT_DYLD)
	return darling_fixture_fstat_bsd(fd, stat, native_fstat);
#elif defined(DARLING_TEST_PUBLIC_FILE_READ) && !defined(VARIANT_DYLD)
	return darling_readonly_fstat_open_dispatch_bsd(fd, stat, native_fstat);
#elif defined(DARLING_TEST_STARTUP_PIPE_STREAMS) && !defined(VARIANT_DYLD)
	return darling_owned_pipe_fstat_bsd(fd, stat, native_fstat);
#elif defined(DARLING_TEST_PUBLIC_FILE_OPEN) && !defined(VARIANT_DYLD)
	return darling_readonly_fstat_open_dispatch_bsd(fd, stat, native_fstat);
#else
	return native_fstat(fd, fd, stat);
#endif
}

long sys_fstat64(int fd, darling_stat64_t* stat)
{
#if defined(DARLING_TEST_PATH_STAT_DISPATCH) && !defined(DARLING_TEST_CWD_DISPATCH) && !defined(VARIANT_DYLD)
	return darling_fixture_fstat64_bsd(fd, stat, native_fstat64);
#elif defined(DARLING_TEST_PUBLIC_FILE_READ) && !defined(VARIANT_DYLD)
	return darling_readonly_fstat64_open_dispatch_bsd(fd, stat, native_fstat64);
#elif defined(DARLING_TEST_STARTUP_PIPE_STREAMS) && !defined(VARIANT_DYLD)
	return darling_owned_pipe_fstat64_bsd(fd, stat, native_fstat64);
#elif defined(DARLING_TEST_PUBLIC_FILE_OPEN) && !defined(VARIANT_DYLD)
	return darling_readonly_fstat64_open_dispatch_bsd(fd, stat, native_fstat64);
#else
	return native_fstat64(fd, fd, stat);
#endif
}
