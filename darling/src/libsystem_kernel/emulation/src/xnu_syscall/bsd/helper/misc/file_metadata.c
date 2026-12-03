#include <darling/emulation/xnu_syscall/bsd/helper/misc/file_metadata.h>
#include <sys/errno.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/fcntl/fcntl.h>
#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/bsdflags.h>

// Common Linux syscall number on the supported x86, x86_64 and arm64 ABIs.
#ifndef __NR_fchmodat2
#define __NR_fchmodat2 452
#endif

static long metadata_stat(int fd, struct linux_stat* st)
{
#ifdef __NR_fstat64
	return LINUX_SYSCALL(__NR_fstat64, fd, st);
#else
	return LINUX_SYSCALL(__NR_fstat, fd, st);
#endif
}

int darling_metadata_pin(int fd)
{
	return LINUX_SYSCALL(__NR_fcntl, fd, LINUX_F_DUPFD_CLOEXEC, 0);
}

long darling_metadata_result_to_bsd(long result)
{
	return result == -LINUX_EOPNOTSUPP ? -ENOTSUP :
		(result < 0 ? errno_linux_to_bsd(result) : result);
}

long darling_metadata_mode_supported(int fd)
{
	struct linux_stat st;
	long result = metadata_stat(fd, &st);
	if (result < 0)
		return result;
	// Linux cannot store a symlink's mode. In particular, its proc-fd name
	// must never be followed to change the link's target instead.
	return (st.st_mode & 0170000) == 0120000 ? -LINUX_EOPNOTSUPP : 0;
}

long darling_metadata_chmod(int fd, unsigned int mode)
{
	long result = LINUX_SYSCALL(__NR_fchmod, fd, mode);
	if (result != -LINUX_EBADF)
		return result;
	// fchmod does not accept O_PATH. Validate the held object before trying
	// an empty-path operation or a proc-fd reference on older kernels.
	result = darling_metadata_mode_supported(fd);
	if (result < 0)
		return result;
	result = LINUX_SYSCALL(__NR_fchmodat2, fd, "", mode, LINUX_AT_EMPTY_PATH);
	if (result != -LINUX_ENOSYS && result != -LINUX_EINVAL)
		return result;
	// AT_EMPTY_PATH needs Linux 6.6. The still-owned descriptor makes this
	// reference stable across rename/unlink; no diagnostic pathname is reused.
	char path[32];
	return LINUX_SYSCALL(__NR_fchmodat, LINUX_AT_FDCWD,
		darling_bsdflags_fd_path(fd, path), mode);
}

long darling_metadata_utimens(int fd, const struct darling_metadata_timespec times[2])
{
	// This is the raw Linux futimens ABI, not the libc utimensat wrapper.
	long result = LINUX_SYSCALL(__NR_utimensat, fd, 0, times, 0);
	if (result != -LINUX_EBADF)
		return result;
	result = LINUX_SYSCALL(__NR_utimensat, fd, "", times,
		LINUX_AT_EMPTY_PATH | LINUX_AT_SYMLINK_NOFOLLOW);
	if (result != -LINUX_ENOSYS && result != -LINUX_EINVAL)
		return result;
	// AT_EMPTY_PATH needs Linux 5.8. A proc-fd fallback is safe only for a
	// non-symlink; following a held symlink would update another object.
	result = darling_metadata_mode_supported(fd);
	if (result < 0)
		return result;
	char path[32];
	return LINUX_SYSCALL(__NR_utimensat, LINUX_AT_FDCWD,
		darling_bsdflags_fd_path(fd, path), times, 0);
}

long darling_metadata_flags(int fd, uint32_t flags)
{
	struct linux_stat st;
	long result = metadata_stat(fd, &st);
	if (result < 0)
		return result;
	if ((st.st_mode & 0170000) == 0140000)
		return -LINUX_EINVAL;
	if (!darling_bsdflags_applies(st.st_mode))
		return -LINUX_EOPNOTSUPP;
	return darling_bsdflags_set_fd(fd, flags);
}
