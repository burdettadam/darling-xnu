/* Match the existing converter's legacy ABI selection. */
#if !defined(__aarch64__) && !defined(__arm64__)
#define _DARWIN_NO_64_BIT_INODE
#endif
#include <sys/stat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/fstat.h>

#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/bsdflags.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bpf/bpf_device.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/common/user_memory.h>

static long native_fstat_observe(int fd, struct linux_stat* output)
{
#ifdef __NR_fstat64
	return LINUX_SYSCALL(__NR_fstat64, fd, output);
#else
	return LINUX_SYSCALL(__NR_fstat, fd, output);
#endif
}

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

long sys_fstat(int fd, struct stat* stat)
{
	int ret;
	struct linux_stat lstat;

	ret = native_fstat_observe(fd, &lstat);

	if (ret < 0)
		return errno_linux_to_bsd(ret);

	bpf_fstat_fixup(fd, &lstat);
	stat_linux_to_bsd(&lstat, stat);
	if (darling_bsdflags_applies(lstat.st_mode))
		stat_set_flags(stat, darling_bsdflags_get_fd(fd));

	return 0;
}

long sys_fstat64(int fd, darling_stat64_t* stat)
{
	int ret;
	struct linux_stat lstat;

	ret = native_fstat_observe(fd, &lstat);

	if (ret < 0)
		return errno_linux_to_bsd(ret);

	bpf_fstat_fixup(fd, &lstat);
	stat_linux_to_bsd64(&lstat, stat);
	if (darling_bsdflags_applies(lstat.st_mode))
		stat_set_flags64(stat, darling_bsdflags_get_fd(fd));

	return 0;
}

#ifndef VARIANT_DYLD
/* Keep the currently selected native surface narrow. Authentication is
 * performed by the dispatcher, not by a socket type or this callback.
 * A BPF snapshot denotes a socket's guest character-device identity,
 * not a Linux dev_t. Do not consult the mutable numeric-fd BPF table. */
static int observe_selected_native(int fd, const struct bpf_stat_snapshot* snapshot,
	struct linux_stat* status)
{
	if (!snapshot)
		return -LINUX_EFAULT;
	if (snapshot->is_bpf != 0 && snapshot->is_bpf != 1)
		return -LINUX_EBADMSG;
	if (snapshot->is_bpf) {
		if (snapshot->mode != (S_IFCHR | S_IRUSR | S_IWUSR) || !snapshot->rdev)
			return -LINUX_EBADMSG;
	} else if (snapshot->mode || snapshot->rdev)
		return -LINUX_EBADMSG;

	long result = native_fstat_observe(fd, status);
	if (result)
		return result < 0 ? (int)result : -LINUX_EBADMSG;
	if (snapshot->is_bpf)
		return S_ISSOCK(status->st_mode) ? 0 : -LINUX_EBADMSG;
	return S_ISFIFO(status->st_mode) ? 0 : -LINUX_EOPNOTSUPP;
}

static int publish_native(void* output, const void* candidate, size_t size)
{
	long count = darling_copyout_counted(output, candidate, size);
	return count < 0 ? (int)count : ((size_t)count == size ? 0 : -LINUX_EFAULT);
}

/* Convert the actual retained socket first. Apply the already Darwin-
 * encoded device number afterwards so it is not converted a second time.
 * Clear all unavailable/reserved fields before using the legacy converter. */
#define APPLY_BPF_SNAPSHOT(candidate, snapshot) do { \
	if ((snapshot)->is_bpf) { \
		(candidate).st_mode = (snapshot)->mode; \
		(candidate).st_rdev = (snapshot)->rdev; \
		(candidate).st_size = 0; \
	} \
} while (0)

int darling_native_fstat_guest(int fd, const struct bpf_stat_snapshot* snapshot,
	struct stat* output)
{
	struct linux_stat status;
	int result = observe_selected_native(fd, snapshot, &status);
	if (result)
		return result;
	struct stat candidate;
	__builtin_memset(&candidate, 0, sizeof(candidate));
	stat_linux_to_bsd(&status, &candidate);
	APPLY_BPF_SNAPSHOT(candidate, snapshot);
	return publish_native(output, &candidate, sizeof(candidate));
}

int darling_native_fstat64_guest(int fd, const struct bpf_stat_snapshot* snapshot,
	darling_stat64_t* output)
{
	struct linux_stat status;
	int result = observe_selected_native(fd, snapshot, &status);
	if (result)
		return result;
	darling_stat64_t candidate;
	__builtin_memset(&candidate, 0, sizeof(candidate));
	stat_linux_to_bsd64(&status, &candidate);
	APPLY_BPF_SNAPSHOT(candidate, snapshot);
	return publish_native(output, &candidate, sizeof(candidate));
}

#undef APPLY_BPF_SNAPSHOT
#endif // !VARIANT_DYLD
