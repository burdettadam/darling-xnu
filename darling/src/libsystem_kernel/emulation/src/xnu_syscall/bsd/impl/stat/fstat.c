#include <darling/emulation/xnu_syscall/bsd/impl/stat/fstat.h>

#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/xnu_syscall/bsd/helper/stat/birthtime.h>
#include <darling/emulation/xnu_syscall/bsd/helper/stat/held_owner.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/bsdflags.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bpf/bpf_device.h>
#if defined(DARLING_HELD_PATH_METADATA) && !defined(VARIANT_DYLD)
#include <darling/emulation/common/internal_fd.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/conversion/fcntl/open.h>
#endif
#if (defined(DARLING_TEST_PUBLIC_FILE_OPEN) || defined(DARLING_TEST_STARTUP_PIPE_STREAMS)) && !defined(VARIANT_DYLD)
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

static int read_fstat(int fd, struct linux_stat* native)
{
#ifdef __NR_fstat64
	int ret = LINUX_SYSCALL(__NR_fstat64, fd, native);
#else
	int ret = LINUX_SYSCALL(__NR_fstat, fd, native);
#endif
	return ret < 0 ? errno_linux_to_bsd(ret) : 0;
}

#if defined(DARLING_HELD_PATH_METADATA) && !defined(VARIANT_DYLD)
static int has_guest_owner(unsigned int native_mode)
{
	// Only regular files, directories and symlinks have installation records.
	// Other objects keep native descriptor stat even when the FD table is full.
	switch (native_mode & 0170000) {
		case 0100000: // regular
		case 0040000: // directory
		case 0120000: // symbolic link
			return 1;
		default:
			return 0;
	}
}
#endif

static int collect_fstat(int fd, int state_fd, struct linux_stat* native, unsigned int* flags,
		struct darling_birthtime* birth, struct darling_held_owner* owner)
{
	*owner = (struct darling_held_owner){0};
	int ret = read_fstat(fd, native);
	if (ret < 0)
		return ret;
#if defined(DARLING_HELD_PATH_METADATA) && !defined(VARIANT_DYLD)
	int held = -1;
	if (has_guest_owner(native->st_mode)) {
		// Re-read through a private path handle so stat and the owner query
		// see one object. Closing a dup of a normal file descriptor would
		// release the caller's POSIX record locks on that file.
		const uint64_t device = native->st_dev, inode = native->st_ino;
		char path[64];
		__simple_sprintf(path, "/proc/self/fd/%d", fd);
		held = LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, path, LINUX_O_PATH | LINUX_O_CLOEXEC, 0);
		if (held < 0)
			return errno_linux_to_bsd(held);
		fd = held = darling_internal_fd(held);
		ret = read_fstat(fd, native);
		if (ret == 0 && (device != native->st_dev || inode != native->st_ino))
			ret = -EBADF;
		if (ret == 0)
			ret = darling_stat_held_owner(fd, native, owner);
	}
#endif
	if (ret == 0) {
		bpf_fstat_fixup(state_fd, native);
		if (birth)
			darling_birthtime_fd(fd, birth);
		*flags = darling_bsdflags_applies(native->st_mode) ? darling_bsdflags_get_fd(fd) : 0;
	}
#if defined(DARLING_HELD_PATH_METADATA) && !defined(VARIANT_DYLD)
	if (held >= 0)
		LINUX_SYSCALL(__NR_close, held);
#endif
	return ret;
}

#if defined(__aarch64__) || defined(__arm64__)
// Darwin arm64 has only the wide inode layout.
#define native_fstat native_fstat64
#else
static long native_fstat(int fd, int state_fd, struct stat* stat)
{
	struct linux_stat lstat;
	struct darling_held_owner owner;
	unsigned int flags;
	int ret = collect_fstat(fd, state_fd, &lstat, &flags, NULL, &owner);
	if (ret < 0)
		return ret;
	stat_linux_to_bsd(&lstat, stat);
	if (owner.bound)
		stat_set_guest_owner(stat, owner.uid, owner.gid);
	stat_set_flags(stat, flags);
	return 0;
}
#endif

static long native_fstat64(int fd, int state_fd, darling_stat64_t* stat)
{
	struct linux_stat lstat;
	struct darling_held_owner owner;
	unsigned int flags;
	struct darling_birthtime birth;
	int ret = collect_fstat(fd, state_fd, &lstat, &flags, &birth, &owner);
	if (ret < 0)
		return ret;
	stat_linux_to_bsd64(&lstat, stat);
	if (owner.bound)
		stat_set_guest_owner64(stat, owner.uid, owner.gid);
	stat_set_birthtime64(stat, birth.seconds, birth.nanoseconds);
	stat_set_flags64(stat, flags);
	return 0;
}


long sys_fstat(int fd, struct stat* stat)
{
#if defined(DARLING_TEST_PUBLIC_FILE_READ) && !defined(VARIANT_DYLD)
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
#if defined(DARLING_TEST_PUBLIC_FILE_READ) && !defined(VARIANT_DYLD)
	return darling_readonly_fstat64_open_dispatch_bsd(fd, stat, native_fstat64);
#elif defined(DARLING_TEST_STARTUP_PIPE_STREAMS) && !defined(VARIANT_DYLD)
	return darling_owned_pipe_fstat64_bsd(fd, stat, native_fstat64);
#elif defined(DARLING_TEST_PUBLIC_FILE_OPEN) && !defined(VARIANT_DYLD)
	return darling_readonly_fstat64_open_dispatch_bsd(fd, stat, native_fstat64);
#else
	return native_fstat64(fd, fd, stat);
#endif
}
