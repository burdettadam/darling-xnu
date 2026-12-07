/* Test-only fixed-path probe, built solely by DARLING_TEST_READONLY_STAT_PROBE.
 * The authenticated lease, metadata and counted copyout are the existing
 * production implementations, joined through the dormant fstat dispatcher.
 * No public syscall or privilege change. */
#if !defined(__aarch64__) && !defined(__arm64__)
#define _DARWIN_NO_64_BIT_INODE
#endif
#include <sys/stat.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/common/user_memory.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/fstat.h>
#include <darlingserver/rpc.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_descriptor.h>
#include <darling/emulation/xnu_syscall/bsd/helper/stat/readonly_guest_stat.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bpf/bpf_device.h>

#define SAME_TIME(field) (legacy.st_##field##timespec.tv_sec == wide.st_##field##timespec.tv_sec && \
	legacy.st_##field##timespec.tv_nsec == wide.st_##field##timespec.tv_nsec)

VISIBLE
int __darling_test_readonly_stat(void* output)
{
	static const char path[] = "/private/config";
	struct darling_readonly_operand operand = DARLING_READONLY_OPERAND_INITIALIZER;
	struct darling_readonly_operand alias = DARLING_READONLY_OPERAND_INITIALIZER;
	struct darling_readonly_metadata metadata;
	struct stat legacy;
	darling_stat64_t wide;
	int result = darling_readonly_open_absolute_policy(path, sizeof(path) - 1,
		DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW, &operand, &metadata);
	if (result)
		goto cleanup;

	/* Exercise the real retained-descriptor classifier, not a fabricated
	 * operand or an independent reopen of the path. */
	result = darling_readonly_acquire(operand.fd, &alias);
	if (result)
		goto cleanup;
	if (alias.fd == operand.fd || alias.route != DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED) {
		result = -LINUX_EIO;
		goto cleanup;
	}
	/* An invalid caller descriptor must fail capture before delivery. */
	if (darling_readonly_fstat_dispatch(-1, &legacy, 0) != -LINUX_EBADF ||
		darling_readonly_fstat64_dispatch(-1, &wide, 0) != -LINUX_EBADF) {
		result = -LINUX_EIO;
		goto cleanup;
	}

	/* No native callback is supplied: this selected managed fixture must
	 * classify and deliver through the dispatcher, never native fallback. */
	result = darling_readonly_fstat_dispatch(operand.fd, &legacy, 0);
	if (result)
		goto cleanup;

	/* Closing the first alias must not retire the open description. */
	darling_readonly_release(&operand);
	result = darling_readonly_fstat64_dispatch(alias.fd, &wide, 0);
	if (result)
		goto cleanup;
	if (legacy.st_dev != wide.st_dev || legacy.st_ino != wide.st_ino ||
		legacy.st_mode != wide.st_mode || legacy.st_nlink != wide.st_nlink ||
		legacy.st_uid != wide.st_uid || legacy.st_gid != wide.st_gid ||
		legacy.st_rdev != wide.st_rdev || legacy.st_size != wide.st_size ||
		legacy.st_blocks != wide.st_blocks || legacy.st_blksize != wide.st_blksize ||
		legacy.st_flags != wide.st_flags || legacy.st_gen != wide.st_gen ||
		!SAME_TIME(a) || !SAME_TIME(m) || !SAME_TIME(c)) {
		result = -LINUX_EIO;
		goto cleanup;
	}

	/* Keep the actual guest output, including inaccessible and partial
	 * guard-page destinations, on the same production delivery path. */
	result = darling_readonly_fstat64_dispatch(alias.fd, (darling_stat64_t*)output, 0);
cleanup:
	darling_readonly_release(&alias);
	darling_readonly_release(&operand);
	return result ? errno_linux_to_bsd(result) : 0;
}

#undef SAME_TIME

static void close_test_fd(int* fd)
{
	if (*fd >= 0)
		LINUX_SYSCALL(__NR_close, *fd);
	*fd = -1;
}

VISIBLE
int __darling_test_native_fstat(void)
{
	int owned[2] = { -1, -1 }, unowned[2] = { -1, -1 };
	struct darling_readonly_operand alias = DARLING_READONLY_OPERAND_INITIALIZER;
	struct stat legacy;
	darling_stat64_t wide, writer, untouched;
	int result = darling_readonly_probe();
	if (result)
		goto cleanup;
	result = dserver_rpc_native_pipe_create(&owned[0], &owned[1]);
	if (result)
		goto cleanup;
	if (owned[0] < 0 || owned[1] < 0 || owned[0] == owned[1]) {
		result = -LINUX_EIO;
		goto cleanup;
	}
	result = darling_readonly_acquire(owned[0], &alias);
	if (result)
		goto cleanup;
	if (alias.fd == owned[0] || alias.route != DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE) {
		result = -LINUX_EIO;
		goto cleanup;
	}
	result = darling_readonly_fstat_dispatch(owned[0], &legacy, darling_native_fstat_guest);
	if (result)
		goto cleanup;
	close_test_fd(&owned[0]);
	result = darling_readonly_fstat64_dispatch(alias.fd, &wide, darling_native_fstat64_guest);
	if (result)
		goto cleanup;
	result = darling_readonly_fstat64_dispatch(owned[1], &writer, darling_native_fstat64_guest);
	if (result)
		goto cleanup;
	if (!S_ISFIFO(legacy.st_mode) || !S_ISFIFO(wide.st_mode) ||
		!S_ISFIFO(writer.st_mode) || !wide.st_ino ||
		legacy.st_ino != (__typeof__(legacy.st_ino))wide.st_ino ||
		legacy.st_dev != wide.st_dev || writer.st_dev != wide.st_dev ||
		writer.st_ino != wide.st_ino || legacy.st_mode != wide.st_mode ||
		writer.st_mode != wide.st_mode || legacy.st_uid != wide.st_uid ||
		legacy.st_gid != wide.st_gid) {
		result = -LINUX_EIO;
		goto cleanup;
	}

	/* Native routing requires an explicit callback. A callback-free native
	 * result or unregistered FIFO must leave the output untouched. */
	__builtin_memset(&untouched, 0, sizeof(untouched));
	untouched.st_ino = 123;
	untouched.st_size = 456;
	if (darling_readonly_fstat64_dispatch(alias.fd, &untouched, 0) != -LINUX_EOPNOTSUPP ||
		untouched.st_ino != 123 || untouched.st_size != 456 ||
		darling_readonly_fstat64_dispatch(alias.fd, 0, darling_native_fstat64_guest) != -LINUX_EFAULT) {
		result = -LINUX_EIO;
		goto cleanup;
	}
	result = (int)LINUX_SYSCALL(__NR_pipe2, unowned, LINUX_O_CLOEXEC);
	if (result)
		goto cleanup;
	if (darling_readonly_fstat64_dispatch(unowned[0], &untouched, darling_native_fstat64_guest) != -LINUX_EBADF ||
		untouched.st_ino != 123 || untouched.st_size != 456)
		result = -LINUX_EIO;

cleanup:
	darling_readonly_release(&alias);
	close_test_fd(&owned[0]);
	close_test_fd(&owned[1]);
	close_test_fd(&unowned[0]);
	close_test_fd(&unowned[1]);
	return result ? errno_linux_to_bsd(result) : 0;
}

/* Called only by the opt-in synthetic cookie capture probe after the
 * original socket number has been replaced and registry authority retired.
 * Authenticate the exact privately retained alias with the real Server
 * classifier, then project the captured metadata, not any current slot.
 * This uses local sockets, never raw packet capabilities. */
int darling_test_project_captured_bpf(int* owned_fd, const struct bpf_stat_snapshot* snapshot)
{
	if (!owned_fd || !snapshot || snapshot->is_bpf != 1)
		return -LINUX_EINVAL;
	int original = *owned_fd;
	struct darling_readonly_operand operand = DARLING_READONLY_OPERAND_INITIALIZER;
	int result = darling_readonly_adopt_retained(owned_fd, &operand);
	if (result)
		return result;
	if (operand.fd != original || *owned_fd != -1 ||
		operand.route != DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE) {
		result = -LINUX_EIO;
		goto cleanup;
	}
	struct stat legacy;
	darling_stat64_t wide, untouched;
	result = darling_native_fstat_guest(operand.fd, snapshot, &legacy);
	if (result)
		goto cleanup;
	result = darling_native_fstat64_guest(operand.fd, snapshot, &wide);
	if (result)
		goto cleanup;
	if (!S_ISCHR(legacy.st_mode) || !S_ISCHR(wide.st_mode) ||
		legacy.st_mode != snapshot->mode || wide.st_mode != snapshot->mode ||
		legacy.st_rdev != snapshot->rdev || wide.st_rdev != snapshot->rdev ||
		legacy.st_size || wide.st_size || legacy.st_dev != wide.st_dev ||
		legacy.st_ino != (__typeof__(legacy.st_ino))wide.st_ino ||
		legacy.st_flags || wide.st_flags || legacy.st_gen || wide.st_gen ||
		wide.st_birthtimespec.tv_sec || wide.st_birthtimespec.tv_nsec) {
		result = -LINUX_EIO;
		goto cleanup;
	}
	__builtin_memset(&untouched, 0, sizeof(untouched));
	untouched.st_ino = 123;
	untouched.st_size = 456;
	const struct bpf_stat_snapshot ordinary = {0};
	const struct bpf_stat_snapshot malformed = { .is_bpf = 2 };
	if (darling_native_fstat64_guest(operand.fd, &ordinary, &untouched) != -LINUX_EOPNOTSUPP ||
		darling_native_fstat64_guest(operand.fd, &malformed, &untouched) != -LINUX_EBADMSG ||
		darling_native_fstat64_guest(operand.fd, 0, &untouched) != -LINUX_EFAULT ||
		darling_native_fstat64_guest(-1, snapshot, &untouched) != -LINUX_EBADF ||
		untouched.st_ino != 123 || untouched.st_size != 456 ||
		darling_native_fstat64_guest(operand.fd, snapshot, 0) != -LINUX_EFAULT)
		result = -LINUX_EIO;

cleanup:
	darling_readonly_release(&operand);
	return result;
}
