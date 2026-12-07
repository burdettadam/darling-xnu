/* Test-only fixed-path probe, built solely by DARLING_TEST_READONLY_STAT_PROBE.
 * The authenticated lease, metadata and counted copyout are the existing
 * production implementations, joined through the dormant fstat dispatcher.
 * No public syscall or privilege change. */
#if !defined(__aarch64__) && !defined(__arm64__)
#define _DARWIN_NO_64_BIT_INODE
#endif
#include <sys/stat.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_descriptor.h>
#include <darling/emulation/xnu_syscall/bsd/helper/stat/readonly_guest_stat.h>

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
