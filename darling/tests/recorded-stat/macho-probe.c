/* Test-only fixed-path probe, built solely by DARLING_TEST_READONLY_STAT_PROBE.
 * The authenticated lease, metadata and counted copyout are the existing
 * production implementations. No public syscall or privilege change. */
#if !defined(__aarch64__) && !defined(__arm64__)
#define _DARWIN_NO_64_BIT_INODE
#endif
#include <sys/stat.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_descriptor.h>
#include <darling/emulation/xnu_syscall/bsd/helper/stat/readonly_guest_stat.h>

VISIBLE
int __darling_test_readonly_stat(void* output)
{
	static const char path[] = "/private/config";
	struct darling_readonly_operand operand = DARLING_READONLY_OPERAND_INITIALIZER;
	struct darling_readonly_metadata metadata;
	int result = darling_readonly_open_absolute_policy(path, sizeof(path) - 1,
		DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW, &operand, &metadata);
	if (result)
		return errno_linux_to_bsd(result);
	result = darling_readonly_regular_stat64_guest(&operand, (darling_stat64_t*)output);
	darling_readonly_release(&operand);
	return result ? errno_linux_to_bsd(result) : 0;
}
