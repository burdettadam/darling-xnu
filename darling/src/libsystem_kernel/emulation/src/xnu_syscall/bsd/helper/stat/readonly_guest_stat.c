/* Match the existing stat converter's public ABI selection. */
#if !defined(__aarch64__) && !defined(__arm64__)
#define _DARWIN_NO_64_BIT_INODE
#endif
#include <sys/stat.h>
#include <darling/emulation/xnu_syscall/bsd/helper/stat/readonly_guest_stat.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_descriptor.h>
#include <darling/emulation/conversion/stat/recorded.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/common/user_memory.h>

static int copy_stat(void* output, const void* candidate, size_t size)
{
	long copied = darling_copyout_counted(output, candidate, size);
	if (copied < 0)
		return (int)copied;
	return (size_t)copied == size ? 0 : -LINUX_EFAULT;
}

int darling_readonly_regular_stat_guest(const struct darling_readonly_operand* operand,
	struct stat* output)
{
	struct darling_recorded_regular_stat values;
	int result = darling_readonly_regular_stat(operand, &values);
	if (result)
		return result;
	struct stat candidate;
	result = darling_recorded_regular_stat_project(&values, &candidate);
	return result ? result : copy_stat(output, &candidate, sizeof(candidate));
}

int darling_readonly_regular_stat64_guest(const struct darling_readonly_operand* operand,
	darling_stat64_t* output)
{
	struct darling_recorded_regular_stat values;
	int result = darling_readonly_regular_stat(operand, &values);
	if (result)
		return result;
	darling_stat64_t candidate;
	result = darling_recorded_regular_stat_project64(&values, &candidate);
	return result ? result : copy_stat(output, &candidate, sizeof(candidate));
}
