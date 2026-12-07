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
#include <darling/emulation/xnu_syscall/bsd/helper/bpf/bpf_device.h>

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

#ifndef VARIANT_DYLD
/* One private capture, then one authenticated adoption of that exact alias.
 * The capture provider publishes its snapshot before the RPC; no registry
 * lock is held during classification or guest memory delivery. Adoption
 * consumes the nonnegative owned fd into the freshly initialized operand on
 * success or closes it on failure. Never classify the original numeric fd. */
static int capture_and_classify(int fd, struct darling_readonly_operand* operand,
	struct bpf_stat_snapshot* snapshot)
{
	long captured = bpf_device_capture_stat(fd, snapshot);
	if (captured < 0)
		return (int)captured;
	int owned_fd = (int)captured;
	int result = darling_readonly_adopt_retained(&owned_fd, operand);
	if (result)
		return result;
	/* BPF is a native device identity, not authority to override a managed
	 * route. A disagreement is terminal and never publishes metadata. */
	if (snapshot->is_bpf && operand->route != DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE) {
		darling_readonly_release(operand);
		return -LINUX_EBADMSG;
	}
	return 0;
}

int darling_readonly_fstat_dispatch(int fd, struct stat* output,
	darling_native_stat_guest_fn native_stat)
{
	struct darling_readonly_operand operand = DARLING_READONLY_OPERAND_INITIALIZER;
	struct bpf_stat_snapshot snapshot = {0};
	int result = capture_and_classify(fd, &operand, &snapshot);
	if (result)
		return result;
	if (operand.route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED)
		result = darling_readonly_regular_stat_guest(&operand, output);
	else if (operand.route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE)
		result = native_stat ? native_stat(operand.fd, &snapshot, output) : -LINUX_EOPNOTSUPP;
	else
		result = -LINUX_EBADMSG;
	darling_readonly_release(&operand);
	return result;
}

int darling_readonly_fstat64_dispatch(int fd, darling_stat64_t* output,
	darling_native_stat64_guest_fn native_stat)
{
	struct darling_readonly_operand operand = DARLING_READONLY_OPERAND_INITIALIZER;
	struct bpf_stat_snapshot snapshot = {0};
	int result = capture_and_classify(fd, &operand, &snapshot);
	if (result)
		return result;
	if (operand.route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED)
		result = darling_readonly_regular_stat64_guest(&operand, output);
	else if (operand.route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE)
		result = native_stat ? native_stat(operand.fd, &snapshot, output) : -LINUX_EOPNOTSUPP;
	else
		result = -LINUX_EBADMSG;
	darling_readonly_release(&operand);
	return result;
}

#endif // !VARIANT_DYLD
