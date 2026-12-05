#include <darling/emulation/common/user_memory.h>

#include <limits.h>
#include <stdint.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

/* Native iovec layout, independent of guest BSD vector declarations. */
struct native_memory_vector {
	void* base;
	size_t length;
};

static long copy_memory(void* destination, const void* source, size_t count,
	bool to_guest)
{
	if (count == 0)
		return 0;
	if (count > (size_t)LONG_MAX)
		return -LINUX_EINVAL;
	if ((uintptr_t)destination > UINTPTR_MAX - (count - 1) ||
		(uintptr_t)source > UINTPTR_MAX - (count - 1))
		return -LINUX_EFAULT;

	struct native_memory_vector local = {
		to_guest ? (void*)source : destination, count
	};
	struct native_memory_vector remote = {
		to_guest ? destination : (void*)source, count
	};
	/* Resolve the current native process for each transfer. This common layer
	 * has no initialization or cached PID that could survive into a fork child. */
	long pid = LINUX_SYSCALL0(__NR_getpid);
	if (pid < 0)
		return pid;
	return LINUX_SYSCALL(to_guest ? __NR_process_vm_writev : __NR_process_vm_readv,
		pid, &local, 1, &remote, 1, 0);
}

long darling_copyin_counted(void* trusted_destination, const void* guest_source,
	size_t count)
{
	return copy_memory(trusted_destination, guest_source, count, false);
}

long darling_copyout_counted(void* guest_destination, const void* trusted_source,
	size_t count)
{
	return copy_memory(guest_destination, trusted_source, count, true);
}
