#include <darling/emulation/common/user_memory.h>

#include <limits.h>
#include <stdint.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/conversion/iovec.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

static int memory_range_status(const void* destination, const void* source, size_t count)
{
	if (count == 0)
		return 0;
	if (count > (size_t)LONG_MAX)
		return -LINUX_EINVAL;
	if ((uintptr_t)destination > UINTPTR_MAX - (count - 1) ||
		(uintptr_t)source > UINTPTR_MAX - (count - 1))
		return -LINUX_EFAULT;
	return 0;
}

static long copy_memory(void* destination, const void* source, size_t count,
	bool to_guest)
{
	int status = memory_range_status(destination, source, count);
	if (status < 0 || count == 0)
		return status;

	/* The Linux ABI can differ from the guest's pointer-array byte order. */
	struct linux_iovec local, remote;
#ifdef LINUX_ABI_GUEST_BIG_ENDIAN
	local.iov_base = (unsigned long)(to_guest ? (void*)source : destination);
	remote.iov_base = (unsigned long)(to_guest ? destination : (void*)source);
#else
	local.iov_base = to_guest ? (void*)source : destination;
	remote.iov_base = to_guest ? destination : (void*)source;
#endif
	local.iov_len = remote.iov_len = count;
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

long darling_copyinstr(char* trusted_destination, const char* guest_source,
	size_t capacity, size_t native_page_size)
{
	if (native_page_size == 0 || native_page_size > (size_t)LONG_MAX ||
		(native_page_size & (native_page_size - 1)) != 0)
		return -LINUX_EINVAL;
	int status = memory_range_status(trusted_destination, guest_source, capacity);
	if (status < 0)
		return status;
	if (capacity == 0)
		return -LINUX_ENAMETOOLONG;
	for (size_t copied = 0; copied < capacity;) {
		uintptr_t address = (uintptr_t)guest_source + copied;
		size_t count = native_page_size - (address & (native_page_size - 1));
		if (count > capacity - copied)
			count = capacity - copied;
		/* Do not require inaccessible bytes in a later page merely to acquire
		 * a string that terminates in this one. Inspect only copied bytes. */
		long actual = darling_copyin_counted(trusted_destination + copied,
			(const void*)address, count);
		if (actual < 0)
			return actual;
		for (size_t index = 0; index < (size_t)actual; ++index)
			if (trusted_destination[copied + index] == '\0')
				return (long)(copied + index);
		if ((size_t)actual != count)
			return -LINUX_EFAULT;
		copied += count;
	}
	return -LINUX_ENAMETOOLONG;
}
