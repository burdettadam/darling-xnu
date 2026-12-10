#include <darling/emulation/xnu_syscall/bsd/helper/misc/exec_environment.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/common/user_memory.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/conversion/fcntl/fcntl.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/conversion/mman/duct_mman.h>
#include <darling/emulation/linux_premigration/elfcalls_wrapper.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darlingserver/exec-startup.h>

#define EXEC_NATIVE_SC_PAGESIZE 30

static long environment_fcntl(int descriptor, int command, int argument)
{
#ifdef __NR_fcntl64
	return LINUX_SYSCALL(__NR_fcntl64, descriptor, command, argument);
#else
	return LINUX_SYSCALL(__NR_fcntl, descriptor, command, argument);
#endif
}

static long environment_storage(void)
{
/* Temporary storage belongs to the native wrapper and cannot use the guest
 * allocator or a pathname routed through the selected filesystem. */
#ifdef __NR_mmap2
	return LINUX_SYSCALL(__NR_mmap2, NULL, DSERVER_EXEC_ENVIRONMENT_STORAGE_LIMIT,
		LINUX_PROT_READ | LINUX_PROT_WRITE, LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS, -1, 0);
#else
	return LINUX_SYSCALL(__NR_mmap, NULL, DSERVER_EXEC_ENVIRONMENT_STORAGE_LIMIT,
		LINUX_PROT_READ | LINUX_PROT_WRITE, LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS, -1, 0);
#endif
}

static int capture_strings(const char* const* environment, uint8_t* bytes,
	size_t page_size, size_t* blob_size)
{
	uint32_t count = 0, string_bytes = 0;
	for (;;) {
		const char* entry = NULL;
		if (environment) {
			size_t offset = (size_t)count * sizeof(entry);
			if ((uintptr_t)environment > UINTPTR_MAX - offset)
				return -LINUX_EFAULT;
			long copied = darling_copyin_counted(&entry,
				(const void*)((uintptr_t)environment + offset), sizeof(entry));
			if (copied < 0 || (size_t)copied != sizeof(entry))
				return copied < 0 ? (int)copied : -LINUX_EFAULT;
		}
		if (!entry)
			break;
		if (count == DSERVER_EXEC_ENVIRONMENT_COUNT_LIMIT)
			return -LINUX_E2BIG;
		/* Charge both the new entry and the terminating pointer before copying.
		 * Each pointer and string is read into private storage only once; caller
		 * mutation cannot change the already captured prefix. */
		size_t used = DSERVER_EXEC_ENVIRONMENT_HEADER_SIZE + string_bytes +
			((size_t)count + 2) * DSERVER_EXEC_ENVIRONMENT_POINTER_SIZE;
		if (used >= DSERVER_EXEC_ENVIRONMENT_STORAGE_LIMIT)
			return -LINUX_E2BIG;
		long length = darling_copyinstr((char*)bytes + DSERVER_EXEC_ENVIRONMENT_HEADER_SIZE +
			string_bytes, entry, DSERVER_EXEC_ENVIRONMENT_STORAGE_LIMIT - used, page_size);
		if (length < 0)
			return length == -LINUX_ENAMETOOLONG ? -LINUX_E2BIG : (int)length;
		string_bytes += (uint32_t)length + 1;
		++count;
	}
	if (!dserver_exec_environment_encode(bytes, DSERVER_EXEC_ENVIRONMENT_HEADER_SIZE,
		count, string_bytes))
		return -LINUX_E2BIG;
	*blob_size = DSERVER_EXEC_ENVIRONMENT_HEADER_SIZE + string_bytes;
	return 0;
}

int darling_exec_environment_capture(const char* const* environment, int* output)
{
	if (!output)
		return -LINUX_EINVAL;
	long page_size = native_sysconf(EXEC_NATIVE_SC_PAGESIZE);
	if (page_size <= 0 || ((size_t)page_size & ((size_t)page_size - 1)))
		return -LINUX_EINVAL;
	long allocation = environment_storage();
	if ((uintptr_t)allocation >= (uintptr_t)-4095)
		return (int)allocation;
	uint8_t* bytes = (uint8_t*)allocation;
	size_t blob_size = 0;
	int writer = -1, reader = -1;
	int result = capture_strings(environment, bytes, (size_t)page_size, &blob_size);
	if (result)
		goto finish;
	long native = LINUX_SYSCALL(__NR_memfd_create, "darling-exec-environment",
		LINUX_MFD_CLOEXEC | LINUX_MFD_ALLOW_SEALING);
	if (native < 0) {
		result = (int)native;
		goto finish;
	}
	writer = (int)native;
	for (size_t written = 0; written < blob_size;) {
		native = LINUX_SYSCALL(__NR_write, writer, bytes + written, blob_size - written);
		if (native == -LINUX_EINTR)
			continue;
		if (native <= 0) {
			result = native < 0 ? (int)native : -LINUX_EIO;
			goto finish;
		}
		written += (size_t)native;
	}
	native = environment_fcntl(writer, LINUX_F_ADD_SEALS,
		LINUX_F_SEAL_WRITE | LINUX_F_SEAL_GROW | LINUX_F_SEAL_SHRINK | LINUX_F_SEAL_SEAL);
	if (native < 0) {
		result = (int)native;
		goto finish;
	}
	/* Reopen only this owned anonymous object, never a guest pathname. The
	 * inherited reference is read-only as well as fully sealed. */
	char path[64];
	__simple_snprintf(path, sizeof(path), "/proc/self/fd/%d", writer);
	native = LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, path, LINUX_O_RDONLY | LINUX_O_CLOEXEC, 0);
	if (native < 0) {
		result = (int)native;
		goto finish;
	}
	reader = (int)native;
	if (reader < 3) {
		native = environment_fcntl(reader, LINUX_F_DUPFD_CLOEXEC, 3);
		if (native < 0) {
			result = (int)native;
			goto finish;
		}
		LINUX_SYSCALL(__NR_close, reader);
		reader = (int)native;
	}
	*output = reader;
	reader = -1;
finish:
	if (reader >= 0) LINUX_SYSCALL(__NR_close, reader);
	if (writer >= 0) LINUX_SYSCALL(__NR_close, writer);
	LINUX_SYSCALL(__NR_munmap, bytes, DSERVER_EXEC_ENVIRONMENT_STORAGE_LIMIT);
	return result;
}
