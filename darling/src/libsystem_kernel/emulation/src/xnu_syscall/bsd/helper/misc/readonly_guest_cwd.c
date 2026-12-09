#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_guest_cwd.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_descriptor.h>
#include <darling/emulation/common/user_memory.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/duct_errno.h>

long darling_readonly_chdir_dispatch_bsd(const char* path, size_t native_page_size,
	uint32_t operation, darling_native_chdir_bsd_fn native_chdir)
{
	char captured[DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY];
	const char* selected = NULL;
	size_t length = 0;
	if (operation == DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR ||
		operation == DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CHDIR) {
		long copied = darling_copyinstr(captured, path, sizeof(captured), native_page_size);
		if (copied < 0)
			return errno_linux_to_bsd((int)copied);
		if (!copied)
			return errno_linux_to_bsd(-LINUX_ENOENT);
		selected = captured;
		length = (size_t)copied;
	} else if (operation != DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CLEAR || path) {
		return errno_linux_to_bsd(-LINUX_EINVAL);
	}
	uint32_t route = UINT32_MAX;
	int result = darling_readonly_cwd(operation, selected, length, &route);
	if (result)
		return errno_linux_to_bsd(result);
	if (route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE)
		return native_chdir ? native_chdir(selected) : errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
	return route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED ? 0 : errno_linux_to_bsd(-LINUX_EBADMSG);
}

#if defined(DARLING_TEST_PUBLIC_DIRECTORY) && !defined(VARIANT_DYLD)
long darling_readonly_fchdir_dispatch_bsd(int descriptor, uint32_t operation,
	darling_native_fchdir_bsd_fn native_fchdir)
{
	if (operation != DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR &&
		operation != DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CHDIR)
		return errno_linux_to_bsd(-LINUX_EINVAL);
	uint32_t route = UINT32_MAX;
	int result = darling_readonly_file_route(&route);
	if (result)
		return errno_linux_to_bsd(result);
	if (route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE)
		return native_fchdir ? native_fchdir(descriptor) : errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
	if (route != DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED)
		return errno_linux_to_bsd(-LINUX_EBADMSG);
	return errno_linux_to_bsd(darling_readonly_descriptor_cwd(descriptor, operation));
}
#endif
