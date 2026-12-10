#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_guest_path.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_descriptor.h>
#include <darling/emulation/common/user_memory.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/conversion/errno.h>

static long select_path(const char* path, size_t page_size,
	char captured[DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY], uint32_t* route)
{
	long length = darling_copyinstr(captured, path, DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY, page_size);
	if (length < 0)
		return length;
	if (!length)
		return -LINUX_ENOENT;
	int result = darling_readonly_file_route(route);
	if (result)
		return result;
	if (*route != DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE && *route != DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED)
		return -LINUX_EBADMSG;
	return length;
}

static int directory_relative(int directory, const char* path)
{
	return path[0] != '/' && directory != BSD_AT_FDCWD;
}

long darling_readonly_readlink_dispatch_bsd(int directory, const char* path, size_t page_size,
	char* output, size_t count, darling_native_readlinkat_bsd_fn native_readlink)
{
	char captured[DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY];
	uint32_t route = UINT32_MAX;
	long length = select_path(path, page_size, captured, &route);
	if (length < 0)
		return errno_linux_to_bsd(length);
	if (route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE)
		return native_readlink ? native_readlink(directory, captured, output, count) :
			errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
	long result = directory_relative(directory, captured) ?
		darling_readonly_readlink_at_guest(directory, captured, (size_t)length, output, count) :
		darling_readonly_readlink_path_guest(captured, (size_t)length, output, count);
	return result < 0 ? errno_linux_to_bsd(result) : result;
}

long darling_readonly_access_dispatch_bsd(int directory, const char* path, size_t page_size,
	int mode, int flags, darling_native_faccessat_bsd_fn native_access)
{
	char captured[DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY];
	uint32_t route = UINT32_MAX;
	long length = select_path(path, page_size, captured, &route);
	if (length < 0)
		return errno_linux_to_bsd(length);
	if (route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE)
		return native_access ? native_access(directory, captured, mode, flags) :
			errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
	if ((mode & ~7) || (flags & ~(BSD_AT_EACCESS | BSD_AT_SYMLINK_NOFOLLOW)))
		return errno_linux_to_bsd(-LINUX_EINVAL);
	uint32_t basis = flags & BSD_AT_EACCESS ? DSERVER_READONLY_FILESYSTEM_CREDENTIAL_EFFECTIVE :
		DSERVER_READONLY_FILESYSTEM_CREDENTIAL_REAL;
	uint32_t policy = flags & BSD_AT_SYMLINK_NOFOLLOW ? DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN :
		DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW;
	int result = directory_relative(directory, captured) ?
		darling_readonly_access_at(directory, captured, (size_t)length, (uint32_t)mode, basis, policy) :
		darling_readonly_access_path(captured, (size_t)length, (uint32_t)mode, basis, policy);
	return errno_linux_to_bsd(result);
}
