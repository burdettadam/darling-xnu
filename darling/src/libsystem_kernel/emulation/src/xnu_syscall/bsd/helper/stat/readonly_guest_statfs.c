#include <darling/emulation/xnu_syscall/bsd/helper/stat/readonly_guest_statfs.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_descriptor.h>
#include <darling/emulation/common/user_memory.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/conversion/errno.h>
#include <limits.h>
#include <stdint.h>

/* bsd/sys/mount.h; the private wire flag is not a native mount flag. */
#define BSD_MNT_RDONLY UINT32_C(1)

static int copy_projection(void* output, const void* value, size_t size)
{
	long copied = darling_copyout_counted(output, value, size);
	return copied < 0 ? (int)copied : (size_t)copied == size ? 0 : -LINUX_EFAULT;
}

static int legacy_representable(const struct darling_recorded_statfs* value)
{
	if (sizeof(long) == 4 && (value->present & DARLING_RECORDED_STATFS_BLOCK_SIZE) && value->block_size > INT32_MAX)
		return 0;
	const struct { uint32_t bit; uint64_t count; } counts[] = {
		{ DARLING_RECORDED_STATFS_BLOCKS, value->blocks },
		{ DARLING_RECORDED_STATFS_FREE_BLOCKS, value->free_blocks },
		{ DARLING_RECORDED_STATFS_AVAILABLE_BLOCKS, value->available_blocks },
		{ DARLING_RECORDED_STATFS_FILES, value->files },
		{ DARLING_RECORDED_STATFS_FREE_FILES, value->free_files },
	};
	for (unsigned i = 0; i < sizeof(counts) / sizeof(counts[0]); ++i)
		if ((value->present & counts[i].bit) && counts[i].count > (uint64_t)LONG_MAX)
			return 0;
	return !(value->present & DARLING_RECORDED_STATFS_TYPE) || value->filesystem_type <= INT16_MAX;
}

static int publish_statfs(const struct darling_recorded_statfs* value, void* output, int wide)
{
	if (!darling_recorded_statfs_valid_transport(value))
		return -LINUX_EBADMSG;
	if (!wide && !legacy_representable(value))
		return -LINUX_EOVERFLOW;
	struct bsd_statfs64 projected;
	__builtin_memset(&projected, 0, sizeof(projected));
	/* statfs(2) defines unavailable scalar fields as -1. Keep explicit wire
	 * absence instead of inventing backing-volume capacity or ownership.
	 * https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/statfs.2.html */
#define SCALAR(bit, member, fallback) ((value->present & (bit)) ? value->member : (fallback))
	projected.f_bsize = SCALAR(DARLING_RECORDED_STATFS_BLOCK_SIZE, block_size, UINT32_MAX);
	projected.f_iosize = SCALAR(DARLING_RECORDED_STATFS_IO_SIZE, io_size, -1);
	projected.f_blocks = (long long)SCALAR(DARLING_RECORDED_STATFS_BLOCKS, blocks, UINT64_MAX);
	projected.f_bfree = (long long)SCALAR(DARLING_RECORDED_STATFS_FREE_BLOCKS, free_blocks, UINT64_MAX);
	projected.f_bavail = (long long)SCALAR(DARLING_RECORDED_STATFS_AVAILABLE_BLOCKS, available_blocks, UINT64_MAX);
	projected.f_files = (long long)SCALAR(DARLING_RECORDED_STATFS_FILES, files, UINT64_MAX);
	projected.f_ffree = (long long)SCALAR(DARLING_RECORDED_STATFS_FREE_FILES, free_files, UINT64_MAX);
	projected.f_owner = SCALAR(DARLING_RECORDED_STATFS_OWNER, owner, UINT32_MAX);
	projected.f_type = SCALAR(DARLING_RECORDED_STATFS_TYPE, filesystem_type, UINT32_MAX);
	projected.f_fssubtype = SCALAR(DARLING_RECORDED_STATFS_SUBTYPE, subtype, UINT32_MAX);
#undef SCALAR
	const int32_t fsid[2] = { value->fsid0, value->fsid1 };
	__builtin_memcpy(&projected.f_fsid, fsid, sizeof(fsid));
	projected.f_flags = value->flags & DARLING_RECORDED_STATFS_READONLY ? BSD_MNT_RDONLY : 0;
	__builtin_memcpy(projected.f_fstypename, value->type_name, value->type_name_length);
	__builtin_memcpy(projected.f_mntonname, value->mount_name, value->mount_name_length);
	__builtin_memcpy(projected.f_mntfromname, value->source_name, value->source_name_length);
	if (wide)
		return copy_projection(output, &projected, sizeof(projected));
	struct bsd_statfs legacy;
	statfs_bsd64_to_bsd(&projected, &legacy);
	/* A wide unsigned-32 all-ones value is not a signed-long sentinel on
	 * LP64. Preserve explicit absence across this width change. */
	if (!(value->present & DARLING_RECORDED_STATFS_BLOCK_SIZE)) legacy.f_bsize = -1;
	if (!(value->present & DARLING_RECORDED_STATFS_IO_SIZE)) legacy.f_iosize = -1;
	return copy_projection(output, &legacy, sizeof(legacy));
}

static int select_path(const char* path, size_t page_size,
	char captured[DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY], uint32_t* route,
	struct darling_recorded_statfs* value)
{
	long length = darling_copyinstr(captured, path, DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY, page_size);
	if (length < 0)
		return (int)length;
	if (!length)
		return -LINUX_ENOENT;
	int result = darling_readonly_file_route(route);
	if (result || *route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE)
		return result;
	if (*route != DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED)
		return -LINUX_EBADMSG;
	return darling_readonly_statfs_path(captured, (size_t)length, value);
}

static int select_descriptor(int descriptor, uint32_t* route, struct darling_recorded_statfs* value)
{
	int result = darling_readonly_file_route(route);
	if (result || *route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE)
		return result;
	if (*route != DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED)
		return -LINUX_EBADMSG;
	struct darling_readonly_operand operand = DARLING_READONLY_OPERAND_INITIALIZER;
	uint32_t kind = 0;
	result = darling_readonly_acquire_node(descriptor, 0, &operand, &kind);
	if (result)
		return result;
	if (operand.route == DSERVER_READONLY_FILESYSTEM_ROUTE_OWNED_PIPE)
		result = -LINUX_EOPNOTSUPP;
	else if (operand.route != DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED ||
		(kind != DSERVER_READONLY_FILESYSTEM_KIND_REGULAR && kind != DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY))
		result = -LINUX_EBADMSG;
	else
		result = darling_readonly_statfs_descriptor(&operand, value);
	darling_readonly_release(&operand);
	return result;
}

long darling_readonly_statfs_dispatch_bsd(const char* path, size_t page_size,
	struct bsd_statfs* output, darling_native_statfs_bsd_fn native_statfs)
{
	char captured[DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY];
	struct darling_recorded_statfs value;
	uint32_t route = UINT32_MAX;
	int result = select_path(path, page_size, captured, &route, &value);
	if (result)
		return errno_linux_to_bsd(result);
	if (route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE)
		return native_statfs ? native_statfs(captured, output) : errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
	return errno_linux_to_bsd(publish_statfs(&value, output, 0));
}

long darling_readonly_statfs64_dispatch_bsd(const char* path, size_t page_size,
	struct bsd_statfs64* output, darling_native_statfs64_bsd_fn native_statfs)
{
	char captured[DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY];
	struct darling_recorded_statfs value;
	uint32_t route = UINT32_MAX;
	int result = select_path(path, page_size, captured, &route, &value);
	if (result)
		return errno_linux_to_bsd(result);
	if (route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE)
		return native_statfs ? native_statfs(captured, output) : errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
	return errno_linux_to_bsd(publish_statfs(&value, output, 1));
}

long darling_readonly_fstatfs_dispatch_bsd(int descriptor, struct bsd_statfs* output,
	darling_native_fstatfs_bsd_fn native_statfs)
{
	struct darling_recorded_statfs value;
	uint32_t route = UINT32_MAX;
	int result = select_descriptor(descriptor, &route, &value);
	if (result)
		return errno_linux_to_bsd(result);
	if (route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE)
		return native_statfs ? native_statfs(descriptor, output) : errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
	return errno_linux_to_bsd(publish_statfs(&value, output, 0));
}

long darling_readonly_fstatfs64_dispatch_bsd(int descriptor, struct bsd_statfs64* output,
	darling_native_fstatfs64_bsd_fn native_statfs)
{
	struct darling_recorded_statfs value;
	uint32_t route = UINT32_MAX;
	int result = select_descriptor(descriptor, &route, &value);
	if (result)
		return errno_linux_to_bsd(result);
	if (route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE)
		return native_statfs ? native_statfs(descriptor, output) : errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
	return errno_linux_to_bsd(publish_statfs(&value, output, 1));
}
