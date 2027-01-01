#include <darling/emulation/conversion/stat/dev.h>
/* Match the existing stat converter's public ABI selection. */
#if !defined(__aarch64__) && !defined(__arm64__)
#define _DARWIN_NO_64_BIT_INODE
#endif
#include <sys/stat.h>
#include <darling/emulation/xnu_syscall/bsd/helper/stat/readonly_guest_stat.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_descriptor.h>
#include <darling/emulation/conversion/stat/recorded.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/common/user_memory.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/conversion/stat/common.h>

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

int darling_readonly_stat_path_guest(const char* path, size_t native_page_size,
	struct stat* output)
{
	struct darling_recorded_regular_stat values;
	int result = darling_readonly_regular_path_stat_guest(path, native_page_size, &values);
	if (result)
		return result;
	struct stat candidate;
	result = darling_recorded_regular_stat_project(&values, &candidate);
	return result ? result : copy_stat(output, &candidate, sizeof(candidate));
}

int darling_readonly_stat64_path_guest(const char* path, size_t native_page_size,
	darling_stat64_t* output)
{
	struct darling_recorded_regular_stat values;
	int result = darling_readonly_regular_path_stat_guest(path, native_page_size, &values);
	if (result)
		return result;
	darling_stat64_t candidate;
	result = darling_recorded_regular_stat_project64(&values, &candidate);
	return result ? result : copy_stat(output, &candidate, sizeof(candidate));
}

typedef int (*path_stat_source)(const char*, size_t, uint32_t, struct darling_recorded_path_stat*);

static int typed_stat_guest(const char* path, size_t native_page_size,
	uint32_t final_symlink, path_stat_source source, struct stat* output)
{
	struct darling_recorded_path_stat values;
	int result = source(path, native_page_size, final_symlink, &values);
	if (result)
		return result;
	struct stat candidate;
	result = darling_recorded_path_stat_project(&values, &candidate);
	return result ? result : copy_stat(output, &candidate, sizeof(candidate));
}

static int typed_stat64_guest(const char* path, size_t native_page_size,
	uint32_t final_symlink, path_stat_source source, darling_stat64_t* output)
{
	struct darling_recorded_path_stat values;
	int result = source(path, native_page_size, final_symlink, &values);
	if (result)
		return result;
	darling_stat64_t candidate;
	result = darling_recorded_path_stat_project64(&values, &candidate);
	return result ? result : copy_stat(output, &candidate, sizeof(candidate));
}

int darling_readonly_typed_stat_guest(const char* path, size_t native_page_size,
	uint32_t final_symlink, struct stat* output)
{
	return typed_stat_guest(path, native_page_size, final_symlink, darling_readonly_path_stat_guest, output);
}

int darling_readonly_typed_stat64_guest(const char* path, size_t native_page_size,
	uint32_t final_symlink, darling_stat64_t* output)
{
	return typed_stat64_guest(path, native_page_size, final_symlink, darling_readonly_path_stat_guest, output);
}

int darling_development_typed_stat_guest(const char* path, size_t native_page_size,
	uint32_t final_symlink, struct stat* output)
{
	return typed_stat_guest(path, native_page_size, final_symlink, darling_development_path_stat_guest, output);
}

int darling_development_typed_stat64_guest(const char* path, size_t native_page_size,
	uint32_t final_symlink, darling_stat64_t* output)
{
	return typed_stat64_guest(path, native_page_size, final_symlink, darling_development_path_stat_guest, output);
}

static int project_pty_owner(const struct linux_stat* status, uint32_t* uid)
{
#if defined(DARLING_SUPERVISED_FORK) && !defined(VARIANT_DYLD)
	if ((status->st_mode & 0170000) == 0020000)
		return darling_terminal_owner(dev_linux_to_bsd(status->st_rdev), status->st_dev,
			status->st_ino, UINT32_MAX, UINT32_MAX, uid);
#else
	(void)status;
	(void)uid;
#endif
	return 0;
}

static int select_path(const char* path, size_t native_page_size, uint32_t final_symlink,
	char captured[DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY], uint32_t* route,
	struct darling_recorded_path_stat* values, struct linux_stat* terminal, bool* is_terminal)
{
	*is_terminal = false;
	if (final_symlink != DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW &&
		final_symlink != DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN)
		return -LINUX_EINVAL;
	long length = darling_copyinstr(captured, path, DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY,
		native_page_size);
	if (length < 0)
		return (int)length;
	if (!length)
		return -LINUX_ENOENT;
#if defined(DARLING_SUPERVISED_FORK) && defined(DARLING_TEST_CWD_DISPATCH) && !defined(VARIANT_DYLD)
	uint32_t number;
	if (darling_session_pty_number(captured, &number)) {
		int error = darling_readonly_file_route(route);
		if (error || *route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE) return error;
		if (*route != DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED) return -LINUX_EBADMSG;
		error = darling_session_pty_metadata(number, terminal);
		*is_terminal = !error;
		return error;
	}
#else
	(void)terminal;
#endif
#if defined(DARLING_TEST_CWD_DISPATCH) && !defined(VARIANT_DYLD)
	return darling_readonly_path_stat_cwd(captured, (size_t)length, final_symlink, route, values);
#else
	return darling_readonly_path_stat_dispatch(captured, (size_t)length, final_symlink, route, values);
#endif
}

long darling_readonly_stat_path_dispatch_bsd(const char* path, size_t native_page_size,
	uint32_t final_symlink, struct stat* output, darling_native_path_stat_bsd_fn native_stat)
{
	char captured[DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY];
	struct darling_recorded_path_stat values;
	uint32_t route = UINT32_MAX;
	struct linux_stat terminal;
	bool is_terminal;
	int result = select_path(path, native_page_size, final_symlink, captured, &route, &values, &terminal, &is_terminal);
	if (result)
		return errno_linux_to_bsd(result);
	if (route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE)
		return native_stat ? native_stat(captured, output) : errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
	if (route != DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED)
		return errno_linux_to_bsd(-LINUX_EBADMSG);
	struct stat candidate = {0};
	if (is_terminal) {
		stat_linux_to_bsd(&terminal, &candidate);
		result = project_pty_owner(&terminal, &candidate.st_uid);
	}
	else result = darling_recorded_path_stat_project(&values, &candidate);
	return errno_linux_to_bsd(result ? result : copy_stat(output, &candidate, sizeof(candidate)));
}

long darling_readonly_stat64_path_dispatch_bsd(const char* path, size_t native_page_size,
	uint32_t final_symlink, darling_stat64_t* output, darling_native_path_stat64_bsd_fn native_stat)
{
	char captured[DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY];
	struct darling_recorded_path_stat values;
	uint32_t route = UINT32_MAX;
	struct linux_stat terminal;
	bool is_terminal;
	int result = select_path(path, native_page_size, final_symlink, captured, &route, &values, &terminal, &is_terminal);
	if (result)
		return errno_linux_to_bsd(result);
	if (route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE)
		return native_stat ? native_stat(captured, output) : errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
	if (route != DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED)
		return errno_linux_to_bsd(-LINUX_EBADMSG);
	darling_stat64_t candidate = {0};
	if (is_terminal) {
		stat_linux_to_bsd64(&terminal, &candidate);
		result = project_pty_owner(&terminal, &candidate.st_uid);
	}
	else result = darling_recorded_path_stat_project64(&values, &candidate);
	return errno_linux_to_bsd(result ? result : copy_stat(output, &candidate, sizeof(candidate)));
}

#if defined(DARLING_TEST_PUBLIC_DIRECTORY) && !defined(VARIANT_DYLD)
int darling_managed_at_stat(int directory, const char* captured, size_t length,
	int flags, struct darling_recorded_path_stat* values)
{
	if (flags & ~BSD_AT_SYMLINK_NOFOLLOW)
		return -LINUX_EINVAL;
	uint32_t policy = (flags & BSD_AT_SYMLINK_NOFOLLOW) ? DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN :
		DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW;
	if (!bsd_at_uses_dirfd(directory, captured)) {
		uint32_t route = UINT32_MAX;
		int result = darling_readonly_path_stat_cwd(captured, length, policy, &route, values);
		return result ? result : route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED ? 0 : -LINUX_EBADMSG;
	}
	return darling_readonly_stat_at(directory, captured, length, policy, values);
}

static int select_at_path(int directory, const char* path, size_t native_page_size, int flags,
	char captured[DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY], uint32_t* route,
	struct darling_recorded_path_stat* values, struct linux_stat* terminal, bool* is_terminal)
{
	*is_terminal = false;
	long length = darling_copyinstr(captured, path, DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY,
		native_page_size);
	if (length < 0)
		return (int)length;
	if (!length)
		return -LINUX_ENOENT;
	int result = darling_readonly_file_route(route);
	if (result || *route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE)
		return result;
	if (*route != DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED)
		return -LINUX_EBADMSG;
#if defined(DARLING_SUPERVISED_FORK) && defined(DARLING_TEST_CWD_DISPATCH) && !defined(VARIANT_DYLD)
	/* Absolute PTYs use the same session authority as stat, independent of dirfd. */
	uint32_t number;
	if (darling_session_pty_number(captured, &number)) {
		if (flags & ~BSD_AT_SYMLINK_NOFOLLOW)
			return -LINUX_EINVAL;
		result = darling_session_pty_metadata(number, terminal);
		*is_terminal = !result;
		return result;
	}
#else
	(void)terminal;
#endif
	return darling_managed_at_stat(directory, captured, (size_t)length, flags, values);
}

long darling_readonly_stat_at_dispatch_bsd(int directory, const char* path, size_t native_page_size,
	struct stat* output, int flags, darling_native_at_stat_bsd_fn native_stat)
{
	char captured[DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY];
	struct darling_recorded_path_stat values;
	uint32_t route = UINT32_MAX;
	struct linux_stat terminal;
	bool is_terminal;
	int result = select_at_path(directory, path, native_page_size, flags, captured, &route,
		&values, &terminal, &is_terminal);
	if (result)
		return errno_linux_to_bsd(result);
	if (route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE)
		return native_stat ? native_stat(directory, captured, output, flags) : errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
	struct stat candidate = {0};
	if (is_terminal) {
		stat_linux_to_bsd(&terminal, &candidate);
		result = project_pty_owner(&terminal, &candidate.st_uid);
	}
	else result = darling_recorded_path_stat_project(&values, &candidate);
	return errno_linux_to_bsd(result ? result : copy_stat(output, &candidate, sizeof(candidate)));
}

long darling_readonly_stat64_at_dispatch_bsd(int directory, const char* path, size_t native_page_size,
	darling_stat64_t* output, int flags, darling_native_at_stat64_bsd_fn native_stat,
	bool* managed_terminal)
{
	char captured[DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY];
	struct darling_recorded_path_stat values;
	uint32_t route = UINT32_MAX;
	struct linux_stat terminal;
	bool is_terminal;
	int result = select_at_path(directory, path, native_page_size, flags, captured, &route,
		&values, &terminal, &is_terminal);
	if (result)
		return errno_linux_to_bsd(result);
	if (managed_terminal)
		*managed_terminal = is_terminal;
	if (route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE)
		return native_stat ? native_stat(directory, captured, output, flags) : errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
	darling_stat64_t candidate = {0};
	if (is_terminal) {
		stat_linux_to_bsd64(&terminal, &candidate);
		result = project_pty_owner(&terminal, &candidate.st_uid);
	}
	else result = darling_recorded_path_stat_project64(&values, &candidate);
	return errno_linux_to_bsd(result ? result : copy_stat(output, &candidate, sizeof(candidate)));
}

static int node_stat_guest(const struct darling_readonly_operand* operand, struct stat* output)
{
	struct darling_recorded_path_stat values;
	int result = darling_readonly_node_stat(operand, &values);
	if (result)
		return result;
	struct stat candidate;
	result = darling_recorded_path_stat_project(&values, &candidate);
	return result ? result : copy_stat(output, &candidate, sizeof(candidate));
}

static int node_stat64_guest(const struct darling_readonly_operand* operand, darling_stat64_t* output)
{
	struct darling_recorded_path_stat values;
	int result = darling_readonly_node_stat(operand, &values);
	if (result)
		return result;
	darling_stat64_t candidate;
	result = darling_recorded_path_stat_project64(&values, &candidate);
	return result ? result : copy_stat(output, &candidate, sizeof(candidate));
}
#endif

int darling_readonly_fstat_dispatch(int fd, struct stat* output,
	darling_native_stat_guest_fn native_stat)
{
	struct darling_readonly_operand operand = DARLING_READONLY_OPERAND_INITIALIZER;
	int result = darling_readonly_acquire(fd, &operand);
	if (result)
		return result;
	if (operand.route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED)
		result = darling_readonly_regular_stat_guest(&operand, output);
	else if (operand.route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE)
		result = native_stat ? native_stat(operand.fd, output) : -LINUX_EOPNOTSUPP;
	else
		result = -LINUX_EBADMSG;
	darling_readonly_release(&operand);
	return result;
}

int darling_readonly_fstat64_dispatch(int fd, darling_stat64_t* output,
	darling_native_stat64_guest_fn native_stat)
{
	struct darling_readonly_operand operand = DARLING_READONLY_OPERAND_INITIALIZER;
	int result = darling_readonly_acquire(fd, &operand);
	if (result)
		return result;
	if (operand.route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED)
		result = darling_readonly_regular_stat64_guest(&operand, output);
	else if (operand.route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE)
		result = native_stat ? native_stat(operand.fd, output) : -LINUX_EOPNOTSUPP;
	else
		result = -LINUX_EBADMSG;
	darling_readonly_release(&operand);
	return result;
}

enum descriptor_stat_profile { STAT_OPEN, STAT_PIPE, STAT_FILES };

static int acquire_stat_operand(int fd, enum descriptor_stat_profile profile,
	struct darling_readonly_operand* operand, struct linux_stat* native_status_out, bool* has_native_status)
{
#if defined(DARLING_SUPERVISED_FORK) && defined(DARLING_TEST_PUBLIC_DIRECTORY) && !defined(VARIANT_DYLD)
	if (profile == STAT_FILES && native_status_out)
		return darling_readonly_stat_node(fd, operand, native_status_out, has_native_status);
#else
	(void)native_status_out;
	(void)has_native_status;
#endif
#if defined(DARLING_TEST_PUBLIC_DIRECTORY) && !defined(VARIANT_DYLD)
	if (profile == STAT_FILES)
		return darling_readonly_acquire_node(fd, 0, operand, NULL);
#endif
	return profile != STAT_OPEN ? darling_readonly_acquire_owned_pipe(fd, 0, operand) :
		darling_readonly_acquire_dispatch(fd, operand);
}

#if defined(DARLING_TEST_PUBLIC_DIRECTORY) && !defined(VARIANT_DYLD)
#include <darling/emulation/linux_premigration/elfcalls_wrapper.h>
#define LINUX_SC_PAGESIZE 30

int darling_readonly_attribute_status(int fd, int by_path, const char* path,
	int at_flags, struct darling_attribute_status* output)
{
	uint32_t route = UINT32_MAX;
	int error = darling_readonly_file_route(&route);
	if (error)
		return error;
	if (route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE) {
		*output = (struct darling_attribute_status){0};
		return 0;
	}
	if (route != DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED)
		return -LINUX_EBADMSG;

	struct darling_recorded_path_stat values;
	if (by_path) {
		char captured[DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY];
		long length = darling_copyinstr(captured, path, sizeof(captured),
			(size_t)native_sysconf(LINUX_SC_PAGESIZE));
		if (length <= 0)
			return length ? (int)length : -LINUX_ENOENT;
		error = darling_managed_at_stat(fd, captured, (size_t)length, at_flags, &values);
	} else {
		struct darling_readonly_operand operand = DARLING_READONLY_OPERAND_INITIALIZER;
		error = acquire_stat_operand(fd, STAT_FILES, &operand, NULL, NULL);
		if (error)
			return error;
		error = operand.route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED ?
			darling_readonly_node_stat(&operand, &values) : -LINUX_EOPNOTSUPP;
		darling_readonly_release(&operand);
	}
	if (error)
		return error;
	darling_stat64_t st;
	error = darling_recorded_path_stat_project64(&values, &st);
	if (error)
		return error;
	*output = (struct darling_attribute_status){1, st.st_dev, st.st_ino,
		st.st_uid, st.st_gid, st.st_mode, st.st_flags, st.st_nlink};
	return 0;
}
#endif

static long fstat_dispatch_bsd(int fd, struct stat* output,
	darling_native_stat_bsd_fn native_stat, enum descriptor_stat_profile profile)
{
	uint32_t route = UINT32_MAX;
	int error = darling_readonly_file_route(&route);
	if (error)
		return errno_linux_to_bsd(error);
	if (route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE)
		return native_stat ? native_stat(fd, fd, output) : errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
	if (route != DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED)
		return errno_linux_to_bsd(-LINUX_EBADMSG);
	struct darling_readonly_operand operand = DARLING_READONLY_OPERAND_INITIALIZER;
	struct linux_stat native_status_out;
	bool has_native_status = false;
	error = acquire_stat_operand(fd, profile, &operand, &native_status_out, &has_native_status);
	if (error)
		return errno_linux_to_bsd(error);
	if (has_native_status) {
		struct stat candidate;
		stat_linux_to_bsd(&native_status_out, &candidate);
		error = project_pty_owner(&native_status_out, &candidate.st_uid);
		if (error) return errno_linux_to_bsd(error);
		return errno_linux_to_bsd(copy_stat(output, &candidate, sizeof(candidate)));
	}
	long result;
	if (profile != STAT_PIPE && operand.route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED) {
#if defined(DARLING_TEST_PUBLIC_DIRECTORY) && !defined(VARIANT_DYLD)
		if (profile == STAT_FILES)
			result = errno_linux_to_bsd(node_stat_guest(&operand, output));
		else
#endif
		result = errno_linux_to_bsd(darling_readonly_regular_stat_guest(&operand, output));
	} else if ((profile == STAT_OPEN && operand.route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE) ||
		(profile != STAT_OPEN && operand.route == DSERVER_READONLY_FILESYSTEM_ROUTE_OWNED_PIPE)) {
		struct stat candidate;
		__builtin_memset(&candidate, 0, sizeof(candidate));
		result = native_stat ? native_stat(operand.fd, profile != STAT_OPEN ? operand.fd : fd, &candidate) : errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
		if (!result)
			result = errno_linux_to_bsd(copy_stat(output, &candidate, sizeof(candidate)));
	} else {
		result = errno_linux_to_bsd(profile == STAT_PIPE ? -LINUX_EOPNOTSUPP : -LINUX_EBADMSG);
	}
	darling_readonly_release(&operand);
	return result;
}

long darling_readonly_fstat_open_dispatch_bsd(int fd, struct stat* output,
	darling_native_stat_bsd_fn native_stat)
{
#if defined(DARLING_TEST_PUBLIC_FILE_READ) && !defined(VARIANT_DYLD)
	return fstat_dispatch_bsd(fd, output, native_stat, STAT_FILES);
#else
	return fstat_dispatch_bsd(fd, output, native_stat, STAT_OPEN);
#endif
}

long darling_owned_pipe_fstat_bsd(int fd, struct stat* output,
	darling_native_stat_bsd_fn native_stat)
{
	return fstat_dispatch_bsd(fd, output, native_stat, STAT_PIPE);
}

static long fstat64_dispatch_bsd(int fd, darling_stat64_t* output,
	darling_native_stat64_bsd_fn native_stat, enum descriptor_stat_profile profile)
{
	uint32_t route = UINT32_MAX;
	int error = darling_readonly_file_route(&route);
	if (error)
		return errno_linux_to_bsd(error);
	if (route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE)
		return native_stat ? native_stat(fd, fd, output) : errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
	if (route != DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED)
		return errno_linux_to_bsd(-LINUX_EBADMSG);
	struct darling_readonly_operand operand = DARLING_READONLY_OPERAND_INITIALIZER;
	struct linux_stat native_status_out;
	bool has_native_status = false;
	error = acquire_stat_operand(fd, profile, &operand, &native_status_out, &has_native_status);
	if (error)
		return errno_linux_to_bsd(error);
	if (has_native_status) {
		darling_stat64_t candidate;
		stat_linux_to_bsd64(&native_status_out, &candidate);
		error = project_pty_owner(&native_status_out, &candidate.st_uid);
		if (error) return errno_linux_to_bsd(error);
		return errno_linux_to_bsd(copy_stat(output, &candidate, sizeof(candidate)));
	}
	long result;
	if (profile != STAT_PIPE && operand.route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED) {
#if defined(DARLING_TEST_PUBLIC_DIRECTORY) && !defined(VARIANT_DYLD)
		if (profile == STAT_FILES)
			result = errno_linux_to_bsd(node_stat64_guest(&operand, output));
		else
#endif
		result = errno_linux_to_bsd(darling_readonly_regular_stat64_guest(&operand, output));
	} else if ((profile == STAT_OPEN && operand.route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE) ||
		(profile != STAT_OPEN && operand.route == DSERVER_READONLY_FILESYSTEM_ROUTE_OWNED_PIPE)) {
		darling_stat64_t candidate;
		__builtin_memset(&candidate, 0, sizeof(candidate));
		result = native_stat ? native_stat(operand.fd, profile != STAT_OPEN ? operand.fd : fd, &candidate) : errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
		if (!result)
			result = errno_linux_to_bsd(copy_stat(output, &candidate, sizeof(candidate)));
	} else {
		result = errno_linux_to_bsd(profile == STAT_PIPE ? -LINUX_EOPNOTSUPP : -LINUX_EBADMSG);
	}
	darling_readonly_release(&operand);
	return result;
}

long darling_readonly_fstat64_open_dispatch_bsd(int fd, darling_stat64_t* output,
	darling_native_stat64_bsd_fn native_stat)
{
#if defined(DARLING_TEST_PUBLIC_FILE_READ) && !defined(VARIANT_DYLD)
	return fstat64_dispatch_bsd(fd, output, native_stat, STAT_FILES);
#else
	return fstat64_dispatch_bsd(fd, output, native_stat, STAT_OPEN);
#endif
}

long darling_owned_pipe_fstat64_bsd(int fd, darling_stat64_t* output,
	darling_native_stat64_bsd_fn native_stat)
{
	return fstat64_dispatch_bsd(fd, output, native_stat, STAT_PIPE);
}
