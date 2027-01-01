#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/common/user_memory.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/nofile_limit.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_guest_file.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_descriptor.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/sysctl_proc.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/conversion/fcntl/fcntl.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <limits.h>

static long call_native(int descriptor, darling_native_descriptor_bsd_fn native_call, void* context)
{
	return native_call ? native_call(descriptor, context) : errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
}

long darling_readonly_descriptor_dispatch_bsd(int descriptor,
	enum darling_readonly_fd_operation operation, long argument,
	darling_native_descriptor_bsd_fn native_call, void* context)
{
	/* Descriptor flags describe the native alias itself. F_GETFD and setting
	 * CLOEXEC need no logical-file operation. Clearing it requires a slot
	 * mutation contract before the selected Managed profile can admit it. */
	if (operation == DARLING_READONLY_FD_GET_DESCRIPTOR_FLAGS ||
		(operation == DARLING_READONLY_FD_SET_DESCRIPTOR_FLAGS && argument == FD_CLOEXEC))
		return call_native(descriptor, native_call, context);
	/* An explicit Legacy selection keeps the original native slot operation.
	 * A temporary alias can change allocation order and native lock lifetime. */
	uint32_t route = UINT32_MAX;
	int error = darling_readonly_file_route(&route);
	if (error)
		return errno_linux_to_bsd(error);
	if (route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE)
		return call_native(descriptor, native_call, context);
	if (route != DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED)
		return errno_linux_to_bsd(-LINUX_EBADMSG);
	if (operation == DARLING_READONLY_FD_SET_DESCRIPTOR_FLAGS)
		return errno_linux_to_bsd((argument & ~FD_CLOEXEC) ? -LINUX_EINVAL : -LINUX_EOPNOTSUPP);
	if (operation == DARLING_READONLY_FD_DUP_CLOEXEC &&
		(argument < 0 || argument > INT_MAX || nofile_limit_exceeded((int)argument)))
		return errno_linux_to_bsd(-LINUX_EINVAL);

	struct darling_readonly_operand operand = DARLING_READONLY_OPERAND_INITIALIZER;
	error = operation == DARLING_READONLY_FD_DUP_CLOEXEC ?
		darling_readonly_acquire_dispatch_minimum(descriptor, (int)argument, &operand) :
		darling_readonly_acquire_dispatch(descriptor, &operand);
	if (error)
		return errno_linux_to_bsd(error);
	long result;
	if (operand.route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE) {
		result = call_native(operand.fd, native_call, context);
	} else if (operand.route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED) {
		int flags = 0;
		switch (operation) {
			case DARLING_READONLY_FD_GET_STATUS:
				error = darling_readonly_get_status_flags(&operand, &flags);
				result = error ? errno_linux_to_bsd(error) : flags;
				break;
			case DARLING_READONLY_FD_SET_STATUS:
				result = argument < INT_MIN || argument > INT_MAX ? errno_linux_to_bsd(-LINUX_EINVAL) :
					errno_linux_to_bsd(darling_readonly_set_status_flags(&operand, (int)argument));
				break;
			case DARLING_READONLY_FD_DUP_CLOEXEC:
				if (nofile_limit_exceeded(operand.fd)) {
					result = errno_linux_to_bsd(-LINUX_EMFILE);
					break;
				}
				/* This minimum-aware capture is already the new CLOEXEC
				 * alias. Transfer it without allocating a second slot. */
				return operand.fd;
			default:
				result = errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
				break;
		}
	} else {
		result = errno_linux_to_bsd(-LINUX_EBADMSG);
	}
	darling_readonly_release(&operand);
	return result;
}

long darling_readonly_dup2_dispatch_bsd(int source, int destination,
	darling_native_descriptor_bsd_fn native_call, void* context)
{
	uint32_t route = UINT32_MAX;
	int error = darling_readonly_file_route(&route);
	if (error)
		return errno_linux_to_bsd(error);
	if (route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE)
		return call_native(source, native_call, context);
	if (route != DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED)
		return errno_linux_to_bsd(-LINUX_EBADMSG);
	struct darling_readonly_operand operand = DARLING_READONLY_OPERAND_INITIALIZER;
	error = darling_readonly_acquire_dispatch(source, &operand);
	if (error)
		return errno_linux_to_bsd(error);
	darling_readonly_release(&operand);
	/* A same-slot dup2 preserves flags and requires only a valid source.
	 * Replacing another slot is not admitted by this candidate. */
	return source == destination ? source : errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
}

long long darling_readonly_seek_dispatch_bsd(int descriptor, long long offset, int origin,
	darling_native_seek_bsd_fn native_seek)
{
	uint32_t route = UINT32_MAX;
	int error = darling_readonly_file_route(&route);
	if (error)
		return errno_linux_to_bsd(error);
	if (route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE)
		return native_seek ? native_seek(descriptor, offset, origin) : errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
	if (route != DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED)
		return errno_linux_to_bsd(-LINUX_EBADMSG);
	struct darling_readonly_operand operand = DARLING_READONLY_OPERAND_INITIALIZER;
	error = darling_readonly_acquire_dispatch(descriptor, &operand);
	if (error)
		return errno_linux_to_bsd(error);
	long long result;
	if (operand.route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE) {
		result = native_seek ? native_seek(operand.fd, offset, origin) : errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
	} else if (operand.route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED) {
		uint64_t position;
		error = darling_readonly_seek(&operand, offset, origin, &position);
		result = error ? errno_linux_to_bsd(error) : position > LLONG_MAX ?
			errno_linux_to_bsd(-LINUX_EOVERFLOW) : (long long)position;
	} else {
		result = errno_linux_to_bsd(-LINUX_EBADMSG);
	}
	darling_readonly_release(&operand);
	return result;
}

long darling_readonly_open_dispatch_bsd(int directory, const char* path, size_t page_size,
	int flags, unsigned int mode, bool cancelable, darling_native_open_bsd_fn native_open)
{
	char captured[DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY];
	long length = darling_copyinstr(captured, path, sizeof(captured), page_size);
	if (length < 0)
		return errno_linux_to_bsd(length);
	if (!length)
		return errno_linux_to_bsd(-LINUX_ENOENT);
	uint32_t route = UINT32_MAX;
	int error = darling_readonly_file_route(&route);
	if (error)
		return errno_linux_to_bsd(error);
	if (route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE)
		return native_open ? native_open(directory, captured, flags, mode, cancelable) :
			errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
	if (route != DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED)
		return errno_linux_to_bsd(-LINUX_EBADMSG);
	struct darling_readonly_operand operand = DARLING_READONLY_OPERAND_INITIALIZER;
#if defined(DARLING_SUPERVISED_FORK) && defined(DARLING_TEST_PUBLIC_FILE_READ) && !defined(VARIANT_DYLD)
	uint32_t number;
	const int session_flags = flags & ~(BSD_O_CLOEXEC | BSD_O_NOFOLLOW);
	if ((session_flags & ~BSD_O_NOCTTY) == BSD_O_RDWR && !__builtin_strcmp(captured, "/dev/tty")) {
		// Use tty_nr only as a lookup hint. The session broker opens a
		// private replica with O_NOCTTY, even with redirected stdio.
		char stat[1024], *fields = stat;
		long status = proc_read_self_stat(stat, sizeof(stat));
		if (status < 0) return status; // already a Darwin error
		skip_stat_elems(&fields, 6);
		uint32_t device, foreground;
		if (!proc_stat_tty(&fields, &device, &foreground) || device == UINT32_MAX)
			return errno_linux_to_bsd(-LINUX_ENXIO);
		bool assigned=false;
        error=darling_assigned_terminal_available(&assigned);
        if (error) return errno_linux_to_bsd(error);
        error=darling_session_pty_open(assigned ? DSERVER_SESSION_PTY_ASSIGNED : device & 0xffffff, false, &operand);
        if (assigned) flags |= BSD_O_CLOEXEC;
		if (!error && !proc_tty_foreground(operand.fd, device, &foreground)) {
			darling_readonly_release(&operand);
			return errno_linux_to_bsd(-LINUX_ENXIO);
		}
		goto publish;
	}
	if ((session_flags == BSD_O_RDONLY || session_flags == BSD_O_RDWR) &&
			(!__builtin_strcmp(captured, "/var/run/utmpx") ||
			 !__builtin_strcmp(captured, "/private/var/run/utmpx"))) {
		error = darling_session_accounting_open(session_flags == BSD_O_RDWR, &operand);
		goto publish;
	}
	if ((flags & ~BSD_O_CLOEXEC) == (BSD_O_RDWR | BSD_O_NOCTTY) &&
			darling_session_pty_number(captured, &number)) {
        bool assigned=false;
        error=darling_assigned_terminal_available(&assigned);
        if (error) return errno_linux_to_bsd(error);
        if (assigned) flags |= BSD_O_CLOEXEC;
		error = darling_session_pty_open(number, false, &operand);
		/* Private qualification only. The slot is an observation hint,
		 * never an authority for opening or changing a terminal. */
		if (!error && assigned && number < DSERVER_SESSION_PTY_ASSIGNED) {
			extern int qualification_replica_slot;
			__atomic_store_n(&qualification_replica_slot, operand.fd, __ATOMIC_RELEASE);
		}
		goto publish;
	}
#endif
#if defined(DARLING_TEST_PUBLIC_PATH_QUERIES) && !defined(VARIANT_DYLD)
	// Match Server openNode: reject directories before read-only regular files.
	// A single typed lookup checks traversal without acquiring a data lease.
	const int access_mode = flags & ~BSD_O_CLOEXEC;
	if (access_mode == BSD_O_WRONLY || access_mode == BSD_O_RDWR) {
		struct darling_recorded_path_stat status;
		error = darling_managed_at_stat(directory, captured, (size_t)length, 0, &status);
		if (error) return errno_linux_to_bsd(error < 0 ? error : -LINUX_EBADMSG);
		return errno_linux_to_bsd(status.kind == DARLING_RECORDED_KIND_DIRECTORY ?
			-LINUX_EISDIR : -LINUX_EROFS);
	}
#endif
	int allowed_flags = BSD_O_CLOEXEC | BSD_O_NOFOLLOW;
#if defined(DARLING_TEST_PUBLIC_DIRECTORY) && !defined(VARIANT_DYLD)
	allowed_flags |= BSD_O_DIRECTORY | BSD_O_NONBLOCK;
#endif
	if (
#if !defined(DARLING_TEST_PUBLIC_FILE_READ) || defined(VARIANT_DYLD)
		!(flags & BSD_O_CLOEXEC) ||
#endif
		(flags & ~allowed_flags))
		return errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
#if !defined(DARLING_TEST_PUBLIC_DIRECTORY) || defined(VARIANT_DYLD)
	if (bsd_at_uses_dirfd(directory, captured))
		return errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
#endif
	struct darling_readonly_metadata metadata;
#if defined(DARLING_TEST_PUBLIC_DIRECTORY) && !defined(VARIANT_DYLD)
	uint32_t policy = (flags & BSD_O_NOFOLLOW) ? DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT :
		DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW;
	uint32_t options = ((flags & BSD_O_DIRECTORY) ? DSERVER_READONLY_FILESYSTEM_OPEN_DIRECTORY : 0) |
		((flags & BSD_O_NONBLOCK) ? DSERVER_READONLY_FILESYSTEM_OPEN_NONBLOCK : 0);
	if (!bsd_at_uses_dirfd(directory, captured))
		error = darling_readonly_open_node_path(captured, (size_t)length, policy, options, &operand, &metadata);
	else
		error = darling_readonly_open_node_at(directory, captured, (size_t)length, policy, options, &operand, &metadata);
#else
	error = darling_readonly_open_cwd(captured, (size_t)length,
		(flags & BSD_O_NOFOLLOW) ? DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT :
		DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW, &operand, &metadata);
#endif
#if defined(DARLING_SUPERVISED_FORK) && defined(DARLING_TEST_PUBLIC_FILE_READ) && !defined(VARIANT_DYLD)
publish:
#endif
	if (error)
		return errno_linux_to_bsd(error);
	if (nofile_limit_exceeded(operand.fd)) {
		darling_readonly_release(&operand);
		return errno_linux_to_bsd(-LINUX_EMFILE);
	}
#if defined(DARLING_TEST_PUBLIC_FILE_READ) && !defined(VARIANT_DYLD)
	if (!(flags & BSD_O_CLOEXEC)) {
		/* The transport receives with atomic CLOEXEC. Publish exactly the
		 * caller's requested slot flags after admission and limit checks. */
#ifdef __NR_fcntl64
		error = (int)LINUX_SYSCALL(__NR_fcntl64, operand.fd, LINUX_F_SETFD, 0);
#else
		error = (int)LINUX_SYSCALL(__NR_fcntl, operand.fd, LINUX_F_SETFD, 0);
#endif
		if (error) {
			darling_readonly_release(&operand);
			return errno_linux_to_bsd(error);
		}
	}
#endif
	/* Ownership of this actual native alias passes to the public caller.
	 * Ordinary close remains the existing native close path. */
	return operand.fd;
}
