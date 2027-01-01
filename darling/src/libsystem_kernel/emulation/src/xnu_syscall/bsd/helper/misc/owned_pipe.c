#include <darling/emulation/xnu_syscall/bsd/helper/misc/owned_pipe.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_descriptor.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/nofile_limit.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/conversion/fcntl/fcntl.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <limits.h>

static long call_native(int fd, darling_native_descriptor_bsd_fn callback, void* context)
{
	return callback ? callback(fd, context) : errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
}

static int select_namespace(uint32_t* route)
{
	int error = darling_readonly_file_route(route);
	if (error)
		return error;
	return *route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE ||
		*route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED ? 0 : -LINUX_EBADMSG;
}

static bool admitted_route(uint32_t route, bool regular)
{
	return route == DSERVER_READONLY_FILESYSTEM_ROUTE_OWNED_PIPE ||
		(regular && route == DSERVER_READONLY_FILESYSTEM_ROUTE_SESSION_ACCOUNTING) ||
		(regular && route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED);
}

static int admitted_slot(int fd, bool regular)
{
	uint32_t route = UINT32_MAX, access = UINT32_MAX;
	int error;
#if defined(DARLING_TEST_PUBLIC_DIRECTORY) && !defined(VARIANT_DYLD)
	uint32_t kind = UINT32_MAX;
	error = regular ? darling_readonly_classify_node(fd, &route, &kind, &access) :
		darling_readonly_classify_owned_pipe(fd, &route, &access);
#else
	error = darling_readonly_classify_owned_pipe(fd, &route, &access);
#endif
	return error ? error : admitted_route(route, regular) ?
		0 : -LINUX_EOPNOTSUPP;
}

static int acquire_descriptor(int fd, int minimum, struct darling_readonly_operand* operand,
	bool regular, uint32_t* kind, bool duplicate, enum darling_owned_pipe_operation operation)
{
	int error;
	*kind = 0;
#if defined(DARLING_SUPERVISED_FORK) && defined(DARLING_TEST_PUBLIC_DIRECTORY) && !defined(VARIANT_DYLD)
	if (regular && operation == DARLING_OWNED_PIPE_READ) {
        error = darling_acquire_read_node(fd, operand, kind);
        if (!error && operand->route == DSERVER_READONLY_FILESYSTEM_ROUTE_LOCAL_STREAM_READ) return 0;
    } else if (regular && duplicate)
        error = darling_session_dup_source(fd, minimum, operand);
	else
#else
	(void)duplicate;
#endif
#if defined(DARLING_TEST_PUBLIC_DIRECTORY) && !defined(VARIANT_DYLD)
	error = regular ? darling_readonly_acquire_node(fd, minimum, operand, kind) :
		darling_readonly_acquire_owned_pipe(fd, minimum, operand);
#else
	error = darling_readonly_acquire_owned_pipe(fd, minimum, operand);
#endif
	if (!error && regular && (operation == DARLING_OWNED_PIPE_READ || operation == DARLING_OWNED_PIPE_WRITE) && !duplicate &&
        operand->route==DSERVER_READONLY_FILESYSTEM_ROUTE_ASSIGNED_TTY) return 0;
    if (!error && !admitted_route(operand->route, regular)) {
		darling_readonly_release(operand);
		error = -LINUX_EOPNOTSUPP;
	}
	return error;
}

static int clear_cloexec(int fd)
{
#ifdef __NR_fcntl64
	return (int)LINUX_SYSCALL(__NR_fcntl64, fd, LINUX_F_SETFD, 0);
#else
	return (int)LINUX_SYSCALL(__NR_fcntl, fd, LINUX_F_SETFD, 0);
#endif
}

static long descriptor_dispatch_bsd(int fd, enum darling_owned_pipe_operation operation,
	long argument, darling_native_descriptor_bsd_fn callback,
	darling_managed_descriptor_bsd_fn managed, void* context, bool regular)
{
	uint32_t route = UINT32_MAX;
	int error = select_namespace(&route);
	if (error)
		return errno_linux_to_bsd(error);
	if (route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE)
		return call_native(fd, callback, context);
	if (operation == DARLING_OWNED_PIPE_UNSUPPORTED)
		return errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
	if (operation == DARLING_OWNED_PIPE_GET_DESCRIPTOR_FLAGS ||
		operation == DARLING_OWNED_PIPE_SET_DESCRIPTOR_FLAGS) {
		if (operation == DARLING_OWNED_PIPE_SET_DESCRIPTOR_FLAGS && (argument & ~FD_CLOEXEC))
			return errno_linux_to_bsd(-LINUX_EINVAL);
		/* Flags belong to the caller's slot. Do not query or change the
		 * temporary descriptor used by an object operation. */
#if defined(DARLING_SUPERVISED_FORK) && defined(DARLING_TEST_PUBLIC_DIRECTORY) && !defined(VARIANT_DYLD)
        if (regular && operation == DARLING_OWNED_PIPE_SET_DESCRIPTOR_FLAGS && argument == FD_CLOEXEC) {
            bool handled = false;
            int status = darling_pair_cloexec_set(fd, &handled);
            if (status) return errno_linux_to_bsd(status);
            if (handled) return 0;
        }
		/* A private ptmx slot may be inspected or marked close-on-exec.
		 * This does not admit inheritance, duplication or object operations. */
		if (regular && (operation == DARLING_OWNED_PIPE_GET_DESCRIPTOR_FLAGS || argument == FD_CLOEXEC)) {
			bool master = false;
			error = darling_session_pty_master_slot(fd, &master);
			if (error) return errno_linux_to_bsd(error);
			if (master) return call_native(fd, callback, context);
		}
#endif
		error = admitted_slot(fd, regular);
		return error ? errno_linux_to_bsd(error) : call_native(fd, callback, context);
	}
	bool duplicate = operation == DARLING_OWNED_PIPE_DUP || operation == DARLING_OWNED_PIPE_DUP_CLOEXEC;
	if (duplicate && (argument < 0 || argument > INT_MAX || nofile_limit_exceeded((int)argument)))
		return errno_linux_to_bsd(-LINUX_EINVAL);
	struct darling_readonly_operand operand = DARLING_READONLY_OPERAND_INITIALIZER;
	uint32_t kind = 0;
	error = acquire_descriptor(fd, duplicate ? (int)argument : 0, &operand, regular, &kind, duplicate, operation);
	if (error)
		return errno_linux_to_bsd(error);
	long result;
	if (operation == DARLING_SESSION_RECORD_LOCK) {
		result = operand.route == DSERVER_READONLY_FILESYSTEM_ROUTE_SESSION_ACCOUNTING && managed ?
			managed(&operand, context) : errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
	} else if (duplicate) {
		/* The capture itself is the lowest available alias. A second dup
		 * would change allocation order and need another free descriptor. */
		error = nofile_limit_exceeded(operand.fd) ? -LINUX_EMFILE :
			operation == DARLING_OWNED_PIPE_DUP ? clear_cloexec(operand.fd) : 0;
		if (!error)
			return operand.fd;
		result = errno_linux_to_bsd(error);
	} else if (operand.route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED) {
		result = operation == DARLING_OWNED_PIPE_READ && kind == DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY ?
			errno_linux_to_bsd(-LINUX_EISDIR) :
			operation == DARLING_OWNED_PIPE_WRITE ? errno_linux_to_bsd(-LINUX_EBADF) :
			managed ? managed(&operand, context) : errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
	} else if (operation == DARLING_OWNED_PIPE_MANAGED_ONLY) {
		result = errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
	} else {
		result = call_native(operand.fd, callback, context);
	}
	darling_readonly_release(&operand);
	return result;
}

long darling_owned_pipe_dispatch_bsd(int fd, enum darling_owned_pipe_operation operation,
	long argument, darling_native_descriptor_bsd_fn callback, void* context)
{
	return descriptor_dispatch_bsd(fd, operation, argument, callback, NULL, context, false);
}

long darling_owned_descriptor_dispatch_bsd(int fd, enum darling_owned_pipe_operation operation,
	long argument, darling_native_descriptor_bsd_fn callback,
	darling_managed_descriptor_bsd_fn managed, void* context)
{
	return descriptor_dispatch_bsd(fd, operation, argument, callback, managed, context, true);
}

static long descriptor_dup2_bsd(int source, int destination,
	darling_native_descriptor_bsd_fn callback, void* context, bool regular)
{
	uint32_t route = UINT32_MAX;
	int error = select_namespace(&route);
	if (error)
		return errno_linux_to_bsd(error);
	if (route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE)
		return call_native(source, callback, context);
	if (source == destination) {
		error = admitted_slot(source, regular);
		return error ? errno_linux_to_bsd(error) : call_native(source, callback, context);
	}
	struct darling_readonly_operand operand = DARLING_READONLY_OPERAND_INITIALIZER;
	uint32_t kind = 0;
	error = acquire_descriptor(source, 0, &operand, regular, &kind, true, false);
	if (error)
		return errno_linux_to_bsd(error);
	/* When destination was free, capture can already own that exact slot.
	 * Preserve the published alias and clear CLOEXEC as a real replacement
	 * does, rather than releasing the returned descriptor. */
	if (operand.fd == destination) {
		error = clear_cloexec(operand.fd);
		if (error) {
			darling_readonly_release(&operand);
			return errno_linux_to_bsd(error);
		}
	}
	long result = call_native(operand.fd, callback, context);
	if (result == destination && operand.fd == destination)
		return result;
	darling_readonly_release(&operand);
	return result;
}

long darling_owned_pipe_dup2_bsd(int source, int destination,
	darling_native_descriptor_bsd_fn callback, void* context)
{
	return descriptor_dup2_bsd(source, destination, callback, context, false);
}

long darling_owned_descriptor_dup2_bsd(int source, int destination,
	darling_native_descriptor_bsd_fn callback, void* context)
{
	return descriptor_dup2_bsd(source, destination, callback, context, true);
}

static long long descriptor_seek_bsd(int fd, long long offset, int origin,
	darling_native_seek_bsd_fn callback, bool regular)
{
	uint32_t route = UINT32_MAX;
	int error = select_namespace(&route);
	if (error)
		return errno_linux_to_bsd(error);
	if (route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE)
		return callback ? callback(fd, offset, origin) : errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
	struct darling_readonly_operand operand = DARLING_READONLY_OPERAND_INITIALIZER;
	uint32_t kind = 0;
	error = acquire_descriptor(fd, 0, &operand, regular, &kind, false, false);
	if (error)
		return errno_linux_to_bsd(error);
	long long result;
	if (kind == DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY) {
#if defined(DARLING_TEST_PUBLIC_ENUMERATION) && !defined(VARIANT_DYLD)
		uint64_t position = 0;
		error = darling_readonly_directory_seek(&operand, offset, origin, &position);
		result = error ? errno_linux_to_bsd(error) : position > LLONG_MAX ?
			errno_linux_to_bsd(-LINUX_EOVERFLOW) : (long long)position;
#else
		/* Directory enumeration and its shared cursor are a separate contract. */
		result = errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
#endif
	} else if (operand.route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED) {
		uint64_t position = 0;
		error = darling_readonly_seek(&operand, offset, origin, &position);
		result = error ? errno_linux_to_bsd(error) : position > LLONG_MAX ?
			errno_linux_to_bsd(-LINUX_EOVERFLOW) : (long long)position;
	} else {
		result = callback ? callback(operand.fd, offset, origin) : errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
	}
	darling_readonly_release(&operand);
	return result;
}

long long darling_owned_pipe_seek_bsd(int fd, long long offset, int origin,
	darling_native_seek_bsd_fn callback)
{
	return descriptor_seek_bsd(fd, offset, origin, callback, false);
}

long long darling_owned_descriptor_seek_bsd(int fd, long long offset, int origin,
	darling_native_seek_bsd_fn callback)
{
	return descriptor_seek_bsd(fd, offset, origin, callback, true);
}
