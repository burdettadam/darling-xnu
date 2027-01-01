#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_descriptor.h>
#include <limits.h>
#include <sys/uio.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/common/user_memory.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/conversion/fcntl/fcntl.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/conversion/mman/duct_mman.h>
#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/conversion/stat/dev.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darlingserver/rpc.h>
#if defined(DARLING_SUPERVISED_FORK) && !defined(VARIANT_DYLD)
#include <darling/emulation/linux_premigration/misc/ioctl.h>
#include <darling/emulation/conversion/network/duct.h>
#include <darling/emulation/conversion/network/getsockopt.h>
#include <darling/emulation/conversion/network/recvmsg.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/socketpair.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/setsockopt.h>
#include <darling/emulation/conversion/ioctl/termios.h>
#endif

extern void* memcpy(void* destination, const void* source, size_t count);

/* The native primitives here must never call public descriptor wrappers:
 * those wrappers may eventually route through this adapter themselves. */
static long native_fcntl(int fd, int command, int value)
{
#ifdef __NR_fcntl64
	return LINUX_SYSCALL(__NR_fcntl64, fd, command, value);
#else
	return LINUX_SYSCALL(__NR_fcntl, fd, command, value);
#endif
}

static void native_close(int fd)
{
	/* Never retry close: a returned error does not retain the descriptor slot. */
	LINUX_SYSCALL(__NR_close, fd);
}

static int empty_operand(const struct darling_readonly_operand* operand)
{
	if (!operand)
		return -LINUX_EFAULT;
	return operand->fd == -1 ? 0 : -LINUX_EINVAL;
}

static int managed_operand(const struct darling_readonly_operand* operand)
{
	if (!operand)
		return -LINUX_EFAULT;
	if (operand->fd < 0)
		return -LINUX_EBADF;
	if (operand->route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE)
		return -LINUX_EOPNOTSUPP;
	return operand->route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED ? 0 : -LINUX_EBADMSG;
}

static int valid_metadata(const struct darling_readonly_metadata* metadata)
{
	return metadata->kind == DSERVER_READONLY_FILESYSTEM_KIND_REGULAR &&
		(metadata->mode & ~UINT32_C(07777)) == 0;
}

static int probe_features(uint32_t required, uint32_t* available)
{
	uint32_t version = 0, capacity = 0, limit = 0, capabilities = 0;
	int result = dserver_rpc_readonly_filesystem_status(&version, &capacity,
		&limit, &capabilities);
	if (result < 0)
		return result;
	if (result != 0)
		return -LINUX_EBADMSG;
	/* Negotiate with the already-known status RPC before any appended call.
	 * Do not cache admission or reinterpret an old server's missing features. */
	if (version != DSERVER_READONLY_FILESYSTEM_PROTOCOL_VERSION ||
		capacity != DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY ||
		limit != DSERVER_READONLY_FILESYSTEM_READ_LIMIT ||
		(capabilities & required) != required)
        return -LINUX_EOPNOTSUPP;
    if (available) *available=capabilities;
    return 0;
}

static int probe_required_capabilities(uint32_t required)
{
    return probe_features(required,NULL);
}

int darling_assigned_terminal_available(bool* assigned)
{
    uint32_t features=0;
    int error=probe_features(DSERVER_READONLY_FILESYSTEM_CAP_SESSION_PTY,&features);
    if (!error) *assigned=(features & DSERVER_READONLY_FILESYSTEM_CAP_ASSIGNED_TTY)!=0;
    return error;
}

static int probe_capabilities(uint32_t additional_capabilities)
{
	/* Preserve the original managed adapter contract. The new namespace
	 * dispatch separately accepts a Legacy peer advertising only its bit. */
	return probe_required_capabilities(DSERVER_READONLY_FILESYSTEM_CAP_INERT_WRITER |
		DSERVER_READONLY_FILESYSTEM_CAP_READ_AT |
		DSERVER_READONLY_FILESYSTEM_CAP_RECORDED_METADATA |
		DSERVER_READONLY_FILESYSTEM_CAP_SEQUENTIAL_READ |
		DSERVER_READONLY_FILESYSTEM_CAP_SEEK |
		DSERVER_READONLY_FILESYSTEM_CAP_DESCRIPTION_STATUS |
		DSERVER_READONLY_FILESYSTEM_CAP_STATUS_FLAGS |
		DSERVER_READONLY_FILESYSTEM_CAP_CLASSIFY |
		DSERVER_READONLY_FILESYSTEM_CAP_NATIVE_PIPE_CREATE | additional_capabilities);
}

int darling_readonly_probe(void)
{
	return probe_capabilities(0);
}

void darling_readonly_release(struct darling_readonly_operand* operand)
{
	if (!operand)
		return;
	int fd = operand->fd;
	operand->fd = -1;
	operand->route = UINT32_MAX;
	if (fd >= 0)
		native_close(fd);
}

static int acquire(int fd, struct darling_readonly_operand* operand, int dispatch, int minimum)
{
	int result = empty_operand(operand);
	if (result < 0)
		return result;
	if (minimum < 0)
		return -LINUX_EINVAL;
	/* Capture before status/classification; another thread can close and reuse
	 * the caller's number during either RPC. F_DUPFD_CLOEXEC closes the exec
	 * window that a separate F_SETFD after duplication would leave. */
	long retained = native_fcntl(fd, LINUX_F_DUPFD_CLOEXEC, minimum);
	if (retained < 0)
		return (int)retained;
	uint32_t route = UINT32_MAX;
	result = dispatch ? probe_required_capabilities(DSERVER_READONLY_FILESYSTEM_CAP_OPEN_DISPATCH) :
		darling_readonly_probe();
	if (result == 0)
		result = dispatch ? dserver_rpc_readonly_filesystem_classify_dispatch((int)retained, &route) :
			dserver_rpc_readonly_filesystem_classify((int)retained, &route);
	if (result == 0 && route != DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE &&
		route != DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED)
		result = -LINUX_EBADMSG;
	if (result != 0) {
		native_close((int)retained);
		return result < 0 ? result : -LINUX_EBADMSG;
	}
	operand->fd = (int)retained;
	operand->route = route;
	return 0;
}

int darling_readonly_acquire(int fd, struct darling_readonly_operand* operand)
{
	return acquire(fd, operand, 0, 0);
}

int darling_readonly_acquire_dispatch(int fd, struct darling_readonly_operand* operand)
{
	return acquire(fd, operand, 1, 0);
}

int darling_readonly_acquire_dispatch_minimum(int fd, int minimum,
	struct darling_readonly_operand* operand)
{
	return acquire(fd, operand, 1, minimum);
}

int darling_readonly_classify_owned_pipe(int fd, uint32_t* route, uint32_t* access)
{
	if (!route || !access)
		return -LINUX_EFAULT;
	int result = probe_required_capabilities(DSERVER_READONLY_FILESYSTEM_CAP_OWNED_PIPE_DISPATCH);
	if (result)
		return result;
	uint32_t selected = UINT32_MAX, direction = UINT32_MAX;
	result = dserver_rpc_readonly_filesystem_classify_owned_pipe(fd, &selected, &direction);
	if (result)
		return result < 0 ? result : -LINUX_EBADMSG;
	if (selected == DSERVER_READONLY_FILESYSTEM_ROUTE_OWNED_PIPE) {
		if (direction != DSERVER_READONLY_FILESYSTEM_ACCESS_READ &&
			direction != DSERVER_READONLY_FILESYSTEM_ACCESS_WRITE)
			return -LINUX_EBADMSG;
	} else if ((selected != DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE &&
		selected != DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED) || direction != 0) {
		return -LINUX_EBADMSG;
	}
	*route = selected;
	*access = direction;
	return 0;
}

int darling_readonly_acquire_owned_pipe(int fd, int minimum,
	struct darling_readonly_operand* operand)
{
	int result = empty_operand(operand);
	if (result)
		return result;
	if (minimum < 0)
		return -LINUX_EINVAL;
	long retained = native_fcntl(fd, LINUX_F_DUPFD_CLOEXEC, minimum);
	if (retained < 0)
		return (int)retained;
	uint32_t route = UINT32_MAX, access = UINT32_MAX;
	result = darling_readonly_classify_owned_pipe((int)retained, &route, &access);
	if (result) {
		native_close((int)retained);
		return result;
	}
	operand->fd = (int)retained;
	operand->route = route;
	return 0;
}

int darling_readonly_classify_node(int fd, uint32_t* route, uint32_t* kind, uint32_t* access)
{
	if (!route || !kind || !access)
		return -LINUX_EFAULT;
	if (fd < 0)
		return -LINUX_EBADF;
	int result = probe_required_capabilities(DSERVER_READONLY_FILESYSTEM_CAP_DIRECTORY_DESCRIPTORS);
	if (result)
		return result;
	uint32_t selected = UINT32_MAX, type = UINT32_MAX, direction = UINT32_MAX;
	result = dserver_rpc_readonly_filesystem_classify_node(fd, &selected, &type, &direction);
	if (result)
		return result < 0 ? result : -LINUX_EBADMSG;
#if defined(DARLING_SUPERVISED_FORK) && !defined(VARIANT_DYLD)
	if (selected == DSERVER_READONLY_FILESYSTEM_ROUTE_LOCAL_STREAM_READ) {
        if (type || direction != DSERVER_READONLY_FILESYSTEM_ACCESS_READ) return -LINUX_EBADMSG;
    } else if (selected == DSERVER_READONLY_FILESYSTEM_ROUTE_ASSIGNED_TTY) {
        if (type || direction != (DSERVER_READONLY_FILESYSTEM_ACCESS_READ | DSERVER_READONLY_FILESYSTEM_ACCESS_WRITE))
            return -LINUX_EBADMSG;
    } else if (selected == DSERVER_READONLY_FILESYSTEM_ROUTE_SESSION_ACCOUNTING) {
		if (type != DSERVER_READONLY_FILESYSTEM_KIND_REGULAR ||
				(direction != DSERVER_READONLY_FILESYSTEM_ACCESS_READ &&
				direction != (DSERVER_READONLY_FILESYSTEM_ACCESS_READ | DSERVER_READONLY_FILESYSTEM_ACCESS_WRITE)))
			return -LINUX_EBADMSG;
	} else
#endif
	if (selected == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED) {
		if ((type != DSERVER_READONLY_FILESYSTEM_KIND_REGULAR &&
			type != DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY) ||
			direction != DSERVER_READONLY_FILESYSTEM_ACCESS_READ)
			return -LINUX_EBADMSG;
	} else if (selected == DSERVER_READONLY_FILESYSTEM_ROUTE_OWNED_PIPE) {
		if (type || (direction != DSERVER_READONLY_FILESYSTEM_ACCESS_READ &&
			direction != DSERVER_READONLY_FILESYSTEM_ACCESS_WRITE))
			return -LINUX_EBADMSG;
	} else if (selected != DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE || type || direction) {
		return -LINUX_EBADMSG;
	}
	*route = selected;
	*kind = type;
	*access = direction;
	return 0;
}

static int native_status(int fd, struct linux_stat* status)
{
#ifdef __NR_fstat64
	return (int)LINUX_SYSCALL(__NR_fstat64, fd, status);
#else
	return (int)LINUX_SYSCALL(__NR_fstat, fd, status);
#endif
}

#if defined(DARLING_SUPERVISED_FORK) && !defined(VARIANT_DYLD)
int darling_terminal_owner(uint32_t rdev, uint64_t device, uint64_t inode,
	uint32_t requested_uid, uint32_t requested_gid, uint32_t* guest_uid)
{
	bool assigned = false;
	int error = darling_assigned_terminal_available(&assigned);
	if (error) return error;
	if (!assigned || rdev == ((5u << 24) | 2u))
		return (requested_uid == UINT32_MAX && requested_gid == UINT32_MAX) ? 0 : -LINUX_EOPNOTSUPP;
	uint32_t uid = UINT32_MAX;
	error = dserver_rpc_session_pty_owner(rdev & 0xffffff, device, inode,
		requested_uid, requested_gid, &uid);
	if (error) return error < 0 ? error : -LINUX_EBADMSG;
	if (requested_uid != UINT32_MAX && requested_uid != uid) return -LINUX_EBADMSG;
	if (uid != UINT32_MAX) *guest_uid = uid;
	return 0;
}

int darling_session_pty_metadata(uint32_t number, struct linux_stat* status)
{
	struct darling_readonly_operand path = DARLING_READONLY_OPERAND_INITIALIZER;
	int error = darling_session_pty_open(number, true, &path);
	if (error) return error;
	error = native_status(path.fd, status);
	darling_readonly_release(&path);
	return error;
}

/* The device number is only a lookup hint. The session authority must
 * independently open the very same devpts node while the alias is held. */
static int session_pty_identity(int retained, const struct linux_stat* status, uint32_t index)
{
	long flags = native_fcntl(retained, LINUX_F_GETFL, 0);
	if (flags < 0) return (int)flags;
	if ((status->st_mode & 0170000) != 0020000 ||
			(flags & (LINUX_O_PATH | 3)) != LINUX_O_RDWR) return -LINUX_EBADF;
	struct linux_stat expected;
	int error = darling_session_pty_metadata(index, &expected);
	if (error) return error;
	if (expected.st_dev != status->st_dev || expected.st_ino != status->st_ino ||
			expected.st_rdev != status->st_rdev || expected.st_mode != status->st_mode ||
			expected.st_uid != status->st_uid || expected.st_gid != status->st_gid)
		return -LINUX_EBADF;
	return 0;
}

int darling_session_pty_master_slot(int fd, bool* master)
{
	struct linux_stat status;
	int error = native_status(fd, &status);
	if (error) return error;
	/* Linux ptmx (5,2) selects the check, never the authority. Other
	 * devices keep their existing slot classification. */
	*master = (status.st_mode & 0170000) == 0020000 &&
		status.st_rdev == dev_bsd_to_linux((5u << 24) | 2u);
	return *master ? session_pty_identity(fd, &status, DSERVER_SESSION_PTY_MASTER) : 0;
}

static int session_replica(int retained, const struct linux_stat* status, uint32_t* number)
{
	uint32_t index = dev_linux_to_bsd(status->st_rdev) & 0xffffff;
	int error = session_pty_identity(retained, status, index);
	if (!error) *number = index;
	return error;
}
#endif

static int acquire_node(int fd, int minimum, struct darling_readonly_operand* operand,
	uint32_t* output_kind, struct linux_stat* native_status_out, bool* has_native_status, bool duplicate, bool reading)
{
	int result = empty_operand(operand);
	if (result)
		return result;
	if (minimum < 0)
		return -LINUX_EINVAL;
	long retained = native_fcntl(fd, LINUX_F_DUPFD_CLOEXEC, minimum);
	if (retained < 0)
		return (int)retained;
	uint32_t route = UINT32_MAX, kind = UINT32_MAX, access = UINT32_MAX;
#if defined(DARLING_SUPERVISED_FORK) && !defined(VARIANT_DYLD)
	if (native_status_out || duplicate) {
		struct linux_stat local;
		struct linux_stat* status = native_status_out ? native_status_out : &local;
		if (has_native_status) *has_native_status = false;
		result = native_status((int)retained, status);
		if (result || (status->st_mode & 0170000) == 0020000) {
			uint32_t number;
			if (!result) result = session_replica((int)retained, status, &number);
			if (!result && duplicate) {
				/* Publish only the alias whose session membership was checked.
				 * Reopening the replica would change the file description. */
				operand->fd = (int)retained;
				operand->route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
				return 0;
			}
			native_close((int)retained);
			if (has_native_status) *has_native_status = !result;
			return result;
		}
	}
#else
	(void)native_status_out;
	(void)has_native_status;
	(void)duplicate;
#endif
	result = darling_readonly_classify_node((int)retained, &route, &kind, &access);
#if defined(DARLING_SUPERVISED_FORK) && !defined(VARIANT_DYLD)
    if (!result && route == DSERVER_READONLY_FILESYSTEM_ROUTE_LOCAL_STREAM_READ &&
            (!reading || !darling_pair_read_matches(fd, (int)retained))) result = -LINUX_EBADF;
#else
    (void)reading;
#endif
	if (result) {
		native_close((int)retained);
		return result;
	}
#if defined(DARLING_SUPERVISED_FORK) && !defined(VARIANT_DYLD)
	if (native_status_out && route == DSERVER_READONLY_FILESYSTEM_ROUTE_SESSION_ACCOUNTING) {
		native_close((int)retained);
		*has_native_status = true;
		return 0;
	}
#endif
	operand->fd = (int)retained;
	operand->route = route;
	if (output_kind)
		*output_kind = kind;
	return 0;
}

int darling_readonly_acquire_node(int fd, int minimum, struct darling_readonly_operand* operand,
	uint32_t* output_kind)
{
	return acquire_node(fd, minimum, operand, output_kind, NULL, NULL, false, false);
}

#if defined(DARLING_SUPERVISED_FORK) && !defined(VARIANT_DYLD)
int darling_acquire_read_node(int fd, struct darling_readonly_operand* operand, uint32_t* kind)
{
    return acquire_node(fd, 0, operand, kind, NULL, NULL, false, true);
}

int darling_session_dup_source(int fd, int minimum, struct darling_readonly_operand* operand)
{
	return acquire_node(fd, minimum, operand, NULL, NULL, NULL, true, false);
}
#endif

int darling_readonly_stat_node(int fd, struct darling_readonly_operand* operand,
	struct linux_stat* native_status_out, bool* has_native_status)
{
	return acquire_node(fd, 0, operand, NULL, native_status_out, has_native_status, false, false);
}

static int open_arguments(uint32_t final_symlink,
	struct darling_readonly_operand* operand, struct darling_readonly_metadata* metadata)
{
	if (final_symlink != DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW &&
		final_symlink != DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT)
		return -LINUX_EINVAL;
	int result = empty_operand(operand);
	if (result < 0)
		return result;
	return metadata ? 0 : -LINUX_EFAULT;
}

static int open_path(const char* path, size_t length, uint32_t final_symlink, int policy_rpc, int cwd_rpc,
	struct darling_readonly_operand* operand, struct darling_readonly_metadata* metadata)
{
	int result = open_arguments(final_symlink, operand, metadata);
	if (result < 0)
		return result;
	if (!path)
		return -LINUX_EFAULT;
	if (length == 0)
		return -LINUX_EINVAL;
	if (length >= DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY)
		return -LINUX_ENAMETOOLONG;
	if (!cwd_rpc && path[0] != '/')
		return -LINUX_EINVAL;
	for (size_t index = 0; index < length; ++index)
		if (path[index] == '\0')
			return -LINUX_EINVAL;
	result = cwd_rpc ? probe_required_capabilities(DSERVER_READONLY_FILESYSTEM_CAP_OPEN_DISPATCH) :
		probe_capabilities(policy_rpc ? DSERVER_READONLY_FILESYSTEM_CAP_OPEN_POLICY : 0);
	if (result < 0)
		return result;
	struct darling_readonly_metadata recorded = {0};
	int writer = -1;
	if (cwd_rpc)
		result = dserver_rpc_readonly_filesystem_open_cwd((uint32_t)length,
			(const uint8_t*)path, final_symlink, &writer, &recorded.kind, &recorded.uid,
			&recorded.gid, &recorded.mode, &recorded.size, &recorded.links, &recorded.content_revision);
	else if (policy_rpc)
		result = dserver_rpc_readonly_filesystem_open_policy((uint32_t)length,
			(const uint8_t*)path, final_symlink, &writer, &recorded.kind, &recorded.uid,
			&recorded.gid, &recorded.mode, &recorded.size, &recorded.links, &recorded.content_revision);
	else
		result = dserver_rpc_readonly_filesystem_open((uint32_t)length,
			(const uint8_t*)path, &writer, &recorded.kind, &recorded.uid, &recorded.gid,
			&recorded.mode, &recorded.size, &recorded.links, &recorded.content_revision);
	if (result != 0)
		return result < 0 ? result : -LINUX_EBADMSG;
	if (writer < 0)
		return -LINUX_EBADMSG;
	/* The generated open requires an atomic CLOEXEC receive provider. Check
	 * that contract before adopting its newly owned descriptor; do not repair
	 * a flagless reply after a concurrent exec could already have inherited it. */
	long flags = native_fcntl(writer, LINUX_F_GETFD, 0);
	if (flags < 0)
		result = (int)flags;
	else if (!(flags & FD_CLOEXEC) || !valid_metadata(&recorded))
		result = -LINUX_EBADMSG;
	uint32_t route = UINT32_MAX;
	if (result == 0)
		result = cwd_rpc ? dserver_rpc_readonly_filesystem_classify_dispatch(writer, &route) :
			dserver_rpc_readonly_filesystem_classify(writer, &route);
	if (result == 0 && route != DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED)
		result = -LINUX_EBADMSG;
	if (result != 0) {
		native_close(writer);
		return result < 0 ? result : -LINUX_EBADMSG;
	}
	*metadata = recorded;
	operand->fd = writer;
	operand->route = route;
	return 0;
}

int darling_readonly_open_absolute(const char* path, size_t length,
	struct darling_readonly_operand* operand, struct darling_readonly_metadata* metadata)
{
	return open_path(path, length, DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW,
		0, 0, operand, metadata);
}

int darling_readonly_open_absolute_policy(const char* path, size_t length, uint32_t final_symlink,
	struct darling_readonly_operand* operand, struct darling_readonly_metadata* metadata)
{
	return open_path(path, length, final_symlink, 1, 0, operand, metadata);
}

int darling_readonly_open_cwd(const char* path, size_t length, uint32_t final_symlink,
	struct darling_readonly_operand* operand, struct darling_readonly_metadata* metadata)
{
	return open_path(path, length, final_symlink, 1, 1, operand, metadata);
}

static int node_path_arguments(const char* path, size_t length)
{
	if (!path)
		return -LINUX_EFAULT;
	if (!length)
		return -LINUX_ENOENT;
	if (length >= DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY)
		return -LINUX_ENAMETOOLONG;
	for (size_t index = 0; index < length; ++index)
		if (!path[index])
			return -LINUX_EINVAL;
	return 0;
}

int darling_readonly_exec_probe(void)
{
	return probe_required_capabilities(DSERVER_READONLY_FILESYSTEM_CAP_EXEC_PREPARE |
		DSERVER_READONLY_FILESYSTEM_CAP_MANAGED_EXEC |
		DSERVER_READONLY_FILESYSTEM_CAP_EXEC_STARTUP);
}

int darling_readonly_prepare_exec(const char* path, size_t length,
	int* image_fd, uint64_t* image_size)
{
	if (!image_fd || !image_size)
		return -LINUX_EFAULT;
	if (*image_fd != -1)
		return -LINUX_EINVAL;
	int result = node_path_arguments(path, length);
	if (!result)
		result = probe_required_capabilities(DSERVER_READONLY_FILESYSTEM_CAP_EXEC_PREPARE);
	if (result)
		return result;
	int received = -1;
	uint64_t size = 0;
	result = dserver_rpc_readonly_filesystem_prepare_exec((uint32_t)length,
		(const uint8_t*)path, &received, &size);
	if (result) {
		if (received >= 0)
			native_close(received);
		return result < 0 ? result : -LINUX_EBADMSG;
	}
	if (received < 0)
		return -LINUX_EBADMSG;
	long flags = native_fcntl(received, LINUX_F_GETFD, 0);
	if (flags < 0)
		result = (int)flags;
	else if (!(flags & FD_CLOEXEC))
		result = -LINUX_EBADMSG;
	if (!result) {
		flags = native_fcntl(received, LINUX_F_GETFL, 0);
		if (flags < 0)
			result = (int)flags;
		else if ((flags & (LINUX_O_WRONLY | LINUX_O_RDWR)) != LINUX_O_RDONLY)
			result = -LINUX_EBADMSG;
	}
	struct linux_stat state;
	if (!result) {
		result = native_status(received, &state);
		if (!result && ((state.st_mode & 0170000) != 0100000 || state.st_size <= 0 ||
			(uint64_t)state.st_size != size || size > DSERVER_READONLY_FILESYSTEM_EXEC_IMAGE_LIMIT))
			result = -LINUX_EBADMSG;
	}
	if (!result) {
		const int required = LINUX_F_SEAL_WRITE | LINUX_F_SEAL_GROW |
			LINUX_F_SEAL_SHRINK | LINUX_F_SEAL_SEAL;
		long seals = native_fcntl(received, LINUX_F_GET_SEALS, 0);
		if (seals < 0)
			result = (int)seals;
		else if ((seals & required) != required)
			result = -LINUX_EBADMSG;
	}
	if (result) {
		native_close(received);
		return result;
	}
	*image_fd = received;
	*image_size = size;
	return 0;
}

static int open_node(int directory, int anchored, const char* path, size_t length,
	uint32_t final_symlink, uint32_t options, struct darling_readonly_operand* operand,
	struct darling_readonly_metadata* metadata)
{
	int result = open_arguments(final_symlink, operand, metadata);
	if (!result)
		result = node_path_arguments(path, length);
	if (result)
		return result;
	if (options & ~(DSERVER_READONLY_FILESYSTEM_OPEN_DIRECTORY | DSERVER_READONLY_FILESYSTEM_OPEN_NONBLOCK))
		return -LINUX_EINVAL;
	anchored = anchored && path[0] != '/';
	if (anchored && directory < 0)
		return -LINUX_EBADF;
	result = probe_required_capabilities(DSERVER_READONLY_FILESYSTEM_CAP_DIRECTORY_DESCRIPTORS);
	if (result)
		return result;
	struct darling_readonly_metadata recorded = {0};
	int writer = -1;
	if (anchored)
		result = dserver_rpc_readonly_filesystem_open_at(directory, (uint32_t)length,
			(const uint8_t*)path, final_symlink, options, &writer, &recorded.kind,
			&recorded.uid, &recorded.gid, &recorded.mode, &recorded.size,
			&recorded.links, &recorded.content_revision);
	else
		result = dserver_rpc_readonly_filesystem_open_path((uint32_t)length,
			(const uint8_t*)path, final_symlink, options, &writer, &recorded.kind,
			&recorded.uid, &recorded.gid, &recorded.mode, &recorded.size,
			&recorded.links, &recorded.content_revision);
	if (result) {
		if (writer >= 0)
			native_close(writer);
		return result < 0 ? result : -LINUX_EBADMSG;
	}
	if (writer < 0)
		return -LINUX_EBADMSG;
	long flags = native_fcntl(writer, LINUX_F_GETFD, 0);
	if (flags < 0)
		result = (int)flags;
	else if (!(flags & FD_CLOEXEC) || (recorded.mode & ~UINT32_C(07777)) ||
		(recorded.kind != DSERVER_READONLY_FILESYSTEM_KIND_REGULAR &&
		 recorded.kind != DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY) ||
		((options & DSERVER_READONLY_FILESYSTEM_OPEN_DIRECTORY) &&
		 recorded.kind != DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY))
		result = -LINUX_EBADMSG;
	uint32_t route = UINT32_MAX, kind = UINT32_MAX, access = UINT32_MAX;
	if (!result)
		result = dserver_rpc_readonly_filesystem_classify_node(writer, &route, &kind, &access);
	if (!result && (route != DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED || kind != recorded.kind ||
		access != DSERVER_READONLY_FILESYSTEM_ACCESS_READ))
		result = -LINUX_EBADMSG;
	if (result) {
		native_close(writer);
		return result < 0 ? result : -LINUX_EBADMSG;
	}
	*metadata = recorded;
	operand->fd = writer;
	operand->route = route;
	return 0;
}

int darling_readonly_open_node_path(const char* path, size_t length,
	uint32_t final_symlink, uint32_t options, struct darling_readonly_operand* operand,
	struct darling_readonly_metadata* metadata)
{
	return open_node(-1, 0, path, length, final_symlink, options, operand, metadata);
}

int darling_readonly_open_node_at(int directory, const char* path, size_t length,
	uint32_t final_symlink, uint32_t options, struct darling_readonly_operand* operand,
	struct darling_readonly_metadata* metadata)
{
	return open_node(directory, 1, path, length, final_symlink, options, operand, metadata);
}

#if defined(DARLING_SUPERVISED_FORK) && !defined(VARIANT_DYLD)
static bool decimal_index(const char* digits, size_t length, uint32_t limit, uint32_t* index)
{
	if (!length || (length > 1 && *digits == '0')) return false;
	uint32_t value = 0;
	for (size_t i = 0; i < length; ++i) {
		unsigned digit = (unsigned)(digits[i] - '0');
		if (digit > 9 || value > (limit - digit) / 10) return false;
		value = value * 10 + digit;
	}
	*index = value;
	return true;
}
#endif

static long readlink_path(int directory, int anchored, const char* path, size_t length,
	char* output, size_t count)
{
	int result = node_path_arguments(path, length);
	if (result)
		return result;
	/* Public readlinkat uses size_t. The selected implementation rejects the
	 * implementation-defined range above SSIZE_MAX; never narrow to int.
	 * A zero count still asks the authority to validate the retained link.
	 * See bsd/man/man2/readlink.2 and darling/tests/path-queries/README.md. */
	if (count > (size_t)LONG_MAX)
		return -LINUX_EINVAL;
	anchored = anchored && path[0] != '/';
	if (anchored && directory < 0)
		return -LINUX_EBADF;
	result = probe_required_capabilities(DSERVER_READONLY_FILESYSTEM_CAP_PATH_QUERIES);
	if (result)
		return result;
	uint32_t requested = count > DSERVER_READONLY_FILESYSTEM_READLINK_LIMIT ?
		DSERVER_READONLY_FILESYSTEM_READLINK_LIMIT : (uint32_t)count;
	uint32_t actual = UINT32_MAX;
	uint8_t target[DSERVER_READONLY_FILESYSTEM_READLINK_LIMIT];
#if defined(DARLING_SUPERVISED_FORK) && !defined(VARIANT_DYLD)
	static const char prefix[] = "/proc/self/fd/";
	const size_t start = sizeof(prefix) - 1;
	uint32_t fd;
	if (length > start && !__builtin_memcmp(path, prefix, start) &&
			decimal_index(path + start, length - start, INT_MAX, &fd)) {
		long retained = native_fcntl((int)fd, LINUX_F_DUPFD_CLOEXEC, 0);
		if (retained < 0) return retained;
		struct linux_stat status;
		uint32_t number;
		result = native_status((int)retained, &status);
		if (!result) result = session_replica((int)retained, &status, &number);
		native_close((int)retained);
		if (result) return result;
		int size = __simple_snprintf((char*)target, sizeof(target), "/dev/pts/%u", number);
		if (size <= 0 || (size_t)size >= sizeof(target)) return -LINUX_EBADMSG;
		actual = (uint32_t)size < requested ? (uint32_t)size : requested;
	} else
#endif
	if (anchored)
		result = dserver_rpc_readonly_filesystem_readlink_at(directory, (uint32_t)length,
			(const uint8_t*)path, requested, &actual, target);
	else
		result = dserver_rpc_readonly_filesystem_readlink_path((uint32_t)length,
			(const uint8_t*)path, requested, &actual, target);
	if (result)
		return result < 0 ? result : -LINUX_EBADMSG;
	if (actual > requested)
		return -LINUX_EBADMSG;
	for (uint32_t index = 0; index < actual; ++index)
		if (!target[index])
			return -LINUX_EBADMSG;
	if (!actual)
		return 0;
	long copied = darling_copyout_counted(output, target, actual);
	if (copied < 0)
		return copied;
	return (size_t)copied == actual ? copied : -LINUX_EFAULT;
}

long darling_readonly_readlink_path_guest(const char* path, size_t length, char* output, size_t count)
{
	return readlink_path(-1, 0, path, length, output, count);
}

long darling_readonly_readlink_at_guest(int directory, const char* path, size_t length,
	char* output, size_t count)
{
	return readlink_path(directory, 1, path, length, output, count);
}

static int access_path(int directory, int anchored, const char* path, size_t length,
	uint32_t mode, uint32_t credential_basis, uint32_t final_symlink)
{
	int result = node_path_arguments(path, length);
	if (result)
		return result;
	if ((mode & ~UINT32_C(7)) ||
		(credential_basis != DSERVER_READONLY_FILESYSTEM_CREDENTIAL_REAL &&
		 credential_basis != DSERVER_READONLY_FILESYSTEM_CREDENTIAL_EFFECTIVE) ||
		(final_symlink != DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW &&
		 final_symlink != DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN))
		return -LINUX_EINVAL;
	anchored = anchored && path[0] != '/';
	if (anchored && directory < 0)
		return -LINUX_EBADF;
	result = probe_required_capabilities(DSERVER_READONLY_FILESYSTEM_CAP_PATH_QUERIES);
	if (result)
		return result;
	if (anchored)
		result = dserver_rpc_readonly_filesystem_access_at(directory, (uint32_t)length,
			(const uint8_t*)path, mode, credential_basis, final_symlink);
	else
		result = dserver_rpc_readonly_filesystem_access_path((uint32_t)length,
			(const uint8_t*)path, mode, credential_basis, final_symlink);
	return result <= 0 ? result : -LINUX_EBADMSG;
}

int darling_readonly_access_path(const char* path, size_t length, uint32_t mode,
	uint32_t credential_basis, uint32_t final_symlink)
{
	return access_path(-1, 0, path, length, mode, credential_basis, final_symlink);
}

int darling_readonly_access_at(int directory, const char* path, size_t length, uint32_t mode,
	uint32_t credential_basis, uint32_t final_symlink)
{
	return access_path(directory, 1, path, length, mode, credential_basis, final_symlink);
}

int darling_readonly_open_absolute_policy_guest(const char* path, size_t native_page_size,
	uint32_t final_symlink, struct darling_readonly_operand* operand,
	struct darling_readonly_metadata* metadata)
{
	int result = open_arguments(final_symlink, operand, metadata);
	if (result < 0)
		return result;
	char captured[DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY];
	long length = darling_copyinstr(captured, path, sizeof(captured), native_page_size);
	if (length < 0)
		return (int)length;
	if (length == 0)
		return -LINUX_ENOENT;
	return open_path(captured, (size_t)length, final_symlink, 1, 0, operand, metadata);
}

static int read_arguments(const struct darling_readonly_operand* operand,
	size_t count, int positional, int64_t offset)
{
	int result = managed_operand(operand);
	if (result < 0)
		return result;
	if (count > DSERVER_READONLY_FILESYSTEM_READ_LIMIT || (positional && offset < 0))
		return -LINUX_EINVAL;
	return 0;
}

/* Arguments are validated by the calling bounded operation. The reply buffer
 * is private storage; no guest output is published here. */
static long read_bounded_reply(const struct darling_readonly_operand* operand,
	uint8_t* data, size_t count, int positional, int64_t offset)
{
	uint32_t actual = 0;
	int result;
	if (positional)
		result = dserver_rpc_readonly_filesystem_read_at(operand->fd, (uint64_t)offset,
			(uint32_t)count, &actual, data);
	else
		result = dserver_rpc_readonly_filesystem_read(operand->fd, (uint32_t)count,
			&actual, data);
	if (result < 0)
		return result;
	if (result != 0 || actual > count)
		return -LINUX_EBADMSG;
	return actual;
}

static long read_bounded(const struct darling_readonly_operand* operand,
	void* destination, size_t count, int positional, int64_t offset, int guest_destination)
{
	int result = read_arguments(operand, count, positional, offset);
	if (result < 0)
		return result;
	if (!guest_destination && count != 0 && !destination)
		return -LINUX_EFAULT;
	uint8_t data[DSERVER_READONLY_FILESYSTEM_READ_LIMIT];
	long actual = read_bounded_reply(operand, data, count, positional, offset);
	if (actual < 0)
		return actual;
	if (guest_destination)
		return darling_copyout_counted(destination, data, (size_t)actual);
	if (actual != 0)
		memcpy(destination, data, (size_t)actual);
	return actual;
}

long darling_readonly_read(const struct darling_readonly_operand* operand,
	void* destination, size_t count)
{
	return read_bounded(operand, destination, count, 0, 0, 0);
}

long darling_readonly_read_at(const struct darling_readonly_operand* operand,
	void* destination, size_t count, int64_t offset)
{
	return read_bounded(operand, destination, count, 1, offset, 0);
}

long darling_readonly_read_at_guest(const struct darling_readonly_operand* operand,
	void* destination, size_t count, int64_t offset)
{
	return read_bounded(operand, destination, count, 1, offset, 1);
}

long darling_readonly_readv_at_guest(const struct darling_readonly_operand* operand,
	const struct iovec* vectors, size_t vector_count, int64_t offset)
{
	int result = read_arguments(operand, 0, 1, offset);
	if (result < 0)
		return result;
	if (vector_count > DARLING_READONLY_VECTOR_LIMIT)
		return -LINUX_EINVAL;
	struct iovec captured[DARLING_READONLY_VECTOR_LIMIT];
	size_t bytes = vector_count * sizeof(captured[0]);
	long copied = darling_copyin_counted(captured, vectors, bytes);
	if (copied < 0)
		return copied;
	if ((size_t)copied != bytes)
		return -LINUX_EFAULT;
	size_t count = 0;
	for (size_t i = 0; i < vector_count; ++i) {
		if (captured[i].iov_len > DSERVER_READONLY_FILESYSTEM_READ_LIMIT - count)
			return -LINUX_EINVAL;
		count += captured[i].iov_len;
	}
	uint8_t data[DSERVER_READONLY_FILESYSTEM_READ_LIMIT];
	long actual = read_bounded_reply(operand, data, count, 1, offset);
	if (actual < 0)
		return actual;
	size_t delivered = 0;
	for (size_t i = 0; i < vector_count && delivered < (size_t)actual; ++i) {
		size_t amount = (size_t)actual - delivered;
		if (amount > captured[i].iov_len)
			amount = captured[i].iov_len;
		if (amount == 0)
			continue;
		long done = darling_copyout_counted(captured[i].iov_base, data + delivered, amount);
		if (done < 0)
			return delivered ? (long)delivered : done;
		delivered += (size_t)done;
		if ((size_t)done != amount)
			return delivered ? (long)delivered : -LINUX_EFAULT;
	}
	return (long)delivered;
}

static int guest_read_arguments(const struct darling_readonly_operand* operand,
	uint32_t operation, int64_t offset)
{
	int result = managed_operand(operand);
	if (result)
		return result;
	if ((operation != DSERVER_READONLY_FILESYSTEM_READ_SEQUENTIAL &&
		operation != DSERVER_READONLY_FILESYSTEM_READ_POSITIONAL) ||
		(operation == DSERVER_READONLY_FILESYSTEM_READ_SEQUENTIAL && offset != 0) || offset < 0)
		return -LINUX_EINVAL;
	return 0;
}

static long guest_read_reply(int result, uint64_t actual, uint64_t requested)
{
	if (result)
		return result < 0 ? result : -LINUX_EBADMSG;
	return actual > requested || actual > (uint64_t)LONG_MAX ? -LINUX_EBADMSG : (long)actual;
}

long darling_readonly_read_guest(const struct darling_readonly_operand* operand,
	void* destination, size_t count, uint32_t operation, int64_t offset)
{
	int result = guest_read_arguments(operand, operation, offset);
	if (result)
		return result;
	if (count > (size_t)LONG_MAX)
		return -LINUX_EINVAL;
	if (count && (uintptr_t)destination > UINTPTR_MAX - (count - 1))
		return -LINUX_EFAULT;
	result = probe_required_capabilities(DSERVER_READONLY_FILESYSTEM_CAP_GUEST_READ_DELIVERY);
	if (result)
		return result;
	uint64_t actual = 0;
	result = dserver_rpc_readonly_filesystem_read_guest(operand->fd,
		(uint64_t)(uintptr_t)destination, (uint64_t)count, operation, offset, &actual);
	return guest_read_reply(result, actual, count);
}

static void store_little_u64(uint8_t* destination, uint64_t value)
{
	for (unsigned int byte = 0; byte < 8; ++byte)
		destination[byte] = (uint8_t)(value >> (byte * 8));
}

static long allocate_vector_snapshot(size_t size)
{
	/* Temporary libsystem_kernel storage cannot depend on the guest allocator
	 * or a public descriptor path. The native anonymous mapping owns no FD. */
#ifdef __NR_mmap2
	return LINUX_SYSCALL(__NR_mmap2, NULL, size, LINUX_PROT_READ | LINUX_PROT_WRITE,
		LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS, -1, 0);
#else
	return LINUX_SYSCALL(__NR_mmap, NULL, size, LINUX_PROT_READ | LINUX_PROT_WRITE,
		LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS, -1, 0);
#endif
}

long darling_readonly_readv_guest(const struct darling_readonly_operand* operand,
	const struct iovec* vectors, size_t vector_count, uint32_t operation, int64_t offset)
{
	int result = guest_read_arguments(operand, operation, offset);
	if (result)
		return result;
	if (!vector_count || vector_count > DSERVER_READONLY_FILESYSTEM_IOV_MAX)
		return -LINUX_EINVAL;
	/* Keep the complete native metadata snapshot and its canonical wire bytes
	 * off the caller's stack. Only the copied native entries are inspected.
	 * The small public vector limit bounds both multiplication and allocation. */
	size_t native_size = vector_count * sizeof(struct iovec);
	size_t wire_size = vector_count * DSERVER_READONLY_FILESYSTEM_IOV_TUPLE_SIZE;
	long allocation = vector_count ? allocate_vector_snapshot(native_size + wire_size) : 0;
	if (vector_count && (uintptr_t)allocation >= (uintptr_t)-4095)
		return allocation;
	struct iovec* captured = (struct iovec*)allocation;
	uint8_t* wire = vector_count ? (uint8_t*)captured + native_size : NULL;
	long copied = darling_copyin_counted(captured, vectors, native_size);
	long outcome;
	if (copied < 0 || (size_t)copied != native_size) {
		outcome = copied < 0 ? copied : -LINUX_EFAULT;
		goto finish;
	}
	uint64_t requested = 0;
	for (size_t index = 0; index < vector_count; ++index) {
		size_t length = captured[index].iov_len;
		uintptr_t address = (uintptr_t)captured[index].iov_base;
		if (length > (uint64_t)LONG_MAX - requested) {
			outcome = -LINUX_EINVAL;
			goto finish;
		}
		if (length && address > UINTPTR_MAX - (length - 1)) {
			outcome = -LINUX_EFAULT;
			goto finish;
		}
		requested += length;
		uint8_t* tuple = wire + index * DSERVER_READONLY_FILESYSTEM_IOV_TUPLE_SIZE;
		store_little_u64(tuple, (uint64_t)address);
		store_little_u64(tuple + 8, (uint64_t)length);
	}
	result = probe_required_capabilities(DSERVER_READONLY_FILESYSTEM_CAP_GUEST_READ_DELIVERY);
	if (result) {
		outcome = result;
		goto finish;
	}
	uint32_t lengths[4];
	const uint8_t* slices[4];
	for (size_t index = 0; index < 4; ++index) {
		size_t start = index * DSERVER_READONLY_FILESYSTEM_IOV_SLICE_SIZE;
		size_t available = wire_size > start ? wire_size - start : 0;
		lengths[index] = available > DSERVER_READONLY_FILESYSTEM_IOV_SLICE_SIZE ?
			DSERVER_READONLY_FILESYSTEM_IOV_SLICE_SIZE : (uint32_t)available;
		slices[index] = lengths[index] ? wire + start : NULL;
	}
	uint64_t actual = 0;
	result = dserver_rpc_readonly_filesystem_readv_guest(operand->fd, operation, offset,
		(uint32_t)vector_count, lengths[0], slices[0], lengths[1], slices[1],
		lengths[2], slices[2], lengths[3], slices[3], &actual);
	outcome = guest_read_reply(result, actual, requested);
finish:
	if (vector_count)
		LINUX_SYSCALL(__NR_munmap, captured, native_size + wire_size);
	return outcome;
}

int darling_readonly_seek(const struct darling_readonly_operand* operand,
	int64_t displacement, int origin, uint64_t* offset)
{
	int result = managed_operand(operand);
	if (result < 0)
		return result;
	if (!offset)
		return -LINUX_EFAULT;
	if (origin != DSERVER_READONLY_FILESYSTEM_SEEK_BEGIN &&
		origin != DSERVER_READONLY_FILESYSTEM_SEEK_CURRENT &&
		origin != DSERVER_READONLY_FILESYSTEM_SEEK_END)
		return -LINUX_EINVAL;
	uint64_t changed = 0;
	result = dserver_rpc_readonly_filesystem_seek(operand->fd, displacement,
		(uint32_t)origin, &changed);
	if (result < 0)
		return result;
	if (result != 0 || changed > INT64_MAX)
		return -LINUX_EBADMSG;
	*offset = changed;
	return 0;
}

long darling_readonly_directory_read_guest(const struct darling_readonly_operand* operand,
	void* destination, size_t count, void* basep, uint32_t layout)
{
	int result = managed_operand(operand);
	if (result)
		return result;
	if ((layout != DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_LEGACY &&
		layout != DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_WIDE) || !count || count > (size_t)LONG_MAX)
		return -LINUX_EINVAL;
	size_t base_size = layout == DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_LEGACY ?
		sizeof(long) : sizeof(int64_t);
	if ((uintptr_t)basep > UINTPTR_MAX - (base_size - 1))
		return -LINUX_EFAULT;
	/* The retained Server owner checks the actual prepared output range, not
	 * the entire requested capacity. EOF never inspects the record buffer. */
	result = probe_required_capabilities(DSERVER_READONLY_FILESYSTEM_CAP_DIRECTORY_ENUMERATION);
	if (result)
		return result;
	uint64_t actual = 0;
	result = dserver_rpc_readonly_filesystem_directory_read(operand->fd,
		(uint64_t)(uintptr_t)destination, (uint64_t)count, (uint64_t)(uintptr_t)basep, layout, &actual);
	if (result)
		return result < 0 ? result : -LINUX_EBADMSG;
	unsigned alignment = layout == DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_LEGACY ? 4 : 8;
	unsigned minimum_record = layout == DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_LEGACY ? 12 : 24;
	if (actual > count || actual > DSERVER_READONLY_FILESYSTEM_DIRECTORY_BATCH_LIMIT ||
		actual > (uint64_t)LONG_MAX || actual % alignment || (actual && actual < minimum_record))
		return -LINUX_EBADMSG;
	return (long)actual;
}

int darling_readonly_directory_seek(const struct darling_readonly_operand* operand,
	int64_t displacement, int origin, uint64_t* position)
{
	int result = managed_operand(operand);
	if (result)
		return result;
	if (!position)
		return -LINUX_EFAULT;
	if ((origin != DSERVER_READONLY_FILESYSTEM_SEEK_BEGIN &&
		origin != DSERVER_READONLY_FILESYSTEM_SEEK_CURRENT) || displacement < 0 ||
		(origin == DSERVER_READONLY_FILESYSTEM_SEEK_CURRENT && displacement))
		return -LINUX_EINVAL;
	result = probe_required_capabilities(DSERVER_READONLY_FILESYSTEM_CAP_DIRECTORY_ENUMERATION);
	if (result)
		return result;
	uint64_t selected = 0;
	result = dserver_rpc_readonly_filesystem_directory_seek(operand->fd, displacement, (uint32_t)origin, &selected);
	if (result)
		return result < 0 ? result : -LINUX_EBADMSG;
	if (selected > INT64_MAX || (origin == DSERVER_READONLY_FILESYSTEM_SEEK_BEGIN && selected != (uint64_t)displacement))
		return -LINUX_EBADMSG;
	*position = selected;
	return 0;
}

int darling_readonly_statfs_path(const char* path, size_t length,
	struct darling_recorded_statfs* output)
{
	if (!output)
		return -LINUX_EFAULT;
	int result = node_path_arguments(path, length);
	if (result)
		return result;
	result = probe_required_capabilities(DSERVER_READONLY_FILESYSTEM_CAP_DIRECTORY_ENUMERATION);
	if (result)
		return result;
	struct darling_recorded_statfs value = {0};
	result = dserver_rpc_readonly_filesystem_statfs_path((uint32_t)length, (const uint8_t*)path,
		sizeof(value.type_name), sizeof(value.mount_name), sizeof(value.source_name),
		&value.present, &value.block_size, &value.io_size, &value.blocks, &value.free_blocks,
		&value.available_blocks, &value.files, &value.free_files, &value.fsid0, &value.fsid1,
		&value.owner, &value.filesystem_type, &value.flags, &value.subtype,
		&value.type_name_length, value.type_name, &value.mount_name_length, value.mount_name,
		&value.source_name_length, value.source_name);
	if (result)
		return result < 0 ? result : -LINUX_EBADMSG;
	if (!darling_recorded_statfs_valid_transport(&value))
		return -LINUX_EBADMSG;
	memcpy(output, &value, sizeof(value));
	return 0;
}

int darling_readonly_statfs_descriptor(const struct darling_readonly_operand* operand,
	struct darling_recorded_statfs* output)
{
	int result = managed_operand(operand);
	if (result)
		return result;
	if (!output)
		return -LINUX_EFAULT;
	result = probe_required_capabilities(DSERVER_READONLY_FILESYSTEM_CAP_DIRECTORY_ENUMERATION);
	if (result)
		return result;
	struct darling_recorded_statfs value = {0};
	result = dserver_rpc_readonly_filesystem_statfs_descriptor(operand->fd,
		sizeof(value.type_name), sizeof(value.mount_name), sizeof(value.source_name),
		&value.present, &value.block_size, &value.io_size, &value.blocks, &value.free_blocks,
		&value.available_blocks, &value.files, &value.free_files, &value.fsid0, &value.fsid1,
		&value.owner, &value.filesystem_type, &value.flags, &value.subtype,
		&value.type_name_length, value.type_name, &value.mount_name_length, value.mount_name,
		&value.source_name_length, value.source_name);
	if (result)
		return result < 0 ? result : -LINUX_EBADMSG;
	if (!darling_recorded_statfs_valid_transport(&value))
		return -LINUX_EBADMSG;
	memcpy(output, &value, sizeof(value));
	return 0;
}

int darling_readonly_describe(const struct darling_readonly_operand* operand,
	struct darling_readonly_description* description)
{
	int result = managed_operand(operand);
	if (result < 0)
		return result;
	if (!description)
		return -LINUX_EFAULT;
	struct darling_readonly_description recorded = {0};
	struct darling_readonly_metadata* metadata = &recorded.metadata;
	result = dserver_rpc_readonly_filesystem_describe(operand->fd,
		&metadata->kind, &metadata->uid, &metadata->gid, &metadata->mode,
		&metadata->size, &metadata->links, &metadata->content_revision,
		&recorded.offset, &recorded.access, &recorded.flags);
	if (result < 0)
		return result;
	if (result != 0 || !valid_metadata(metadata) || recorded.offset > INT64_MAX ||
		recorded.access != DSERVER_READONLY_FILESYSTEM_ACCESS_READ ||
		(recorded.flags & ~DSERVER_READONLY_FILESYSTEM_FLAG_APPEND))
		return -LINUX_EBADMSG;
	*description = recorded;
	return 0;
}

int darling_readonly_regular_stat(const struct darling_readonly_operand* operand,
	struct darling_recorded_regular_stat* output)
{
	int result = managed_operand(operand);
	if (result < 0)
		return result;
	if (!output)
		return -LINUX_EFAULT;
	result = probe_capabilities(DSERVER_READONLY_FILESYSTEM_CAP_REGULAR_STAT);
	if (result < 0)
		return result;
	struct darling_recorded_regular_stat values = {0};
	result = dserver_rpc_readonly_filesystem_regular_stat(operand->fd,
		&values.present, &values.device, &values.inode,
		&values.links, &values.size, &values.blocks512,
		&values.block_size, &values.uid, &values.gid,
		&values.permissions, &values.flags, &values.generation,
		&values.access.seconds, &values.access.nanoseconds, &values.modification.seconds,
		&values.modification.nanoseconds, &values.change.seconds, &values.change.nanoseconds,
		&values.birth.seconds, &values.birth.nanoseconds);
	if (result < 0)
		return result;
	if (result != 0 || !darling_recorded_regular_stat_valid_transport(&values))
		return -LINUX_EBADMSG;
	*output = values;
	return 0;
}

int darling_readonly_regular_path_stat_guest(const char* path, size_t native_page_size,
	struct darling_recorded_regular_stat* output)
{
	if (!output)
		return -LINUX_EFAULT;
	char captured[DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY];
	long length = darling_copyinstr(captured, path, sizeof(captured), native_page_size);
	if (length < 0)
		return (int)length;
	if (!length)
		return -LINUX_ENOENT;
	if (captured[0] != '/')
		return -LINUX_EINVAL;
	int result = probe_capabilities(DSERVER_READONLY_FILESYSTEM_CAP_REGULAR_PATH_STAT);
	if (result < 0)
		return result;
	struct darling_recorded_regular_stat values = {0};
	result = dserver_rpc_readonly_filesystem_regular_path_stat((uint32_t)length,
		(const uint8_t*)captured,
		&values.present, &values.device, &values.inode,
		&values.links, &values.size, &values.blocks512,
		&values.block_size, &values.uid, &values.gid,
		&values.permissions, &values.flags, &values.generation,
		&values.access.seconds, &values.access.nanoseconds, &values.modification.seconds,
		&values.modification.nanoseconds, &values.change.seconds, &values.change.nanoseconds,
		&values.birth.seconds, &values.birth.nanoseconds);
	if (result < 0)
		return result;
	if (result != 0 || !darling_recorded_regular_stat_valid_transport(&values))
		return -LINUX_EBADMSG;
	*output = values;
	return 0;
}

static int node_stat(int descriptor, const char* path, size_t length, uint32_t final_symlink,
	int with_path, struct darling_recorded_path_stat* output)
{
	if (!output)
		return -LINUX_EFAULT;
	if (descriptor < 0)
		return -LINUX_EBADF;
	if (with_path) {
		int error = node_path_arguments(path, length);
		if (error)
			return error;
		if (final_symlink != DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW &&
			final_symlink != DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN)
			return -LINUX_EINVAL;
	}
	int result = probe_required_capabilities(DSERVER_READONLY_FILESYSTEM_CAP_DIRECTORY_DESCRIPTORS);
	if (result)
		return result;
	struct darling_recorded_path_stat selected = {0};
	struct darling_recorded_regular_stat* v = &selected.fields;
	if (with_path)
		result = dserver_rpc_readonly_filesystem_stat_at(descriptor, (uint32_t)length,
			(const uint8_t*)path, final_symlink, &selected.kind,
			&v->present, &v->device, &v->inode, &v->links, &v->size, &v->blocks512,
			&v->block_size, &v->uid, &v->gid, &v->permissions, &v->flags, &v->generation,
			&v->access.seconds, &v->access.nanoseconds, &v->modification.seconds,
			&v->modification.nanoseconds, &v->change.seconds, &v->change.nanoseconds,
			&v->birth.seconds, &v->birth.nanoseconds);
	else
		result = dserver_rpc_readonly_filesystem_descriptor_stat(descriptor, &selected.kind,
			&v->present, &v->device, &v->inode, &v->links, &v->size, &v->blocks512,
			&v->block_size, &v->uid, &v->gid, &v->permissions, &v->flags, &v->generation,
			&v->access.seconds, &v->access.nanoseconds, &v->modification.seconds,
			&v->modification.nanoseconds, &v->change.seconds, &v->change.nanoseconds,
			&v->birth.seconds, &v->birth.nanoseconds);
	if (result < 0)
		return result;
	if (result || !darling_recorded_path_stat_valid_transport(&selected) ||
		(!with_path && selected.kind != DSERVER_READONLY_FILESYSTEM_KIND_REGULAR &&
		 selected.kind != DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY))
		return -LINUX_EBADMSG;
	*output = selected;
	return 0;
}

int darling_readonly_node_stat(const struct darling_readonly_operand* operand,
	struct darling_recorded_path_stat* output)
{
	int result = managed_operand(operand);
	return result ? result : node_stat(operand->fd, NULL, 0, 0, 0, output);
}

int darling_readonly_stat_at(int directory, const char* path, size_t length,
	uint32_t final_symlink, struct darling_recorded_path_stat* output)
{
	return node_stat(directory, path, length, final_symlink, 1, output);
}

int darling_readonly_descriptor_cwd(int descriptor, uint32_t operation)
{
	if (descriptor < 0)
		return -LINUX_EBADF;
	if (operation != DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR &&
		operation != DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CHDIR)
		return -LINUX_EINVAL;
	int result = probe_required_capabilities(DSERVER_READONLY_FILESYSTEM_CAP_DIRECTORY_DESCRIPTORS);
	if (result)
		return result;
	result = dserver_rpc_readonly_filesystem_descriptor_cwd(descriptor, operation);
	return result <= 0 ? result : -LINUX_EBADMSG;
}

int darling_readonly_descriptor_path_guest(const struct darling_readonly_operand* operand, char* output)
{
	int result = managed_operand(operand);
	if (!result)
		result = probe_required_capabilities(DSERVER_READONLY_FILESYSTEM_CAP_DIRECTORY_DESCRIPTORS);
	if (result)
		return result;
	uint8_t path[DSERVER_READONLY_FILESYSTEM_DESCRIPTOR_PATH_CAPACITY] = {0};
	uint32_t count = UINT32_MAX;
	result = dserver_rpc_readonly_filesystem_descriptor_path(operand->fd, sizeof(path), &count, path);
	if (result)
		return result < 0 ? result : -LINUX_EBADMSG;
	if (!count || count > sizeof(path) || path[0] != '/' || path[count - 1])
		return -LINUX_EBADMSG;
	for (uint32_t index = 0; index + 1 < count; ++index)
		if (!path[index])
			return -LINUX_EBADMSG;
	long copied = darling_copyout_counted(output, path, count);
	return copied < 0 ? (int)copied : copied == count ? 0 : -LINUX_EFAULT;
}

static int node_status_flags(const struct darling_readonly_operand* operand, uint32_t operation,
	uint32_t requested, int* flags)
{
	int result = managed_operand(operand);
	if (!result)
		result = probe_required_capabilities(DSERVER_READONLY_FILESYSTEM_CAP_DIRECTORY_DESCRIPTORS);
	if (result)
		return result;
	uint32_t kind = UINT32_MAX, access = UINT32_MAX, selected = UINT32_MAX;
	result = dserver_rpc_readonly_filesystem_descriptor_flags(operand->fd, operation, requested,
		&kind, &access, &selected);
	if (result)
		return result < 0 ? result : -LINUX_EBADMSG;
	if ((kind != DSERVER_READONLY_FILESYSTEM_KIND_REGULAR && kind != DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY) ||
		access != DSERVER_READONLY_FILESYSTEM_ACCESS_READ ||
		(selected & ~(DSERVER_READONLY_FILESYSTEM_FLAG_APPEND | DSERVER_READONLY_FILESYSTEM_FLAG_NONBLOCK)) ||
		(operation == DSERVER_READONLY_FILESYSTEM_FLAGS_SET && selected != requested))
		return -LINUX_EBADMSG;
	if (flags)
		*flags = BSD_O_RDONLY | ((selected & DSERVER_READONLY_FILESYSTEM_FLAG_APPEND) ? BSD_O_APPEND : 0) |
			((selected & DSERVER_READONLY_FILESYSTEM_FLAG_NONBLOCK) ? BSD_O_NONBLOCK : 0);
	return 0;
}

int darling_readonly_get_node_status_flags(const struct darling_readonly_operand* operand, int* flags)
{
	if (!flags)
		return -LINUX_EFAULT;
	return node_status_flags(operand, DSERVER_READONLY_FILESYSTEM_FLAGS_GET, 0, flags);
}

int darling_readonly_set_node_status_flags(const struct darling_readonly_operand* operand, int flags)
{
	if (flags & ~(BSD_O_APPEND | BSD_O_NONBLOCK))
		return -LINUX_EOPNOTSUPP;
	uint32_t selected = ((flags & BSD_O_APPEND) ? DSERVER_READONLY_FILESYSTEM_FLAG_APPEND : 0) |
		((flags & BSD_O_NONBLOCK) ? DSERVER_READONLY_FILESYSTEM_FLAG_NONBLOCK : 0);
	return node_status_flags(operand, DSERVER_READONLY_FILESYSTEM_FLAGS_SET, selected, NULL);
}

typedef __typeof__(dserver_rpc_readonly_filesystem_path_stat) path_stat_rpc_signature;

static int selected_path_stat_guest(const char* path, size_t native_page_size,
	uint32_t final_symlink, struct darling_recorded_path_stat* output, int development,
	path_stat_rpc_signature* rpc)
{
	if (final_symlink != DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW &&
		final_symlink != DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN)
		return -LINUX_EINVAL;
	if (!output)
		return -LINUX_EFAULT;
	char captured[DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY];
	long length = darling_copyinstr(captured, path, sizeof(captured), native_page_size);
	if (length < 0)
		return (int)length;
	if (!length)
		return -LINUX_ENOENT;
	if (captured[0] != '/')
		return -LINUX_EINVAL;
	int result = development ? probe_required_capabilities(DSERVER_READONLY_FILESYSTEM_CAP_DEVELOPMENT_PATH_STAT) :
		probe_capabilities(DSERVER_READONLY_FILESYSTEM_CAP_TYPED_PATH_STAT);
	if (result < 0)
		return result;
	struct darling_recorded_path_stat selected = {0};
	struct darling_recorded_regular_stat* values = &selected.fields;
	result = rpc((uint32_t)length,
		(const uint8_t*)captured, final_symlink, &selected.kind,
		&values->present, &values->device, &values->inode,
		&values->links, &values->size, &values->blocks512,
		&values->block_size, &values->uid, &values->gid,
		&values->permissions, &values->flags, &values->generation,
		&values->access.seconds, &values->access.nanoseconds, &values->modification.seconds,
		&values->modification.nanoseconds, &values->change.seconds, &values->change.nanoseconds,
		&values->birth.seconds, &values->birth.nanoseconds);
	if (result < 0)
		return result;
	if (result != 0 || !darling_recorded_path_stat_valid_transport(&selected))
		return -LINUX_EBADMSG;
	*output = selected;
	return 0;
}

int darling_readonly_path_stat_guest(const char* path, size_t native_page_size,
	uint32_t final_symlink, struct darling_recorded_path_stat* output)
{
	return selected_path_stat_guest(path, native_page_size, final_symlink, output, 0,
		dserver_rpc_readonly_filesystem_path_stat);
}

int darling_development_path_stat_guest(const char* path, size_t native_page_size,
	uint32_t final_symlink, struct darling_recorded_path_stat* output)
{
	return selected_path_stat_guest(path, native_page_size, final_symlink, output, 1,
		dserver_rpc_development_filesystem_path_stat);
}

static int path_stat_dispatch(const char* path, size_t length,
	uint32_t final_symlink, uint32_t* route, struct darling_recorded_path_stat* output,
	int with_cwd)
{
	if (!path || !route || !output)
		return -LINUX_EFAULT;
	if (!length)
		return -LINUX_ENOENT;
	if (length >= DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY)
		return -LINUX_ENAMETOOLONG;
	if (final_symlink != DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW &&
		final_symlink != DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN)
		return -LINUX_EINVAL;
	int result = probe_required_capabilities(with_cwd ? DSERVER_READONLY_FILESYSTEM_CAP_CWD :
		DSERVER_READONLY_FILESYSTEM_CAP_PATH_STAT_DISPATCH);
	if (result)
		return result;
	uint32_t selected_route = UINT32_MAX;
	struct darling_recorded_path_stat selected = {0};
	struct darling_recorded_regular_stat* v = &selected.fields;
	result = (with_cwd ? dserver_rpc_readonly_filesystem_path_stat_cwd :
		dserver_rpc_readonly_filesystem_path_stat_dispatch)((uint32_t)length,
		(const uint8_t*)path, final_symlink, &selected_route, &selected.kind,
		&v->present, &v->device, &v->inode, &v->links, &v->size, &v->blocks512,
		&v->block_size, &v->uid, &v->gid, &v->permissions, &v->flags, &v->generation,
		&v->access.seconds, &v->access.nanoseconds, &v->modification.seconds,
		&v->modification.nanoseconds, &v->change.seconds, &v->change.nanoseconds,
		&v->birth.seconds, &v->birth.nanoseconds);
	if (result < 0)
		return result;
	if (result != 0)
		return -LINUX_EBADMSG;
	if (selected_route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED) {
		if (!darling_recorded_path_stat_valid_transport(&selected))
			return -LINUX_EBADMSG;
	} else if (selected_route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE) {
		/* Native carries no metadata. Do not accept a mixed route/tuple. */
		if (selected.kind | v->present | v->device | v->inode | v->links | v->size |
			v->blocks512 | v->block_size | v->uid | v->gid | v->permissions | v->flags |
			v->generation | v->access.seconds | v->access.nanoseconds | v->modification.seconds |
			v->modification.nanoseconds | v->change.seconds | v->change.nanoseconds |
			v->birth.seconds | v->birth.nanoseconds)
			return -LINUX_EBADMSG;
	} else {
		return -LINUX_EBADMSG;
	}
	*route = selected_route;
	*output = selected;
	return 0;
}

int darling_readonly_path_stat_dispatch(const char* path, size_t length,
	uint32_t final_symlink, uint32_t* route, struct darling_recorded_path_stat* output)
{
	return path_stat_dispatch(path, length, final_symlink, route, output, 0);
}

int darling_readonly_path_stat_cwd(const char* path, size_t length,
	uint32_t final_symlink, uint32_t* route, struct darling_recorded_path_stat* output)
{
	return path_stat_dispatch(path, length, final_symlink, route, output, 1);
}

static int query_cwd(uint32_t operation, const char* path, size_t length,
	uint32_t* route, uint32_t* features)
{
	if (!route)
		return -LINUX_EFAULT;
	if (operation == DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR ||
		operation == DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CHDIR) {
		if (!path)
			return -LINUX_EFAULT;
		if (!length)
			return -LINUX_ENOENT;
		if (length >= DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY)
			return -LINUX_ENAMETOOLONG;
	} else if (operation == DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CLEAR ||
		operation == DSERVER_READONLY_FILESYSTEM_CWD_NATIVE_ONLY ||
		operation == DSERVER_READONLY_FILESYSTEM_CWD_ROUTE_QUERY) {
		if (path || length)
			return -LINUX_EINVAL;
	} else {
		return -LINUX_EINVAL;
	}
	int result = probe_features(operation == DSERVER_READONLY_FILESYSTEM_CWD_ROUTE_QUERY ?
		DSERVER_READONLY_FILESYSTEM_CAP_OPEN_DISPATCH : DSERVER_READONLY_FILESYSTEM_CAP_CWD, features);
	if (result)
		return result;
	uint32_t selected = UINT32_MAX;
	result = dserver_rpc_readonly_filesystem_cwd(operation, (uint32_t)length,
		(const uint8_t*)path, &selected);
	if (result < 0)
		return result;
	if (result != 0 || (selected != DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE &&
		selected != DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED))
		return -LINUX_EBADMSG;
	if (operation == DSERVER_READONLY_FILESYSTEM_CWD_NATIVE_ONLY &&
		selected != DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE)
		return -LINUX_EOPNOTSUPP;
	*route = selected;
	return 0;
}

int darling_readonly_native_path(void)
{
	uint32_t route = UINT32_MAX;
	return darling_readonly_cwd(DSERVER_READONLY_FILESYSTEM_CWD_NATIVE_ONLY, NULL, 0, &route);
}

int darling_readonly_cwd(uint32_t operation, const char* path, size_t length, uint32_t* route)
{
	return query_cwd(operation, path, length, route, NULL);
}

#if defined(DARLING_SUPERVISED_FORK) && !defined(VARIANT_DYLD)
int darling_supervised_fork_route(uint32_t* route, bool* terminal)
{
	uint32_t features = 0;
	int error = query_cwd(DSERVER_READONLY_FILESYSTEM_CWD_ROUTE_QUERY, NULL, 0, route, &features);
	if (error) return error;
	*terminal = false;
	if (*route != DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED) return 0;
	const uint32_t assigned = DSERVER_READONLY_FILESYSTEM_CAP_ASSIGNED_TTY;
	const uint32_t prepare = DSERVER_READONLY_FILESYSTEM_CAP_TERMINAL_PREPARE;
	const uint32_t required = assigned | prepare | DSERVER_READONLY_FILESYSTEM_CAP_SESSION_PTY;
	if (!(features & (assigned | prepare))) return 0;
	if ((features & required) != required) return -LINUX_EOPNOTSUPP;
	*terminal = true;
	return 0;
}

/* Validate the local layout without another RPC during fork preparation.
 * Slot numbers alone never authorize a descriptor transfer. */
int darling_validate_fork_terminals(const uint32_t slots[3], int reservation)
{
	struct linux_stat state[3];
	if (reservation < 3) return -LINUX_EBADMSG;
	for (unsigned i = 0; i < 3; i++) {
		if (slots[i] < 3 || slots[i] > INT_MAX || slots[i] == (uint32_t)reservation)
			return -LINUX_EBADMSG;
		for (unsigned j = 0; j < i; j++)
			if (slots[i] == slots[j]) return -LINUX_EBADMSG;
		int fd = (int)slots[i];
		int error = native_status(fd, &state[i]);
		if (error) return error;
		if ((state[i].st_mode & 0170000) != 0020000 || state[i].st_dev != state[0].st_dev ||
				!state[i].st_nlink || native_fcntl(fd, LINUX_F_GETFD, 0) != FD_CLOEXEC)
			return -LINUX_EBADF;
		long flags = native_fcntl(fd, LINUX_F_GETFL, 0);
		if (flags < 0) return (int)flags;
		if ((flags & (LINUX_O_PATH | 3)) != LINUX_O_RDWR) return -LINUX_EBADF;
	}
	unsigned number;
	if (state[0].st_rdev == state[2].st_rdev ||
			state[1].st_rdev != dev_bsd_to_linux((5u << 24) | 2u) ||
			__real_ioctl((int)slots[1], LINUX_TIOCGPTN, &number) ||
			(dev_linux_to_bsd(state[2].st_rdev) & 0xffffff) != number)
		return -LINUX_EBADF;
	return 0;
}

/* Linux F_DUPFD_QUERY compares open descriptions, including aliases of
 * the same pipe. This qualification profile requires kernel support. */
static int fork_alias(int owner, int slot)
{
	const int query = 1027; /* F_LINUX_SPECIFIC_BASE + 3 */
	long result = native_fcntl(owner, query, slot);
	if (result < 0) return (int)result;
	return result == 1 ? 0 : -LINUX_ESTALE;
}

static int fork_replace(int source, int target)
{
	long installed = LINUX_SYSCALL(__NR_dup3, source, target, LINUX_O_CLOEXEC);
	if (installed < 0) return (int)installed;
	if (installed != target || native_fcntl(target, LINUX_F_GETFD, 0) != FD_CLOEXEC)
		return -LINUX_EBADF;
	return fork_alias(source, target);
}

int darling_park_fork_terminals(const uint32_t slots[3], int reservation, int* anchor)
{
	if (!anchor || *anchor != -1) return -LINUX_EINVAL;
	int error = darling_validate_fork_terminals(slots, reservation);
	if (error) return error;

	/* Reserve each number with an EOF-only description. No writable pipe
	 * or extra terminal reference may survive into the child. */
	int ends[2];
	long status = LINUX_SYSCALL(__NR_pipe2, ends, LINUX_O_CLOEXEC | LINUX_O_NONBLOCK);
	if (status < 0) return (int)status;
	status = LINUX_SYSCALL(__NR_close, ends[1]);
	if (status < 0 || ends[0] < 3 || ends[1] < 3) {
		native_close(ends[0]);
		return status < 0 ? (int)status : -LINUX_EBADF;
	}
	error = fork_alias(ends[0], ends[0]);
	if (error) {
		native_close(ends[0]);
		return error;
	}
	*anchor = ends[0];
	for (unsigned i = 0; i < 3; ++i) {
		error = fork_replace(*anchor, (int)slots[i]);
		if (error) return error;
	}
	return 0;
}

/* The registered-child RPC supplies one independently verified follower.
 * A partial replacement makes the whole task unusable. The caller retires. */
int darling_install_command_terminal(const uint32_t slots[3], int received)
{
    if (!slots || received < 3) return -LINUX_EINVAL;
    struct linux_stat original, terminal;
    for (unsigned i = 0; i < 3; ++i) {
        if (slots[i] < 3 || slots[i] > INT_MAX || slots[i] == (uint32_t)received)
            return -LINUX_EBADF;
        for (unsigned j = 0; j < i; ++j)
            if (slots[j] == slots[i]) return -LINUX_EBADF;
        if (native_fcntl((int)slots[i],LINUX_F_GETFD,0) != FD_CLOEXEC ||
                native_fcntl((int)slots[i],LINUX_F_GETFL,0) != (LINUX_O_RDONLY|LINUX_O_NONBLOCK))
            return -LINUX_ESTALE;
        if (fork_alias((int)slots[0],(int)slots[i])) return -LINUX_ESTALE;
    }
    int error = native_status((int)slots[0], &original);
    if (error) return error;
    if ((original.st_mode & 0170000) != 0010000) return -LINUX_ESTALE;
    char byte;
    if (LINUX_SYSCALL(__NR_read,slots[0],&byte,1) != 0) return -LINUX_ESTALE;
    error = native_status(received, &terminal);
    if (error) return error;
    long flags = native_fcntl(received,LINUX_F_GETFL,0);
    if (flags < 0) return (int)flags;
    if ((terminal.st_mode & 0170000) != 0020000 || !terminal.st_nlink ||
            terminal.st_rdev == dev_bsd_to_linux((5u << 24) | 2u) ||
            (flags & (LINUX_O_PATH|3)) != LINUX_O_RDWR ||
            native_fcntl(received,LINUX_F_GETFD,0) != FD_CLOEXEC)
        return -LINUX_EBADF;
    error = fork_replace(received,(int)slots[2]);
    if (error) return error;
    if (fork_alias((int)slots[0],(int)slots[1])) return -LINUX_ESTALE;
    return 0;
}

int darling_restore_fork_terminals(const uint32_t slots[3], int anchor, const int received[3])
{
	if (anchor < 3 || native_fcntl(anchor, LINUX_F_GETFD, 0) != FD_CLOEXEC) return -LINUX_EBADF;
	uint32_t sources[3];
	for (unsigned i = 0; i < 3; ++i) {
		if (slots[i] < 3 || slots[i] > INT_MAX || (int)slots[i] == anchor) return -LINUX_EBADMSG;
		for (unsigned j = 0; j < i; ++j)
			if (slots[i] == slots[j]) return -LINUX_EBADMSG;
		for (unsigned j = 0; j < 3; ++j)
			if ((int)slots[i] == received[j]) return -LINUX_EBADMSG;
		sources[i] = (uint32_t)received[i];
		if (native_fcntl((int)slots[i], LINUX_F_GETFD, 0) != FD_CLOEXEC) return -LINUX_EBADF;
		int error = fork_alias(anchor, (int)slots[i]);
		if (error) return error;
	}
	int error = darling_validate_fork_terminals(sources, anchor);
	if (error) return error;
	for (unsigned i = 0; i < 3; ++i) {
		error = fork_replace(received[i], (int)slots[i]);
		if (error) return error;
	}
	return 0;
}

#if !defined(LINUX_ABI_GUEST_BIG_ENDIAN) && !defined(__NR_socketcall)
static int fork_receiver_cookie(int fd, uint64_t* value)
{
    enum { linux_so_cookie = 57 };
    unsigned length = sizeof(*value);
    long status = LINUX_SYSCALL(__NR_getsockopt, fd, LINUX_SOL_SOCKET, linux_so_cookie, value, &length);
    if (status < 0) return (int)status;
    return length == sizeof(*value) && *value ? 0 : -LINUX_EPROTO;
}
#endif

/* Called with signals deferred after the native fork. Any failure retires
 * the entire task, including all partially installed ancillary rights. */
int darling_finish_fork_terminals(const uint32_t slots[3], int anchor, uint64_t operation, bool close_anchor_only)
{
    for (unsigned i = 0; i < 3; ++i) {
        if (anchor < 3 || slots[i] < 3 || slots[i] > INT_MAX || slots[i] == (uint32_t)anchor ||
                fork_alias(anchor, (int)slots[i])) return -LINUX_ESTALE;
    }
    if (close_anchor_only) {
        /* Both tables retain the three reservations until their own next step. */
        return (int)LINUX_SYSCALL(__NR_close, anchor);
    }

#if defined(LINUX_ABI_GUEST_BIG_ENDIAN) || defined(__NR_socketcall)
    return -LINUX_EOPNOTSUPP;
#else
    enum { seqpacket = 5, rights = 1, credentials = 2 };
    int ends[2], enable = 1;
    long result = LINUX_SYSCALL(__NR_socketpair, LINUX_PF_LOCAL, seqpacket | LINUX_O_CLOEXEC, 0, ends);
    if (result < 0) return (int)result;
    if (ends[0] < 3 || ends[1] < 3) return -LINUX_EBADF;
    result = LINUX_SYSCALL(__NR_setsockopt, ends[0], LINUX_SOL_SOCKET, LINUX_SO_PASSCRED,
        &enable, sizeof(enable));
    if (result < 0) return (int)result;
    /* The supervisor verifies the sender PID before acknowledging the
     * queued packet. Its outer PID is not a guest namespace identifier. */
    struct sender_identity { int32_t pid; uint32_t uid, gid; } actual = {0};
    uint32_t uid = 0, gid = 0;
    uint64_t original = 0, receipt = 0, current = 0;
    int error = fork_receiver_cookie(ends[0], &original);
    if (error) return error;
    error = dserver_rpc_fork_terminal_receiver(operation, ends[1], ends[0], &receipt, &uid, &gid);
    if (error) return error;
    error = fork_receiver_cookie(ends[0], &current);
    if (error) return error;
    if (receipt != original || current != original) return -LINUX_ESTALE;
    if (LINUX_SYSCALL(__NR_close, ends[1])) return -LINUX_EPROTO;

    /* The delivery receipt precedes this read. Never wait for another packet. */
    uint64_t delivered = 0;
    int incoming[3] = {-1, -1, -1};
    struct iovec data = { &delivered, sizeof(delivered) };
    union {
        struct linux_cmsghdr align;
        unsigned char bytes[LINUX_CMSG_SPACE(sizeof(actual)) + LINUX_CMSG_SPACE(sizeof(incoming))];
    } control;
    struct linux_msghdr packet = { .msg_iov = &data, .msg_iovlen = 1,
        .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes) };
    result = LINUX_SYSCALL(__NR_recvmsg, ends[0], &packet, LINUX_MSG_DONTWAIT | LINUX_MSG_CMSG_CLOEXEC);
    if (result != sizeof(delivered) || delivered != operation ||
        (packet.msg_flags & (LINUX_MSG_TRUNC | LINUX_MSG_CTRUNC)) ||
        packet.msg_controllen != sizeof(control.bytes)) return -LINUX_EBADMSG;
    unsigned seen = 0;
    for (size_t offset = 0; offset < sizeof(control.bytes);) {
        const struct linux_cmsghdr* record = (const void*)(control.bytes + offset);
        if (record->cmsg_level != LINUX_SOL_SOCKET) return -LINUX_EBADMSG;
        if (record->cmsg_type == credentials && record->cmsg_len == LINUX_CMSG_LEN(sizeof(actual))) {
            memcpy(&actual, record->cmsg_data, sizeof(actual));
            seen |= 1;
            offset += LINUX_CMSG_SPACE(sizeof(actual));
        } else if (record->cmsg_type == rights && record->cmsg_len == LINUX_CMSG_LEN(sizeof(incoming))) {
            memcpy(incoming, record->cmsg_data, sizeof(incoming));
            seen |= 2;
            offset += LINUX_CMSG_SPACE(sizeof(incoming));
        } else return -LINUX_EBADMSG;
    }
    if (seen != 3 || actual.uid != uid || actual.gid != gid)
        return -LINUX_EPERM;
    /* The supervisor shut down the writer before confirming delivery.
     * Reject additional records, including empty packets with credentials. */
    packet.msg_controllen = 0;
    packet.msg_control = NULL;
    packet.msg_flags = 0;
    result = LINUX_SYSCALL(__NR_recvmsg, ends[0], &packet, LINUX_MSG_DONTWAIT | LINUX_MSG_CMSG_CLOEXEC);
    if (result || (packet.msg_flags & (LINUX_MSG_TRUNC | LINUX_MSG_CTRUNC))) return -LINUX_EBADMSG;
    if (LINUX_SYSCALL(__NR_close, ends[0])) return -LINUX_EBADF;
    error = darling_restore_fork_terminals(slots, anchor, incoming);
    if (error) return error;
    for (unsigned i = 0; i < 3; i++)
        if (LINUX_SYSCALL(__NR_close, incoming[i])) return -LINUX_EBADF;
    return (int)LINUX_SYSCALL(__NR_close, anchor);
#endif
}

#endif

int darling_readonly_file_route(uint32_t* route)
{
	return darling_readonly_cwd(DSERVER_READONLY_FILESYSTEM_CWD_ROUTE_QUERY, NULL, 0, route);
}

#if defined(DARLING_SUPERVISED_FORK) && !defined(VARIANT_DYLD)
int darling_session_accounting_open(bool writable, struct darling_readonly_operand* operand)
{
	int error = probe_required_capabilities(DSERVER_READONLY_FILESYSTEM_CAP_SESSION_ACCOUNTING);
	if (error) return error;
	int fd = -1;
	error = dserver_rpc_session_accounting_open(writable, &fd);
	if (error || fd < 0) {
		if (fd >= 0) native_close(fd);
		return error < 0 ? error : -LINUX_EBADMSG;
	}
	operand->fd = fd;
	operand->route = DSERVER_READONLY_FILESYSTEM_ROUTE_SESSION_ACCOUNTING;
	return 0;
}

bool darling_session_pty_number(const char* captured, uint32_t* number)
{
	const char* prefix = "/dev/pt";
	while (*prefix)
		if (*captured++ != *prefix++) return false;
	if (captured[0] == 'm' && captured[1] == 'x' && !captured[2]) {
		*number = DSERVER_SESSION_PTY_MASTER;
		return true;
	}
	if (*captured++ != 's' || *captured++ != '/') return false;
	size_t length = 0;
	while (captured[length]) ++length;
	return decimal_index(captured, length, DSERVER_SESSION_PTY_ASSIGNED - 1u, number);
}

int darling_session_pty_open(uint32_t number, bool metadata_only, struct darling_readonly_operand* operand)
{
	int error = probe_required_capabilities(DSERVER_READONLY_FILESYSTEM_CAP_SESSION_PTY);
	if (error) return error;
	int fd = -1;
	error = dserver_rpc_session_pty_open(number, metadata_only, &fd);
	if (error || fd < 0) {
		if (fd >= 0) native_close(fd);
		return error < 0 ? error : -LINUX_EBADMSG;
	}
	operand->fd = fd;
	operand->route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
	return 0;
}

#endif

int darling_readonly_create_pipe(int ends[2], uint32_t* route)
{
	if (!ends || !route)
		return -LINUX_EFAULT;
	uint32_t selected;
	int error = darling_readonly_file_route(&selected);
	if (error)
		return error;
	if (selected == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE) {
		*route = selected;
		return 0;
	}
	error = probe_required_capabilities(DSERVER_READONLY_FILESYSTEM_CAP_NATIVE_PIPE_CREATE |
		DSERVER_READONLY_FILESYSTEM_CAP_OWNED_PIPE_DISPATCH);
	if (error)
		return error;

	/* The RPC validates the complete pair and receives it atomically
	 * CLOEXEC. Darwin pipe() returns two inheritable descriptors. */
	int reader = -1, writer = -1;
	error = dserver_rpc_native_pipe_create(&reader, &writer);
	if (error || reader < 0 || writer < 0 || reader == writer)
		error = error < 0 ? error : -LINUX_EBADMSG;
	else {
		error = (int)native_fcntl(reader, LINUX_F_SETFD, 0);
		if (!error)
			error = (int)native_fcntl(writer, LINUX_F_SETFD, 0);
	}
	if (error) {
		if (reader >= 0) native_close(reader);
		if (writer >= 0 && reader != writer) native_close(writer);
		return error < 0 ? error : -LINUX_EBADMSG;
	}
	ends[0] = reader;
	ends[1] = writer;
	*route = selected;
	return 0;
}

int darling_readonly_get_status_flags(const struct darling_readonly_operand* operand,
	int* flags)
{
	if (!flags)
		return -LINUX_EFAULT;
	struct darling_readonly_description description;
	int result = darling_readonly_describe(operand, &description);
	if (result < 0)
		return result;
	*flags = BSD_O_RDONLY | ((description.flags & DSERVER_READONLY_FILESYSTEM_FLAG_APPEND) ?
		BSD_O_APPEND : 0);
	return 0;
}

int darling_readonly_set_status_flags(const struct darling_readonly_operand* operand,
	int flags)
{
	int result = managed_operand(operand);
	if (result < 0)
		return result;
	if (flags & ~BSD_O_APPEND)
		return -LINUX_EOPNOTSUPP;
	uint32_t recorded = (flags & BSD_O_APPEND) ? DSERVER_READONLY_FILESYSTEM_FLAG_APPEND : 0;
	result = dserver_rpc_readonly_filesystem_set_flags(operand->fd, recorded);
	return result <= 0 ? result : -LINUX_EBADMSG;
}
