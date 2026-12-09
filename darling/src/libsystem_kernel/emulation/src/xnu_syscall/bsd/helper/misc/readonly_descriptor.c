#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_descriptor.h>
#include <sys/uio.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/common/user_memory.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/conversion/fcntl/fcntl.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darlingserver/rpc.h>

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

static int probe_required_capabilities(uint32_t required)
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
	return 0;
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

int darling_readonly_path_stat_guest(const char* path, size_t native_page_size,
	uint32_t final_symlink, struct darling_recorded_path_stat* output)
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
	int result = probe_capabilities(DSERVER_READONLY_FILESYSTEM_CAP_TYPED_PATH_STAT);
	if (result < 0)
		return result;
	struct darling_recorded_path_stat selected = {0};
	struct darling_recorded_regular_stat* values = &selected.fields;
	result = dserver_rpc_readonly_filesystem_path_stat((uint32_t)length,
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

int darling_readonly_cwd(uint32_t operation, const char* path, size_t length,
	uint32_t* route)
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
	int result = probe_required_capabilities(operation == DSERVER_READONLY_FILESYSTEM_CWD_ROUTE_QUERY ?
		DSERVER_READONLY_FILESYSTEM_CAP_OPEN_DISPATCH : DSERVER_READONLY_FILESYSTEM_CAP_CWD);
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

int darling_readonly_file_route(uint32_t* route)
{
	return darling_readonly_cwd(DSERVER_READONLY_FILESYSTEM_CWD_ROUTE_QUERY, NULL, 0, route);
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
