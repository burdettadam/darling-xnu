/* Test-only fixed-path probe, built solely by DARLING_TEST_READONLY_STAT_PROBE.
 * The authenticated lease, metadata and counted copyout are the existing
 * production implementations, joined through the dormant fstat dispatcher.
 * No public syscall or privilege change. */
#if !defined(__aarch64__) && !defined(__arm64__)
#define _DARWIN_NO_64_BIT_INODE
#endif
#include <sys/stat.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/common/user_memory.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/fstat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/stat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/lstat.h>
#include <darlingserver/rpc.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_descriptor.h>
#include <darling/emulation/xnu_syscall/bsd/helper/stat/readonly_guest_stat.h>
#if defined(DARLING_TEST_PATH_STAT_DISPATCH) && !defined(DARLING_TEST_CWD_DISPATCH)
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/open.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>
#endif
#if defined(DARLING_TEST_CWD_DISPATCH) && !defined(VARIANT_DYLD)
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/chdir.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fchdir.h>
#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/pthread_chdir.h>
#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/pthread_fchdir.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/open.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/fcntl.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/fstatat.h>
#endif

#define SAME_TIME(field) (legacy.st_##field##timespec.tv_sec == wide.st_##field##timespec.tv_sec && \
	legacy.st_##field##timespec.tv_nsec == wide.st_##field##timespec.tv_nsec)

VISIBLE
int __darling_test_readonly_stat(void* output)
{
	static const char path[] = "/private/config";
	struct darling_readonly_operand operand = DARLING_READONLY_OPERAND_INITIALIZER;
	struct darling_readonly_operand alias = DARLING_READONLY_OPERAND_INITIALIZER;
	struct darling_readonly_metadata metadata;
	struct stat legacy;
	darling_stat64_t wide;
	int result = darling_readonly_open_absolute_policy(path, sizeof(path) - 1,
		DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW, &operand, &metadata);
	if (result)
		goto cleanup;

	/* Exercise the real retained-descriptor classifier, not a fabricated
	 * operand or an independent reopen of the path. */
	result = darling_readonly_acquire(operand.fd, &alias);
	if (result)
		goto cleanup;
	if (alias.fd == operand.fd || alias.route != DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED) {
		result = -LINUX_EIO;
		goto cleanup;
	}
	/* An invalid caller descriptor must fail capture before delivery. */
	if (darling_readonly_fstat_dispatch(-1, &legacy, 0) != -LINUX_EBADF ||
		darling_readonly_fstat64_dispatch(-1, &wide, 0) != -LINUX_EBADF) {
		result = -LINUX_EIO;
		goto cleanup;
	}

	/* No native callback is supplied: this selected managed fixture must
	 * classify and deliver through the dispatcher, never native fallback. */
	result = darling_readonly_fstat_dispatch(operand.fd, &legacy, 0);
	if (result)
		goto cleanup;

	/* Closing the first alias must not retire the open description. */
	darling_readonly_release(&operand);
	result = darling_readonly_fstat64_dispatch(alias.fd, &wide, 0);
	if (result)
		goto cleanup;
	if (legacy.st_dev != wide.st_dev || legacy.st_ino != wide.st_ino ||
		legacy.st_mode != wide.st_mode || legacy.st_nlink != wide.st_nlink ||
		legacy.st_uid != wide.st_uid || legacy.st_gid != wide.st_gid ||
		legacy.st_rdev != wide.st_rdev || legacy.st_size != wide.st_size ||
		legacy.st_blocks != wide.st_blocks || legacy.st_blksize != wide.st_blksize ||
		legacy.st_flags != wide.st_flags || legacy.st_gen != wide.st_gen ||
		!SAME_TIME(a) || !SAME_TIME(m) || !SAME_TIME(c)) {
		result = -LINUX_EIO;
		goto cleanup;
	}

	/* Keep the actual guest output, including inaccessible and partial
	 * guard-page destinations, on the same production delivery path. */
	result = darling_readonly_fstat64_dispatch(alias.fd, (darling_stat64_t*)output, 0);
cleanup:
	darling_readonly_release(&alias);
	darling_readonly_release(&operand);
	return result ? errno_linux_to_bsd(result) : 0;
}

#undef SAME_TIME

/* Test-only native callbacks for the selected, authenticated ordinary pipe.
 * Reuse the current native stat converters with trusted zeroed storage, then
 * counted guest copyout. The existing sys_fstat helpers return Darwin errno;
 * this test treats any native observation failure as EIO, not a generic
 * Linux-to-Darwin error roundtrip. No public callback or BPF support claimed. */
static int native_pipe_stat(int fd, struct stat* output)
{
	struct stat candidate;
	__builtin_memset(&candidate, 0, sizeof(candidate));
	if (sys_fstat(fd, &candidate) || !S_ISFIFO(candidate.st_mode))
		return -LINUX_EIO;
	long count = darling_copyout_counted(output, &candidate, sizeof(candidate));
	return count < 0 ? (int)count : ((size_t)count == sizeof(candidate) ? 0 : -LINUX_EFAULT);
}

static int native_pipe_stat64(int fd, darling_stat64_t* output)
{
	darling_stat64_t candidate;
	__builtin_memset(&candidate, 0, sizeof(candidate));
	if (sys_fstat64(fd, &candidate) || !S_ISFIFO(candidate.st_mode))
		return -LINUX_EIO;
	long count = darling_copyout_counted(output, &candidate, sizeof(candidate));
	return count < 0 ? (int)count : ((size_t)count == sizeof(candidate) ? 0 : -LINUX_EFAULT);
}

static void close_test_fd(int* fd)
{
	if (*fd >= 0)
		LINUX_SYSCALL(__NR_close, *fd);
	*fd = -1;
}

VISIBLE
int __darling_test_native_fstat(void)
{
	int owned[2] = { -1, -1 }, unowned[2] = { -1, -1 };
	struct darling_readonly_operand alias = DARLING_READONLY_OPERAND_INITIALIZER;
	struct stat legacy;
	darling_stat64_t wide, writer, untouched;
	int result = darling_readonly_probe();
	if (result)
		goto cleanup;
	result = dserver_rpc_native_pipe_create(&owned[0], &owned[1]);
	if (result)
		goto cleanup;
	if (owned[0] < 0 || owned[1] < 0 || owned[0] == owned[1]) {
		result = -LINUX_EIO;
		goto cleanup;
	}
	result = darling_readonly_acquire(owned[0], &alias);
	if (result)
		goto cleanup;
	if (alias.fd == owned[0] || alias.route != DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE) {
		result = -LINUX_EIO;
		goto cleanup;
	}
	result = darling_readonly_fstat_dispatch(owned[0], &legacy, native_pipe_stat);
	if (result)
		goto cleanup;
	close_test_fd(&owned[0]);
	result = darling_readonly_fstat64_dispatch(alias.fd, &wide, native_pipe_stat64);
	if (result)
		goto cleanup;
	result = darling_readonly_fstat64_dispatch(owned[1], &writer, native_pipe_stat64);
	if (result)
		goto cleanup;
	if (!S_ISFIFO(legacy.st_mode) || !S_ISFIFO(wide.st_mode) ||
		!S_ISFIFO(writer.st_mode) || !wide.st_ino ||
		legacy.st_ino != (__typeof__(legacy.st_ino))wide.st_ino ||
		legacy.st_dev != wide.st_dev || writer.st_dev != wide.st_dev ||
		writer.st_ino != wide.st_ino || legacy.st_mode != wide.st_mode ||
		writer.st_mode != wide.st_mode || legacy.st_uid != wide.st_uid ||
		legacy.st_gid != wide.st_gid) {
		result = -LINUX_EIO;
		goto cleanup;
	}

	/* Native routing requires an explicit callback. A callback-free native
	 * result or unregistered FIFO must leave the output untouched. */
	__builtin_memset(&untouched, 0, sizeof(untouched));
	untouched.st_ino = 123;
	untouched.st_size = 456;
	if (darling_readonly_fstat64_dispatch(alias.fd, &untouched, 0) != -LINUX_EOPNOTSUPP ||
		untouched.st_ino != 123 || untouched.st_size != 456 ||
		darling_readonly_fstat64_dispatch(alias.fd, 0, native_pipe_stat64) != -LINUX_EFAULT) {
		result = -LINUX_EIO;
		goto cleanup;
	}
	result = (int)LINUX_SYSCALL(__NR_pipe2, unowned, LINUX_O_CLOEXEC);
	if (result)
		goto cleanup;
	if (darling_readonly_fstat64_dispatch(unowned[0], &untouched, native_pipe_stat64) != -LINUX_EBADF ||
		untouched.st_ino != 123 || untouched.st_size != 456)
		result = -LINUX_EIO;

cleanup:
	darling_readonly_release(&alias);
	close_test_fd(&owned[0]);
	close_test_fd(&owned[1]);
	close_test_fd(&unowned[0]);
	close_test_fd(&unowned[1]);
	return result ? errno_linux_to_bsd(result) : 0;
}

/* Fixed owned signed fixture; no public route is enabled. Compare path
 * reporting with the exact descriptor reporting on the selected image. */
VISIBLE
int __darling_test_readonly_path_stat(size_t page, void* output)
{
	static const char path[] = "/private/config";
	struct stat legacy;
	darling_stat64_t by_path, by_fd, untouched;
	struct darling_readonly_operand operand = DARLING_READONLY_OPERAND_INITIALIZER;
	struct darling_readonly_metadata metadata;
	int result = darling_readonly_stat_path_guest(path, page, &legacy);
	if (result)
		goto cleanup;
	result = darling_readonly_stat64_path_guest(path, page, &by_path);
	if (result)
		goto cleanup;
	result = darling_readonly_open_absolute_policy(path, sizeof(path) - 1,
		DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW, &operand, &metadata);
	if (result)
		goto cleanup;
	result = darling_readonly_fstat64_dispatch(operand.fd, &by_fd, 0);
	if (result)
		goto cleanup;
	if (legacy.st_dev != by_path.st_dev || legacy.st_ino != by_path.st_ino ||
		legacy.st_uid != by_path.st_uid || legacy.st_gid != by_path.st_gid ||
		legacy.st_mode != by_path.st_mode ||
		by_fd.st_dev != by_path.st_dev || by_fd.st_ino != by_path.st_ino ||
		by_fd.st_uid != by_path.st_uid || by_fd.st_gid != by_path.st_gid ||
		by_fd.st_mode != by_path.st_mode || by_fd.st_size != by_path.st_size) {
		result = -LINUX_EIO;
		goto cleanup;
	}
	untouched = by_path;
	if (darling_readonly_stat64_path_guest("/private/missing", page, &untouched) != -LINUX_ENOENT ||
		darling_readonly_stat64_path_guest("private/config", page, &untouched) != -LINUX_EINVAL ||
		darling_readonly_stat64_path_guest(0, page, &untouched) != -LINUX_EFAULT ||
		untouched.st_ino != by_path.st_ino || untouched.st_uid != by_path.st_uid ||
		untouched.st_size != by_path.st_size) {
		result = -LINUX_EIO;
		goto cleanup;
	}
	darling_readonly_release(&operand);
	result = darling_readonly_stat64_path_guest(path, page, (darling_stat64_t*)output);
cleanup:
	darling_readonly_release(&operand);
	return result ? errno_linux_to_bsd(result) : 0;
}

VISIBLE
int __darling_test_unattached_stat(size_t page)
{
	uint32_t version = 0, capacity = 0, limit = 0, caps = 0;
	int result = dserver_rpc_readonly_filesystem_status(&version, &capacity, &limit, &caps);
	if (result || version != DSERVER_READONLY_FILESYSTEM_PROTOCOL_VERSION ||
		capacity != DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY || limit != DSERVER_READONLY_FILESYSTEM_READ_LIMIT ||
		!(caps & DSERVER_READONLY_FILESYSTEM_CAP_PATH_STAT_DISPATCH) ||
		(caps & (DSERVER_READONLY_FILESYSTEM_CAP_DEVELOPMENT_PATH_STAT | DSERVER_READONLY_FILESYSTEM_CAP_TYPED_PATH_STAT)))
		return 1;
	// An existing public pathname must not provide a fallback for private queries.
	const char* path = "/opt/ownership";
	struct stat legacy, original;
	darling_stat64_t wide, prior;
	__builtin_memset(&legacy, 0x5a, sizeof(legacy));
	__builtin_memcpy(&original, &legacy, sizeof(legacy));
	__builtin_memset(&wide, 0xa5, sizeof(wide));
	__builtin_memcpy(&prior, &wide, sizeof(wide));
	if (darling_development_typed_stat_guest(path, page, DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN,
			&legacy) != -LINUX_EOPNOTSUPP || __builtin_memcmp(&original, &legacy, sizeof(legacy)))
		return 2;
	if (darling_development_typed_stat64_guest(path, page, DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW,
			&wide) != -LINUX_EOPNOTSUPP || __builtin_memcmp(&prior, &wide, sizeof(wide)))
		return 3;
	return 0;
}

#ifdef DSERVER_TEST_ATTACHED_STAT
#if defined(DARLING_TEST_PATH_STAT_DISPATCH) && !defined(DARLING_TEST_CWD_DISPATCH)
static int check_public_writable_stat(void)
{
	static const char source[] = "/opt/darling-ownership-contracts/writable-stat-fixture/data/source";
	static const char alias[] = "/opt/darling-ownership-contracts/writable-stat-fixture/data/alias";
	struct stat narrow, retained;
	darling_stat64_t wide, linked, prior;
	if (sys_stat(source, &narrow) || sys_lstat(alias, &retained) ||
		sys_stat64(source, &wide) || sys_lstat64(alias, &linked))
		return 21;
	if (narrow.st_uid != 60010 || narrow.st_gid != 60020 || narrow.st_mode != (S_IFREG | 0644) ||
		narrow.st_nlink != 2 || narrow.st_size != 7 || !narrow.st_ino ||
		retained.st_uid != narrow.st_uid || retained.st_gid != narrow.st_gid ||
		retained.st_ino != narrow.st_ino || retained.st_dev != narrow.st_dev ||
		retained.st_mode != narrow.st_mode || retained.st_size != narrow.st_size ||
		retained.st_nlink != narrow.st_nlink)
		return 22;
	for (unsigned i = 0; i < 2; ++i) {
		const darling_stat64_t* current = i ? &linked : &wide;
		if (current->st_uid != narrow.st_uid || current->st_gid != narrow.st_gid ||
			current->st_ino != narrow.st_ino || current->st_dev != narrow.st_dev ||
			current->st_mode != narrow.st_mode || current->st_size != narrow.st_size ||
			current->st_nlink != narrow.st_nlink)
			return 23;
	}
	__builtin_memcpy(&prior, &wide, sizeof(wide));
	if (sys_lstat64("/opt/darling-ownership-contracts/writable-stat-fixture/data/unlisted",
			&wide) != errno_linux_to_bsd(-LINUX_ENOENT) ||
		sys_stat64("/opt/darling-ownership-contracts/writable-stat-fixture/neighbor/source",
			&wide) != errno_linux_to_bsd(-LINUX_EOPNOTSUPP) ||
		__builtin_memcmp(&wide, &prior, sizeof(wide)))
		return 24;
	return 0;
}

static int check_public_writable_fstat(void)
{
	enum { SOURCE, ALIAS, UNREGISTERED, FIXTURE_ROOT, LECTURED, OTHER_DIRECTORY, UNREGISTERED_DIR, FOREIGN_DIR, PATH_COUNT };
	const char* paths[PATH_COUNT] = {
		[SOURCE] = "/opt/darling-ownership-contracts/writable-stat-fixture/data/source",
		[ALIAS] = "/opt/darling-ownership-contracts/writable-stat-fixture/data/alias",
		[UNREGISTERED] = "/opt/darling-ownership-contracts/lower",
		[FIXTURE_ROOT] = "/opt/darling-ownership-contracts/writable-stat-fixture/data",
		[LECTURED] = "/opt/darling-ownership-contracts/writable-stat-fixture/data/private/var/db/sudo/lectured",
		[OTHER_DIRECTORY] = "/opt/darling-ownership-contracts/writable-stat-fixture/data/private/var/run/sudo",
		[UNREGISTERED_DIR] = "/opt/darling-ownership-contracts/writable-stat-fixture/stage",
		[FOREIGN_DIR] = "/opt",
	};
	int fds[PATH_COUNT];
	for (unsigned i = 0; i < PATH_COUNT; ++i)
		fds[i] = -1;
	int result = 25;
	for (unsigned i = 0; i < PATH_COUNT; ++i) {
		fds[i] = (int)sys_open(paths[i], BSD_O_RDONLY | BSD_O_CLOEXEC, 0);
		if (fds[i] < 0)
			goto done;
	}
	struct stat narrow, prior_narrow;
	darling_stat64_t wide, by_name, prior;
	result = 26;
	if (sys_fstat(fds[SOURCE], &narrow) || sys_fstat64(fds[ALIAS], &wide) || sys_stat64(paths[SOURCE], &by_name))
		goto done;
	result = 27;
	if (narrow.st_uid != 60010 || narrow.st_gid != 60020 || narrow.st_mode != (S_IFREG | 0644) ||
		narrow.st_nlink != 2 || narrow.st_size != 7 || !narrow.st_ino ||
		wide.st_uid != narrow.st_uid || wide.st_gid != narrow.st_gid ||
		wide.st_mode != narrow.st_mode || wide.st_ino != narrow.st_ino ||
		wide.st_dev != narrow.st_dev || wide.st_size != narrow.st_size || wide.st_nlink != narrow.st_nlink ||
		by_name.st_uid != wide.st_uid || by_name.st_gid != wide.st_gid ||
		by_name.st_mode != wide.st_mode || by_name.st_ino != wide.st_ino ||
		by_name.st_dev != wide.st_dev || by_name.st_size != wide.st_size || by_name.st_nlink != wide.st_nlink)
		goto done;
	__builtin_memcpy(&prior, &wide, sizeof(wide));
	result = 28;
	if (sys_fstat64(fds[UNREGISTERED], &wide) != errno_linux_to_bsd(-LINUX_ENOENT) ||
		__builtin_memcmp(&wide, &prior, sizeof(wide)))
		goto done;
	result = 29;
	if (sys_fstat64(fds[FIXTURE_ROOT], &wide) != errno_linux_to_bsd(-LINUX_EOPNOTSUPP) ||
		__builtin_memcmp(&wide, &prior, sizeof(wide)))
		goto done;
	result = 31;
	if (sys_fstat64(fds[OTHER_DIRECTORY], &wide) != errno_linux_to_bsd(-LINUX_EOPNOTSUPP) ||
		__builtin_memcmp(&wide, &prior, sizeof(wide)))
		goto done;
	result = 32;
	if (sys_fstat(fds[LECTURED], &narrow) || sys_fstat64(fds[LECTURED], &wide) || sys_stat64(paths[LECTURED], &by_name))
		goto done;
	result = 33;
	if (narrow.st_uid || narrow.st_gid || narrow.st_mode != (S_IFDIR | 0700) || !narrow.st_ino || !narrow.st_nlink ||
		wide.st_uid || wide.st_gid || wide.st_mode != narrow.st_mode || wide.st_ino != narrow.st_ino ||
		wide.st_dev != narrow.st_dev || wide.st_nlink != narrow.st_nlink ||
		by_name.st_uid || by_name.st_gid || by_name.st_mode != wide.st_mode || by_name.st_ino != wide.st_ino ||
		by_name.st_dev != wide.st_dev || by_name.st_nlink != wide.st_nlink)
		goto done;
	__builtin_memcpy(&prior_narrow, &narrow, sizeof(narrow));
	__builtin_memcpy(&prior, &wide, sizeof(wide));
	result = 37;
	if (sys_fstat(fds[UNREGISTERED_DIR], &narrow) != errno_linux_to_bsd(-LINUX_EOPNOTSUPP) ||
		sys_fstat64(fds[UNREGISTERED_DIR], &wide) != errno_linux_to_bsd(-LINUX_EOPNOTSUPP) ||
		__builtin_memcmp(&narrow, &prior_narrow, sizeof(narrow)) ||
		__builtin_memcmp(&wide, &prior, sizeof(wide)))
		goto done;
	result = 38;
	if (sys_fstat(fds[FOREIGN_DIR], &narrow) != errno_linux_to_bsd(-LINUX_EXDEV) ||
		sys_fstat64(fds[FOREIGN_DIR], &wide) != errno_linux_to_bsd(-LINUX_EXDEV) ||
		__builtin_memcmp(&narrow, &prior_narrow, sizeof(narrow)) ||
		__builtin_memcmp(&wide, &prior, sizeof(wide)))
		goto done;
	int closed = fds[LECTURED];
	fds[LECTURED] = -1;
	result = 34;
	if (sys_close(closed))
		goto done;
	result = 35;
	if (sys_fstat(closed, &narrow) != errno_linux_to_bsd(-LINUX_EBADF) ||
		__builtin_memcmp(&narrow, &prior_narrow, sizeof(narrow)))
		goto done;
	result = 36;
	if (sys_fstat64(closed, &wide) != errno_linux_to_bsd(-LINUX_EBADF) ||
		__builtin_memcmp(&wide, &prior, sizeof(wide)))
		goto done;
	result = 0;
done:
	for (unsigned i = 0; i < PATH_COUNT; ++i)
		if (fds[i] >= 0 && sys_close(fds[i]) && !result)
			result = 30;
	return result;
}
#endif

static int check_attached_stat(size_t page, int resume)
{
	int result = __darling_test_unattached_stat(page);
	if (result)
		return result;
	result = resume ? dserver_rpc_test_resumed_stat() : dserver_rpc_test_attached_stat();
	if (result)
		return result;
	uint32_t version = 0, capacity = 0, limit = 0, caps = 0;
	uint32_t expected = DSERVER_READONLY_FILESYSTEM_CAP_DEVELOPMENT_PATH_STAT;
#if defined(DARLING_TEST_PATH_STAT_DISPATCH) && !defined(DARLING_TEST_CWD_DISPATCH)
	expected |= DSERVER_READONLY_FILESYSTEM_CAP_PATH_STAT_DISPATCH |
		DSERVER_READONLY_FILESYSTEM_CAP_WRITABLE_FIXTURE_FSTAT |
		DSERVER_READONLY_FILESYSTEM_CAP_WRITABLE_FIXTURE_DIRECTORY_FSTAT;
#endif
	if (dserver_rpc_readonly_filesystem_status(&version, &capacity, &limit, &caps) ||
		version != DSERVER_READONLY_FILESYSTEM_PROTOCOL_VERSION ||
		capacity != DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY || limit != DSERVER_READONLY_FILESYSTEM_READ_LIMIT ||
		caps != expected)
		return 4;
	struct stat legacy;
	darling_stat64_t wide, parent;
	const uint32_t follow = DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW;
	const uint32_t retain = DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN;
	if ((result = darling_development_typed_stat_guest("/source", page, retain, &legacy)) ||
		(result = darling_development_typed_stat64_guest("/alias", page, follow, &wide)) ||
		(result = darling_development_typed_stat64_guest("/", page, retain, &parent)))
		return result;
	if (legacy.st_uid != 60010 || legacy.st_gid != 60020 || legacy.st_mode != (S_IFREG | 0644) ||
		legacy.st_nlink != 2 || !legacy.st_ino || legacy.st_size != 7 ||
		wide.st_uid != legacy.st_uid || wide.st_gid != legacy.st_gid || wide.st_mode != legacy.st_mode ||
		wide.st_ino != legacy.st_ino || wide.st_dev != legacy.st_dev ||
		wide.st_nlink != legacy.st_nlink || wide.st_size != legacy.st_size)
		return 5;
	if (parent.st_uid != 60010 || parent.st_gid != 60020 || parent.st_mode != (S_IFDIR | 0755) ||
		!parent.st_ino || parent.st_ino == wide.st_ino || parent.st_dev != wide.st_dev)
		return 6;
	darling_stat64_t prior;
	__builtin_memcpy(&prior, &wide, sizeof(wide));
	if (darling_development_typed_stat64_guest("/opt/ownership", page, follow, &wide) != -LINUX_ENOENT ||
		__builtin_memcmp(&prior, &wide, sizeof(wide)))
		return 7;
	if ((result = darling_development_typed_stat_guest("/sudoers", page, retain, &legacy)) ||
		(result = darling_development_typed_stat64_guest("/sudoers", page, follow, &wide)))
		return result;
	if (legacy.st_uid || legacy.st_gid || legacy.st_mode != (S_IFREG | 0440) ||
		legacy.st_nlink != 1 || !legacy.st_ino || legacy.st_size <= 0 ||
		wide.st_uid || wide.st_gid || wide.st_mode != legacy.st_mode || wide.st_nlink != 1 ||
		wide.st_ino != legacy.st_ino || wide.st_ino == prior.st_ino || wide.st_ino == parent.st_ino ||
		wide.st_dev != parent.st_dev || wide.st_size != legacy.st_size)
		return 8;
	static const struct { const char *path; unsigned mode; } state[] = {
		{"/private/etc/sudoers", S_IFREG | 0440},
		{"/private/etc/sudoers.d", S_IFDIR | 0750},
		{"/private/var/db/sudo", S_IFDIR | 0711},
		{"/private/var/db/sudo/lectured", S_IFDIR | 0700},
		{"/private/var/run/sudo", S_IFDIR | 0711},
	};
	uint64_t seen[3 + sizeof(state) / sizeof(state[0])] = {parent.st_ino, prior.st_ino, wide.st_ino};
	for (unsigned i = 0; i < sizeof(state) / sizeof(state[0]); ++i) {
		if ((result = darling_development_typed_stat_guest(state[i].path, page, retain, &legacy)) ||
			(result = darling_development_typed_stat64_guest(state[i].path, page, follow, &wide)))
			return result;
		if (legacy.st_uid || legacy.st_gid || wide.st_uid || wide.st_gid ||
			legacy.st_mode != state[i].mode || wide.st_mode != legacy.st_mode ||
			!wide.st_ino || wide.st_ino != legacy.st_ino ||
			legacy.st_dev != parent.st_dev || wide.st_dev != parent.st_dev ||
			(S_ISREG(wide.st_mode) && (wide.st_nlink != 1 || legacy.st_nlink != 1 ||
				wide.st_size <= 0 || legacy.st_size != wide.st_size)))
			return 9 + i;
		for (unsigned j = 0; j < 3 + i; ++j)
			if (seen[j] == wide.st_ino) return 14 + i;
		seen[3 + i] = wide.st_ino;
	}
	if ((result = darling_development_typed_stat_guest("/ordinary", page, retain, &legacy)) ||
		(result = darling_development_typed_stat64_guest("/ordinary", page, follow, &wide)))
		return result;
	if (legacy.st_uid != 1000 || legacy.st_gid != 1000 || legacy.st_mode != (S_IFREG | 0640) ||
		legacy.st_size != 11 || legacy.st_nlink != 1 || !legacy.st_ino ||
		wide.st_uid != legacy.st_uid || wide.st_gid != legacy.st_gid || wide.st_mode != legacy.st_mode ||
		wide.st_size != legacy.st_size || wide.st_nlink != legacy.st_nlink || wide.st_ino != legacy.st_ino ||
		wide.st_dev != parent.st_dev || legacy.st_dev != parent.st_dev)
		return 19;
	for (unsigned i = 0; i < sizeof(seen) / sizeof(seen[0]); ++i)
		if (seen[i] == wide.st_ino) return 20;
#if defined(DARLING_TEST_PATH_STAT_DISPATCH) && !defined(DARLING_TEST_CWD_DISPATCH)
	if ((result = check_public_writable_stat()))
		return result;
	if ((result = check_public_writable_fstat()))
		return result;
#endif
	return dserver_rpc_test_finish_stat();
}

VISIBLE
int __darling_test_attached_stat(size_t page)
{
	return check_attached_stat(page, 0);
}

VISIBLE
int __darling_test_resumed_stat(size_t page)
{
	return check_attached_stat(page, 1);
}
#endif

VISIBLE
int __darling_test_typed_path_stat(size_t page)
{
	struct stat legacy;
	darling_stat64_t directory, literal, followed, regular;
	const uint32_t follow = DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW;
	const uint32_t retain = DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN;
	int result = darling_readonly_typed_stat64_guest("/private", page, follow, &directory);
	if (result)
		return errno_linux_to_bsd(result);
	result = darling_readonly_typed_stat64_guest("/config-link", page, retain, &literal);
	if (result)
		return errno_linux_to_bsd(result);
	result = darling_readonly_typed_stat64_guest("/config-link", page, follow, &followed);
	if (result)
		return errno_linux_to_bsd(result);
	result = darling_readonly_typed_stat64_guest("/private/config", page, follow, &regular);
	if (result)
		return errno_linux_to_bsd(result);
	result = darling_readonly_typed_stat_guest("/config-link", page, retain, &legacy);
	if (result)
		return errno_linux_to_bsd(result);
	if (!S_ISDIR(directory.st_mode) || directory.st_nlink < 2 ||
		!S_ISLNK(literal.st_mode) || literal.st_ino == regular.st_ino ||
		!S_ISREG(followed.st_mode) || followed.st_ino != regular.st_ino ||
		followed.st_uid != regular.st_uid || followed.st_mode != regular.st_mode ||
		directory.st_dev != regular.st_dev || literal.st_dev != regular.st_dev ||
		legacy.st_ino != literal.st_ino || legacy.st_mode != literal.st_mode ||
		darling_readonly_typed_stat64_guest("/config-link", page, retain, 0) != -LINUX_EFAULT)
		return errno_linux_to_bsd(-LINUX_EIO);
	return 0;
}

#if defined(DARLING_TEST_PATH_STAT_DISPATCH) && !defined(VARIANT_DYLD)
/* Exercise the public syscall entry points behind the isolated build gate.
 * Their native page size comes from the production libc bridge. */
VISIBLE
int __darling_test_path_stat_dispatch(size_t page)
{
	(void)page;
	struct stat legacy_directory, legacy_link;
	darling_stat64_t directory, literal, followed, regular, before;
	long result = sys_stat("/private", &legacy_directory);
	if (result) return (int)result;
	result = sys_stat64("/private", &directory);
	if (result) return (int)result;
	result = sys_lstat("/config-link", &legacy_link);
	if (result) return (int)result;
	result = sys_lstat64("/config-link", &literal);
	if (result) return (int)result;
	result = sys_stat64("/config-link", &followed);
	if (result) return (int)result;
	result = sys_stat64("/private/config", &regular);
	if (result) return (int)result;
	if (!S_ISDIR(directory.st_mode) || directory.st_mode != legacy_directory.st_mode ||
		directory.st_ino != legacy_directory.st_ino || !S_ISLNK(literal.st_mode) ||
		literal.st_mode != legacy_link.st_mode || literal.st_ino != legacy_link.st_ino ||
		literal.st_ino == regular.st_ino || !S_ISREG(followed.st_mode) ||
		followed.st_ino != regular.st_ino || followed.st_uid != regular.st_uid ||
		directory.st_dev != regular.st_dev || literal.st_dev != regular.st_dev)
		return errno_linux_to_bsd(-LINUX_EIO);
	__builtin_memcpy(&before, &regular, sizeof(before));
	if (sys_stat64("/not-installed", &regular) != errno_linux_to_bsd(-LINUX_ENOENT) ||
#if !defined(DARLING_TEST_CWD_DISPATCH)
		sys_stat64("private/config", &regular) != errno_linux_to_bsd(-LINUX_EOPNOTSUPP) ||
#endif
		sys_stat64("", &regular) != errno_linux_to_bsd(-LINUX_ENOENT) ||
		sys_stat64(NULL, &regular) != errno_linux_to_bsd(-LINUX_EFAULT) ||
		__builtin_memcmp(&before, &regular, sizeof(before)) ||
		sys_stat("/private/config", NULL) != errno_linux_to_bsd(-LINUX_EFAULT) ||
		sys_lstat64("/config-link", NULL) != errno_linux_to_bsd(-LINUX_EFAULT))
		return errno_linux_to_bsd(-LINUX_EIO);
	return 0;
}
#endif

#if defined(DARLING_TEST_CWD_DISPATCH) && !defined(VARIANT_DYLD)
VISIBLE
int __darling_test_cwd_path_stat(size_t page)
{
	(void)page;
	darling_stat64_t absolute, relative, literal;
	struct stat legacy;
	char native_before[4096], native_after[4096];
	long before_size = LINUX_SYSCALL(__NR_getcwd, native_before, sizeof(native_before));
	if (before_size <= 0)
		return errno_linux_to_bsd(-LINUX_EIO);
	int result = errno_linux_to_bsd(-LINUX_EIO);
	long opened = -1;
#if defined(DARLING_TEST_PUBLIC_DIRECTORY)
	long directory = -1;
	darling_stat64_t directory_status;
#endif
	if (sys_pthread_fchdir(-1) != errno_linux_to_bsd(-LINUX_EBADF) || sys_chdir("/") ||
		sys_stat64("/private/config", &absolute) || sys_chdir("/private") ||
		sys_stat64("config", &relative) || sys_stat("config", &legacy) ||
		relative.st_ino != absolute.st_ino || relative.st_dev != absolute.st_dev ||
		legacy.st_ino != absolute.st_ino || legacy.st_mode != absolute.st_mode ||
		sys_lstat64("../config-link", &literal) || !S_ISLNK(literal.st_mode) ||
		sys_stat64("../config-link", &relative) || relative.st_ino != absolute.st_ino)
		goto cleanup;
	if (sys_chdir("config") != errno_linux_to_bsd(-LINUX_ENOTDIR) ||
		sys_chdir("missing-directory") != errno_linux_to_bsd(-LINUX_ENOENT) ||
		sys_chdir("") != errno_linux_to_bsd(-LINUX_ENOENT) ||
		sys_chdir(NULL) != errno_linux_to_bsd(-LINUX_EFAULT) ||
#if defined(DARLING_TEST_PUBLIC_DIRECTORY)
		sys_fchdir(-1) != errno_linux_to_bsd(-LINUX_EBADF) ||
		sys_pthread_fchdir(0) != errno_linux_to_bsd(-LINUX_ENOTDIR) ||
#else
		sys_fchdir(-1) != errno_linux_to_bsd(-LINUX_EOPNOTSUPP) ||
		sys_pthread_fchdir(0) != errno_linux_to_bsd(-LINUX_EOPNOTSUPP) ||
#endif
		sys_stat64("config", &relative) || relative.st_ino != absolute.st_ino)
		goto cleanup;
	opened = sys_open_nocancel("config", BSD_O_RDONLY, 0);
#if defined(DARLING_TEST_PUBLIC_FILE_READ)
	/* The composed regular-file profile admits this cwd-relative open. Its
	 * retained descriptor must report the same selected object as the path. */
	if (opened < 0 || sys_fstat64((int)opened, &relative) ||
		relative.st_dev != absolute.st_dev || relative.st_ino != absolute.st_ino ||
		relative.st_mode != absolute.st_mode || relative.st_uid != absolute.st_uid ||
		relative.st_gid != absolute.st_gid || relative.st_size != absolute.st_size)
		goto cleanup;
#else
	if (opened != errno_linux_to_bsd(-LINUX_EOPNOTSUPP))
		goto cleanup;
#endif
#if defined(DARLING_TEST_PUBLIC_DIRECTORY)
	if (sys_fstatat(BSD_AT_FDCWD, "config", &legacy, 0) ||
		legacy.st_dev != absolute.st_dev || legacy.st_ino != absolute.st_ino ||
		sys_fchdir((int)opened) != errno_linux_to_bsd(-LINUX_ENOTDIR))
		goto cleanup;
	directory = sys_open_nocancel("/private", BSD_O_RDONLY | BSD_O_DIRECTORY, 0);
	if (directory < 0 || sys_stat64("/private", &directory_status) ||
		sys_fstat64((int)directory, &relative) || !S_ISDIR(relative.st_mode) ||
		relative.st_dev != directory_status.st_dev || relative.st_ino != directory_status.st_ino ||
		sys_fcntl_nocancel((int)directory, 50, (long)native_after) ||
		__builtin_strcmp(native_after, "/private") ||
		sys_fstatat((int)directory, "config", &legacy, 0) || legacy.st_ino != absolute.st_ino ||
		sys_fstatat64((int)directory, "config", &relative, 0) || relative.st_ino != absolute.st_ino ||
		sys_chdir("/") || sys_fchdir((int)directory) ||
		sys_stat64("config", &relative) || relative.st_ino != absolute.st_ino ||
		sys_pthread_fchdir((int)directory) || sys_chdir("/") ||
		sys_stat64("config", &relative) || relative.st_ino != absolute.st_ino ||
		sys_pthread_fchdir(-1) || sys_chdir("/private"))
		goto cleanup;
#else
	if (sys_fstatat(BSD_AT_FDCWD, "config", &legacy, 0) != errno_linux_to_bsd(-LINUX_EOPNOTSUPP))
		goto cleanup;
#endif
	/* F_GETPATH is Darwin command 50. Descriptor 0 is an owned pipe, never a
	 * managed directory or permission to report an unrelated native path. */
	if (sys_fcntl_nocancel(0, 50, (long)native_after) != errno_linux_to_bsd(-LINUX_EOPNOTSUPP))
		goto cleanup;
	if (sys_chdir("..") || sys_stat64("private/config", &relative) ||
		relative.st_ino != absolute.st_ino || sys_pthread_chdir("/private") ||
		sys_chdir("/") || sys_stat64("config", &relative) ||
		relative.st_ino != absolute.st_ino ||
		sys_pthread_chdir("config") != errno_linux_to_bsd(-LINUX_ENOTDIR) ||
		sys_stat64("config", &relative) || relative.st_ino != absolute.st_ino ||
		sys_pthread_fchdir(-1) || sys_stat64("private/config", &relative) ||
		relative.st_ino != absolute.st_ino)
		goto cleanup;
	long after_size = LINUX_SYSCALL(__NR_getcwd, native_after, sizeof(native_after));
	if (after_size != before_size || __builtin_memcmp(native_before, native_after, (size_t)before_size))
		goto cleanup;
	result = 0;
cleanup:
	if (opened >= 0 && sys_close_nocancel((int)opened))
		result = errno_linux_to_bsd(-LINUX_EIO);
#if defined(DARLING_TEST_PUBLIC_DIRECTORY)
	if (directory >= 0 && sys_close_nocancel((int)directory))
		result = errno_linux_to_bsd(-LINUX_EIO);
#endif
	long reset = sys_pthread_fchdir(-1);
	if (sys_chdir("/") || (!result && reset != errno_linux_to_bsd(-LINUX_EBADF)))
		return errno_linux_to_bsd(-LINUX_EIO);
	return result;
}
#endif
