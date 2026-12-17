/* Exercise the actual Mach-O probe's profile expectations with explicit
 * syscall-result seams. This isolates probe composition and cleanup; the cwd,
 * descriptor and metadata implementations have separate host/guest controls. */
#define _DARWIN_NO_64_BIT_INODE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/fstat.h>

int __darling_test_cwd_path_stat(size_t page);

static unsigned checks, failures, opens, closes, fstats, native_cwds, native_guards;
static int thread_directory, false_clear;
static int open_refused, metadata_mismatch, metadata_error, close_error, guard_allowed;
static const int fixture_fd = 37;
#if defined(DARLING_TEST_PUBLIC_DIRECTORY)
static const int directory_fd = 38;
static int directory_mismatch, directory_path_error, directory_cwd_error;
#endif

static void check(int condition, const char* label)
{
	++checks;
	if (!condition) {
		++failures;
		fprintf(stderr, "FAIL: %s\n", label);
	}
}

static void reset(void)
{
	thread_directory = false_clear = 0;
	opens = closes = fstats = native_cwds = native_guards = 0;
	metadata_mismatch = metadata_error = close_error = guard_allowed = 0;
#if defined(DARLING_TEST_PUBLIC_DIRECTORY)
	directory_mismatch = directory_path_error = directory_cwd_error = 0;
#endif
#if defined(DARLING_TEST_PUBLIC_FILE_READ)
	open_refused = 0;
#else
	open_refused = 1;
#endif
}

static void selected_stat(darling_stat64_t* value)
{
	memset(value, 0, sizeof(*value));
	value->st_dev = 301;
	value->st_ino = 17;
	value->st_mode = S_IFREG | 0644;
	value->st_uid = 999;
	value->st_gid = 888;
	value->st_size = 42;
}

long linux_syscall(long a, long b, long c, long d, long e, long f, int number)
{
	(void)c; (void)d; (void)e; (void)f;
	static const char path[] = "/unrelated-native-cwd";
	if (number != __NR_getcwd || b < (long)sizeof(path)) abort();
	++native_cwds;
	memcpy((void*)a, path, sizeof(path));
	return sizeof(path);
}

long sys_chdir(const char* path)
{
	if (!path) return errno_linux_to_bsd(-LINUX_EFAULT);
	if (!*path || !strcmp(path, "missing-directory")) return errno_linux_to_bsd(-LINUX_ENOENT);
	if (!strcmp(path, "config")) return errno_linux_to_bsd(-LINUX_ENOTDIR);
	return 0;
}
long sys_pthread_chdir(const char* path)
{
	long result = sys_chdir(path);
	if (!result) thread_directory = 1;
	return result;
}
long sys_fchdir(int fd)
{
#if defined(DARLING_TEST_PUBLIC_DIRECTORY)
	return fd < 0 ? errno_linux_to_bsd(-LINUX_EBADF) : fd == directory_fd ?
		(directory_cwd_error ? errno_linux_to_bsd(-LINUX_EACCES) : 0) : errno_linux_to_bsd(-LINUX_ENOTDIR);
#else
	(void)fd;
	return errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
#endif
}
long sys_pthread_fchdir(int fd)
{
	if (fd == -1) {
		if (!thread_directory && !false_clear) return errno_linux_to_bsd(-LINUX_EBADF);
		thread_directory = 0;
		return 0;
	}
	long result = sys_fchdir(fd);
	if (!result) thread_directory = 1;
	return result;
}
long sys_stat64(const char* path, darling_stat64_t* value)
{
	selected_stat(value);
#if defined(DARLING_TEST_PUBLIC_DIRECTORY)
	if (!strcmp(path, "/private")) { value->st_mode = S_IFDIR | 0755; value->st_ino = 18; }
#else
	(void)path;
#endif
	return 0;
}
long sys_lstat64(const char* path, darling_stat64_t* value)
{
	(void)path;
	selected_stat(value);
	value->st_mode = S_IFLNK | 0777;
	return 0;
}
long sys_stat(const char* path, struct stat* value)
{
	(void)path;
	memset(value, 0, sizeof(*value));
	value->st_dev = 301;
	value->st_ino = 17;
	value->st_mode = S_IFREG | 0644;
	return 0;
}
long sys_open_nocancel(const char* path, int flags, unsigned int mode)
{
#if defined(DARLING_TEST_PUBLIC_DIRECTORY)
	if (!strcmp(path, "/private") && flags == BSD_O_DIRECTORY && !mode) {
		++opens;
		return directory_fd;
	}
#endif
	if (strcmp(path, "config") || flags != BSD_O_RDONLY || mode) abort();
	++opens;
	return open_refused ? errno_linux_to_bsd(-LINUX_EOPNOTSUPP) : fixture_fd;
}
long sys_fstat64(int fd, darling_stat64_t* value)
{
	if (fd != fixture_fd
#if defined(DARLING_TEST_PUBLIC_DIRECTORY)
		&& fd != directory_fd
#endif
	) abort();
	++fstats;
	if (metadata_error) return errno_linux_to_bsd(-LINUX_EIO);
	selected_stat(value);
#if defined(DARLING_TEST_PUBLIC_DIRECTORY)
	if (fd == directory_fd) { value->st_mode = S_IFDIR | 0755; value->st_ino = directory_mismatch ? 19 : 18; }
#endif
	switch (metadata_mismatch) {
		case 1: ++value->st_dev; break;
		case 2: ++value->st_ino; break;
		case 3: ++value->st_mode; break;
		case 4: ++value->st_uid; break;
		case 5: ++value->st_gid; break;
		case 6: ++value->st_size; break;
	}
	return 0;
}
long sys_close_nocancel(int fd)
{
	if (fd != fixture_fd
#if defined(DARLING_TEST_PUBLIC_DIRECTORY)
		&& fd != directory_fd
#endif
	) abort();
	++closes;
	return close_error ? errno_linux_to_bsd(-LINUX_EIO) : 0;
}
long sys_fstatat(int fd, const char* path, struct stat* value, int flags)
{
	if ((fd != BSD_AT_FDCWD
#if defined(DARLING_TEST_PUBLIC_DIRECTORY)
		&& fd != directory_fd
#endif
	) || strcmp(path, "config") || flags) abort();
	++native_guards;
#if defined(DARLING_TEST_PUBLIC_DIRECTORY)
	return guard_allowed == 1 ? errno_linux_to_bsd(-LINUX_EOPNOTSUPP) : sys_stat(path, value);
#else
	(void)value;
	return guard_allowed == 1 ? 0 : errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
#endif
}
#if defined(DARLING_TEST_PUBLIC_DIRECTORY)
long sys_fstatat64(int fd, const char* path, darling_stat64_t* value, int flags)
{
	if (fd != directory_fd || strcmp(path, "config") || flags) abort();
	++native_guards;
	return sys_stat64(path, value);
}
#endif
long sys_fcntl_nocancel(int fd, int command, long argument)
{
#if defined(DARLING_TEST_PUBLIC_DIRECTORY)
	if (fd == directory_fd && command == 50) {
		++native_guards;
		if (directory_path_error) return errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
		strcpy((char*)argument, "/private");
		return 0;
	}
#endif
	(void)argument;
	if (fd != 0 || command != 50) abort();
	++native_guards;
	return guard_allowed == 2 ? 0 : errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
}

int main(void)
{
	const int failure = errno_linux_to_bsd(-LINUX_EIO);
	reset(); false_clear = 1;
	check(__darling_test_cwd_path_stat(4096) == failure && !opens,
		"an absent override must fail to reset before opening the fixture");
	reset();
	check(__darling_test_cwd_path_stat(4096) == 0,
		"actual cwd probe accepts the selected profile's plain-open contract");
#if defined(DARLING_TEST_PUBLIC_DIRECTORY)
	check(opens == 2 && fstats == 2 && closes == 2,
		"directory profile checks and retires both regular and directory descriptors");
#elif defined(DARLING_TEST_PUBLIC_FILE_READ)
	check(opens == 1 && fstats == 1 && closes == 1,
		"composed profile checks the opened descriptor and closes it once");
#else
	check(opens == 1 && !fstats && !closes,
		"older profiles retain plain-open refusal without descriptor inspection");
#endif
	check(native_cwds == 2 && native_guards ==
#if defined(DARLING_TEST_PUBLIC_DIRECTORY)
		5,
#else
		2,
#endif
		"native cwd preservation and unsupported lookup checks remain active");
	for (int guard = 1; guard <= 2; ++guard) {
		reset(); guard_allowed = guard;
		check(__darling_test_cwd_path_stat(4096) == failure && closes == opens - (unsigned)open_refused,
			"wrong profile-specific lookup result remains a failure and closes any opened descriptor");
	}
#if defined(DARLING_TEST_PUBLIC_FILE_READ)
	reset(); open_refused = 1;
	check(__darling_test_cwd_path_stat(4096) == failure && !fstats && !closes,
		"composed profile requires the regular open to succeed");
	reset(); metadata_error = 1;
	check(__darling_test_cwd_path_stat(4096) == failure && fstats == 1 && closes == 1,
		"descriptor metadata refusal closes the admitted descriptor");
	for (int field = 1; field <= 6; ++field) {
		reset(); metadata_mismatch = field;
		check(__darling_test_cwd_path_stat(4096) == failure && fstats == 1 && closes == 1,
			"descriptor metadata mismatch fails and closes the admitted descriptor");
	}
	reset(); close_error = 1;
	check(__darling_test_cwd_path_stat(4096) == failure && closes == opens,
		"failed descriptor retirement cannot produce a passing probe");
#if defined(DARLING_TEST_PUBLIC_DIRECTORY)
	reset(); directory_mismatch = 1;
	check(__darling_test_cwd_path_stat(4096) == failure && closes == 2,
		"directory identity mismatch fails and closes both descriptors");
	reset(); directory_path_error = 1;
	check(__darling_test_cwd_path_stat(4096) == failure && closes == 2,
		"directory profile requires its authority pathname");
	reset(); directory_cwd_error = 1;
	check(__darling_test_cwd_path_stat(4096) == failure && closes == 2,
		"directory profile requires retained-descriptor cwd changes");
#endif
#else
	reset(); open_refused = 0;
	check(__darling_test_cwd_path_stat(4096) == failure && closes == 1,
		"unexpected older-profile open success fails and closes its descriptor");
#endif
	printf("cwd/stat probe profile: %u checks, %u failures\n", checks, failures);
	return failures ? 1 : 0;
}
