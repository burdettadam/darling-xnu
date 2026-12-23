/* Selected public declarations on Linux x86_64; not a guest syscall ABI run. */
#include <sys/stat.h>
#include <darling/emulation/conversion/stat/recorded.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <stddef.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <darling/emulation/xnu_syscall/bsd/helper/stat/readonly_guest_stat.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_descriptor.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/stat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/lstat.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/conversion/errno.h>

_Static_assert(sizeof(struct stat) == 120 && sizeof(struct stat64) == 144,
	"selected x86_64 legacy and wide public stat layouts");
_Static_assert(sizeof(((struct stat*)0)->st_ino) == 4 &&
	sizeof(((struct stat64*)0)->st_ino) == 8 &&
	sizeof(((struct stat*)0)->st_nlink) == 2 &&
	sizeof(((struct stat*)0)->st_atimespec.tv_sec) == 8,
	"selected public field widths");

/* This host binary exercises pathname projection with a mocked transport. */
#if defined(DARLING_TEST_PATH_STAT_DISPATCH) && !defined(DARLING_TEST_CWD_DISPATCH)
int darling_writable_fixture_fstat(int fd, int* selected, struct darling_recorded_path_stat* output)
{
	(void)fd;
	(void)selected;
	(void)output;
	return -ENOSYS;
}
#endif

static unsigned checks, failures;
static void check(int condition, const char* label)
{
	++checks;
	if (!condition) {
		++failures;
		fprintf(stderr, "FAIL: %s\n", label);
	}
}

static struct darling_recorded_regular_stat values(void)
{
	return (struct darling_recorded_regular_stat) {
		.present = DARLING_RECORDED_STAT_ALL,
		.device = -123, .inode = 33, .links = 2, .size = 4097,
		.blocks512 = 9, .block_size = 4096,
		.uid = 701, .gid = 702, .permissions = 04750,
		.flags = 0x1234, .generation = 91,
		.access = {-12, 456}, .modification = {41, 7},
		.change = {52, 11}, .birth = {8, 99}
	};
}

#define MATCH_COMMON(out, v) ((out).st_dev == (v).device && (out).st_ino == (v).inode && \
	(out).st_mode == (S_IFREG | (v).permissions) && (out).st_nlink == (v).links && \
	(out).st_uid == (v).uid && (out).st_gid == (v).gid && (out).st_rdev == 0 && \
	(out).st_size == (int64_t)(v).size && (out).st_blocks == (int64_t)(v).blocks512 && \
	(out).st_blksize == (int32_t)(v).block_size && (out).st_flags == (v).flags && \
	(out).st_gen == (v).generation && (out).st_lspare == 0 && \
	(out).st_qspare[0] == 0 && (out).st_qspare[1] == 0 && \
	(out).st_atimespec.tv_sec == (v).access.seconds && \
	(out).st_atimespec.tv_nsec == (v).access.nanoseconds && \
	(out).st_mtimespec.tv_sec == (v).modification.seconds && \
	(out).st_mtimespec.tv_nsec == (v).modification.nanoseconds && \
	(out).st_ctimespec.tv_sec == (v).change.seconds && \
	(out).st_ctimespec.tv_nsec == (v).change.nanoseconds)

static void refuse_both(struct darling_recorded_regular_stat v, int expected, const char* label)
{
	struct stat legacy, before;
	struct stat64 wide, wide_before;
	memset(&legacy, 0x6d, sizeof(legacy)); memcpy(&before, &legacy, sizeof(legacy));
	memset(&wide, 0x6d, sizeof(wide)); memcpy(&wide_before, &wide, sizeof(wide));
	check(darling_recorded_regular_stat_project(&v, &legacy) == -expected &&
		darling_recorded_regular_stat_project64(&v, &wide) == -expected &&
		memcmp(&legacy, &before, sizeof(legacy)) == 0 &&
		memcmp(&wide, &wide_before, sizeof(wide)) == 0, label);
}

/* Controlled metadata provider; the projector and native memory delivery
 * are production code. The authenticated RPC/provider has a separate gate. */
static struct darling_recorded_regular_stat source_values;
static unsigned source_calls, copy_calls;
static int source_error;
static int capture_error, native_error;
static unsigned captures, releases, native_calls;
static uint32_t captured_route;
static const struct darling_readonly_operand* live_operand;

int darling_readonly_acquire(int fd, struct darling_readonly_operand* operand)
{
	++captures;
	if (fd != 19 || operand->fd != -1 || operand->route != UINT32_MAX || live_operand)
		abort();
	if (capture_error)
		return capture_error;
	operand->fd = 27;
	operand->route = captured_route;
	live_operand = operand;
	return 0;
}

int darling_readonly_acquire_dispatch(int fd, struct darling_readonly_operand* operand)
{
	return darling_readonly_acquire(fd, operand);
}

int darling_readonly_acquire_owned_pipe(int fd, int minimum, struct darling_readonly_operand* operand)
{
	/* Ordinary pipe transport is covered by the separate wrapper fixture. */
	(void)fd; (void)minimum; (void)operand;
	return -EOPNOTSUPP;
}

int darling_readonly_file_route(uint32_t* route)
{
	*route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
	return 0;
}

void darling_readonly_release(struct darling_readonly_operand* operand)
{
	if (live_operand != operand || operand->fd != 27)
		abort();
	++releases;
	live_operand = NULL;
	operand->fd = -1;
	operand->route = UINT32_MAX;
}
static const struct darling_readonly_operand source_operand = {
	.fd = 7, .route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED
};

int darling_readonly_regular_stat(const struct darling_readonly_operand* operand,
	struct darling_recorded_regular_stat* output)
{
	++source_calls;
	if (operand != &source_operand &&
		(operand != live_operand || operand->fd != 27 ||
		 operand->route != DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED))
		return -EBADF;
	if (source_error)
		return source_error;
	*output = source_values;
	return 0;
}

int darling_readonly_regular_path_stat_guest(const char* path, size_t page,
	struct darling_recorded_regular_stat* output)
{
	if (!path || !page)
		return -EFAULT;
	return darling_readonly_regular_stat(&source_operand, output);
}

static uint32_t source_kind = DARLING_RECORDED_KIND_DIRECTORY;
int darling_readonly_path_stat_guest(const char* path, size_t page, uint32_t policy,
	struct darling_recorded_path_stat* output)
{
	(void)policy;
	int result = darling_readonly_regular_path_stat_guest(path, page, &output->fields);
	if (!result)
		output->kind = source_kind;
	return result;
}

static unsigned development_calls;
static uint32_t development_policy;
int darling_development_path_stat_guest(const char* path, size_t page, uint32_t policy,
	struct darling_recorded_path_stat* output)
{
	++development_calls;
	development_policy = policy;
	return darling_readonly_path_stat_guest(path, page, policy, output);
}

static uint32_t path_route, path_policy;
static int path_error, native_path_flags;
static unsigned path_calls, native_path_calls;
static char* mutable_guest_path;
static const char* expected_path = "/object";
int darling_readonly_path_stat_dispatch(const char* path, size_t length, uint32_t policy,
	uint32_t* route, struct darling_recorded_path_stat* output)
{
	++path_calls;
	path_policy = policy;
	if (length != strlen(expected_path) || strcmp(path, expected_path) || path == mutable_guest_path)
		abort();
	if (mutable_guest_path)
		strcpy(mutable_guest_path, "/changed");
	if (path_error)
		return path_error;
	*route = path_route;
	output->kind = source_kind;
	output->fields = source_values;
	return 0;
}

long native_sysconf(int name)
{
	if (name != 30)
		abort();
	return sysconf(_SC_PAGESIZE);
}
void* _pthread_getspecific_direct(unsigned long key) { (void)key; return NULL; }
long sys_fstatat(int fd, const char* path, struct stat* output, int flag)
{
	(void)output;
	++native_path_calls;
	if (fd != LINUX_AT_FDCWD || strcmp(path, expected_path) || path == mutable_guest_path)
		abort();
	native_path_flags = flag;
	return errno_linux_to_bsd(-ELOOP); /* BSD ELOOP must not be converted a second time. */
}
long sys_fstatat64(int fd, const char* path, darling_stat64_t* output, int flag)
{
	return sys_fstatat(fd, path, (struct stat*)output, flag);
}

long linux_syscall(long a, long b, long c, long d, long e, long f, int number)
{
	if (number == SYS_process_vm_writev)
		++copy_calls;
	long result = syscall(number, a, b, c, d, e, f);
	return result < 0 ? -errno : result;
}

static void delivery_controls(void)
{
	struct stat legacy, expected_legacy;
	struct stat64 wide, expected_wide;
	source_values = values();
	if (darling_recorded_regular_stat_project(&source_values, &expected_legacy) ||
		darling_recorded_regular_stat_project64(&source_values, &expected_wide))
		abort();
	check(darling_readonly_regular_stat_guest(&source_operand, &legacy) == 0 &&
		memcmp(&legacy, &expected_legacy, sizeof(legacy)) == 0 &&
		darling_readonly_regular_stat64_guest(&source_operand, &wide) == 0 &&
		memcmp(&wide, &expected_wide, sizeof(wide)) == 0 &&
		source_calls == 2 && copy_calls == 2,
		"both private guest layouts deliver one complete projected object");
	source_values.present &= ~DARLING_RECORDED_STAT_BIRTH;
	memset(&source_values.birth, 0, sizeof(source_values.birth));
	check(darling_readonly_regular_stat64_guest(&source_operand, &wide) == 0 &&
		wide.st_birthtimespec.tv_sec == 0 && wide.st_birthtimespec.tv_nsec == 0 &&
		source_calls == 3 && copy_calls == 3,
		"unavailable birth time reaches wide guest memory as documented zero");
	memcpy(&expected_wide, &wide, sizeof(wide));
	source_error = -EACCES;
	check(darling_readonly_regular_stat64_guest(&source_operand, &wide) == -EACCES &&
		memcmp(&wide, &expected_wide, sizeof(wide)) == 0 &&
		source_calls == 4 && copy_calls == 3,
		"source refusal is terminal before any guest copy");
	source_error = 0;
	source_values.inode = 0;
	check(darling_readonly_regular_stat64_guest(&source_operand, &wide) == -EINVAL &&
		memcmp(&wide, &expected_wide, sizeof(wide)) == 0 &&
		source_calls == 5 && copy_calls == 3,
		"projection refusal preserves guest output without native copy");
	source_values = values();
	if (darling_recorded_regular_stat_project64(&source_values, &expected_wide))
		abort();
	size_t page = (size_t)sysconf(_SC_PAGESIZE);
	if (page < sizeof(wide))
		abort();
	unsigned char* memory = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (memory == MAP_FAILED)
		abort();
	memset(memory, 0x6d, 2 * page);
	if (mprotect(memory + page, page, PROT_NONE))
		abort();
	check(darling_readonly_regular_stat64_guest(&source_operand, (struct stat64*)(memory + page)) == -EFAULT &&
		source_calls == 6 && copy_calls == 4,
		"inaccessible guest result is a native copyout fault");
	check(darling_readonly_regular_stat64_guest(&source_operand, (struct stat64*)(memory + page - 16)) == -EFAULT &&
		memcmp(memory + page - 16, &expected_wide, 16) == 0 &&
		memory[page - 17] == 0x6d && source_calls == 7 && copy_calls == 5,
		"positive short copy returns EFAULT, retains prefix and never retries");
	if (mprotect(memory + page, page, PROT_READ | PROT_WRITE))
		abort();
	check(memory[page] == 0x6d && memory[page + sizeof(wide) - 17] == 0x6d,
		"unwritten suffix remains unchanged after short copy");
	if (munmap(memory, 2 * page))
		abort();
}

/* The native callback is deliberately a fixture, not a native stat
 * implementation. It must run while the retained descriptor is live. */
static int native_legacy(int fd, struct stat* output)
{
	++native_calls;
	if (!live_operand || fd != 27 || fd != live_operand->fd ||
		live_operand->route != DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE || !output)
		abort();
	return native_error;
}

static int native_wide(int fd, struct stat64* output)
{
	++native_calls;
	if (!live_operand || fd != 27 || fd != live_operand->fd ||
		live_operand->route != DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE || !output)
		abort();
	return native_error;
}

static void dispatch_controls(void)
{
	struct stat legacy, expected_legacy;
	struct stat64 wide, expected_wide;
	source_values = values();
	source_calls = copy_calls = 0;
	if (darling_recorded_regular_stat_project(&source_values, &expected_legacy) ||
		darling_recorded_regular_stat_project64(&source_values, &expected_wide))
		abort();
	captured_route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
	check(darling_readonly_fstat_dispatch(19, &legacy, native_legacy) == 0 &&
		memcmp(&legacy, &expected_legacy, sizeof(legacy)) == 0 &&
		darling_readonly_fstat64_dispatch(19, &wide, native_wide) == 0 &&
		memcmp(&wide, &expected_wide, sizeof(wide)) == 0 &&
		captures == 2 && releases == 2 && !live_operand &&
		source_calls == 2 && copy_calls == 2 && native_calls == 0,
		"managed dispatch retains one classified alias per ABI and releases it");
	source_error = -EACCES;
	check(darling_readonly_fstat64_dispatch(19, &wide, native_wide) == -EACCES &&
		memcmp(&wide, &expected_wide, sizeof(wide)) == 0 &&
		captures == 3 && releases == 3 && !live_operand &&
		source_calls == 3 && copy_calls == 2 && native_calls == 0,
		"managed refusal releases alias and never dispatches native");
	source_error = 0;
	source_values.inode = 0;
	check(darling_readonly_fstat_dispatch(19, &legacy, native_legacy) == -EINVAL &&
		memcmp(&legacy, &expected_legacy, sizeof(legacy)) == 0 &&
		captures == 4 && releases == 4 && !live_operand &&
		source_calls == 4 && copy_calls == 2 && native_calls == 0,
		"projection refusal releases alias without native dispatch or copy");
	source_values = values();
	check(darling_readonly_fstat64_dispatch(19, NULL, native_wide) == -EFAULT &&
		captures == 5 && releases == 5 && !live_operand &&
		source_calls == 5 && native_calls == 0,
		"guest copyout fault releases alias without fallback");
	unsigned prior_copies = copy_calls;
	capture_error = -EBADF;
	check(darling_readonly_fstat_dispatch(19, &legacy, native_legacy) == -EBADF &&
		captures == 6 && releases == 5 && !live_operand &&
		source_calls == 5 && copy_calls == prior_copies && native_calls == 0,
		"failed acquisition owns no alias and performs no dispatch");
	capture_error = 0;
	captured_route = DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE;
	check(darling_readonly_fstat_dispatch(19, &legacy, native_legacy) == 0 &&
		captures == 7 && releases == 6 && !live_operand &&
		source_calls == 5 && copy_calls == prior_copies && native_calls == 1,
		"explicit native route dispatches only the retained fd");
	native_error = -EIO;
	check(darling_readonly_fstat64_dispatch(19, &wide, native_wide) == -EIO &&
		captures == 8 && releases == 7 && !live_operand &&
		source_calls == 5 && copy_calls == prior_copies && native_calls == 2,
		"native callback refusal releases alias without managed dispatch");
	check(darling_readonly_fstat64_dispatch(19, &wide, NULL) == -EOPNOTSUPP &&
		captures == 9 && releases == 8 && !live_operand &&
		source_calls == 5 && copy_calls == prior_copies && native_calls == 2,
		"unimplemented native route fails closed and releases alias");
	captured_route = UINT32_MAX;
	check(darling_readonly_fstat_dispatch(19, &legacy, native_legacy) == -EBADMSG &&
		captures == 10 && releases == 9 && !live_operand &&
		source_calls == 5 && copy_calls == prior_copies && native_calls == 2,
		"invalid classified route defensively refuses both dispatches");
}

static void path_dispatch_controls(void)
{
	struct stat legacy;
	darling_stat64_t wide, old;
	source_values = values(); source_kind = DARLING_RECORDED_KIND_DIRECTORY;
	path_route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
	check(sys_stat("/object", &legacy) == 0 && sys_stat64("/object", &wide) == 0 &&
		legacy.st_mode == (S_IFDIR | source_values.permissions) && wide.st_mode == legacy.st_mode &&
		path_policy == DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW && native_path_calls == 0,
		"public stat wrappers use authenticated managed metadata in both layouts");
	source_kind = DARLING_RECORDED_KIND_SYMLINK;
	check(sys_lstat("/object", &legacy) == 0 && sys_lstat64("/object", &wide) == 0 &&
		legacy.st_mode == (S_IFLNK | source_values.permissions) && wide.st_mode == legacy.st_mode &&
		path_policy == DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN && native_path_calls == 0,
		"public lstat wrappers retain final link in both layouts");
	memcpy(&old, &wide, sizeof(old));
	const int failures[] = {ENOENT, EACCES, ENXIO, EOPNOTSUPP, EBADMSG};
	for (size_t i = 0; i < sizeof(failures) / sizeof(failures[0]); ++i) {
		path_error = -failures[i];
		check(sys_stat64("/object", &wide) == errno_linux_to_bsd(path_error) &&
			!memcmp(&old, &wide, sizeof(wide)) && native_path_calls == 0,
			"managed or transport refusal converts once, preserves output and never falls back");
	}
	path_error = 0; path_route = 99;
	check(sys_lstat64("/object", &wide) == errno_linux_to_bsd(-EBADMSG) &&
		!memcmp(&old, &wide, sizeof(wide)) && native_path_calls == 0, "unknown route cannot reach native callback");
	path_route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
	unsigned before = path_calls;
	check(sys_stat64("", &wide) == errno_linux_to_bsd(-ENOENT) &&
		sys_stat64(NULL, &wide) == errno_linux_to_bsd(-EFAULT) && path_calls == before &&
		!memcmp(&old, &wide, sizeof(wide)), "empty and null input refuse before any namespace call");
	char long_path[DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY + 1];
	memset(long_path, 'x', sizeof(long_path)); long_path[sizeof(long_path) - 1] = '\0';
	check(sys_lstat64(long_path, &wide) == errno_linux_to_bsd(-ENAMETOOLONG) &&
		path_calls == before && native_path_calls == 0, "overlong input never reaches namespace or native route");
	check(sys_stat("/object", NULL) == errno_linux_to_bsd(-EFAULT) &&
		sys_lstat64("/object", NULL) == errno_linux_to_bsd(-EFAULT),
		"both public ABI routes use counted output-fault delivery");
	size_t page = (size_t)sysconf(_SC_PAGESIZE);
	void* guard = mmap(NULL, page, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (guard == MAP_FAILED)
		abort();
	before = path_calls;
	check(sys_stat64((const char*)guard, &wide) == errno_linux_to_bsd(-EFAULT) && path_calls == before &&
		sys_stat("/object", (struct stat*)guard) == errno_linux_to_bsd(-EFAULT) &&
		sys_lstat64("/object", (darling_stat64_t*)guard) == errno_linux_to_bsd(-EFAULT) &&
		native_path_calls == 0, "inaccessible input and both output layouts remain fault-aware and terminal");
	if (munmap(guard, page))
		abort();
	path_route = DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE;
	char guest_path[16] = "/object"; mutable_guest_path = guest_path;
	check(sys_stat64(guest_path, &wide) == errno_linux_to_bsd(-ELOOP) && strcmp(guest_path, "/changed") == 0 &&
		native_path_calls == 1 && native_path_flags == 0,
		"native stat uses captured path after original memory changes and preserves BSD result");
	mutable_guest_path = NULL;
	expected_path = "relative";
	check(sys_lstat("relative", &legacy) == errno_linux_to_bsd(-ELOOP) && sys_lstat64("relative", &wide) == errno_linux_to_bsd(-ELOOP) &&
		native_path_calls == 3 && native_path_flags == BSD_AT_SYMLINK_NOFOLLOW,
		"explicit native relative lstat keeps existing fstatat final-link flags in both layouts");
	path_route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED; path_error = -EOPNOTSUPP;
	check(sys_stat64("relative", &wide) == errno_linux_to_bsd(-EOPNOTSUPP) && native_path_calls == 3,
		"unqualified selected relative anchor is terminal");
	expected_path = "/object"; path_error = 0;
}

int main(void)
{
	struct stat legacy, old;
	struct stat64 wide, wide_old;
	struct darling_recorded_regular_stat v = values();
	memset(&legacy, 0x6d, sizeof(legacy));
	memset(&wide, 0x6d, sizeof(wide));
	check(darling_recorded_regular_stat_project(&v, &legacy) == 0 &&
		MATCH_COMMON(legacy, v), "legacy projection preserves explicit guest fields and zero reserved fields");
	check(darling_recorded_regular_stat_project64(&v, &wide) == 0 && MATCH_COMMON(wide, v) &&
		wide.st_birthtimespec.tv_sec == v.birth.seconds &&
		wide.st_birthtimespec.tv_nsec == v.birth.nanoseconds,
		"wide projection supplies explicit birth time and zero reserved fields");
	v.inode = UINT64_C(0x100000001);
	memcpy(&old, &legacy, sizeof(old));
	check(darling_recorded_regular_stat_project(&v, &legacy) == -EOVERFLOW &&
		memcmp(&old, &legacy, sizeof(old)) == 0 &&
		darling_recorded_regular_stat_project64(&v, &wide) == 0 && wide.st_ino == v.inode,
		"wide inode is retained and legacy narrowing refuses without publication");
	v = values(); v.present &= ~DARLING_RECORDED_STAT_BIRTH;
	memset(&v.birth, 0, sizeof(v.birth));
	check(darling_recorded_regular_stat_project(&v, &legacy) == 0 &&
		darling_recorded_regular_stat_project64(&v, &wide) == 0 &&
		wide.st_birthtimespec.tv_sec == 0 && wide.st_birthtimespec.tv_nsec == 0,
		"wide layout reports Darwin's zero birth time when the source says unavailable");
	v = values(); v.present &= ~DARLING_RECORDED_STAT_BIRTH;
	refuse_both(v, EINVAL, "unavailable birth time cannot carry an invented timestamp");
	for (uint32_t bit = 1; bit <= DARLING_RECORDED_STAT_FLAGS_GENERATION; bit <<= 1) {
		v = values(); v.present &= ~bit;
		refuse_both(v, ENODATA, "missing source group is not fabricated from zeros");
	}
	v = values(); v.present |= UINT32_C(0x80000000);
	refuse_both(v, EINVAL, "unknown source availability bits refuse");
	v = values(); v.inode = 0; refuse_both(v, EINVAL, "missing logical inode refuses");
	v = values(); v.links = UINT16_MAX + UINT64_C(1); refuse_both(v, EOVERFLOW, "link overflow refuses");
	v = values(); v.size = UINT64_C(1) << 63; refuse_both(v, EOVERFLOW, "size overflow refuses");
	v = values(); v.blocks512 = UINT64_C(1) << 63; refuse_both(v, EOVERFLOW, "block count overflow refuses");
	v = values(); v.block_size = UINT64_C(1) << 31; refuse_both(v, EOVERFLOW, "block size overflow refuses");
	v = values(); v.block_size = 0; refuse_both(v, EINVAL, "invalid zero I/O block size refuses");
	v = values(); v.permissions = 0100000; refuse_both(v, EINVAL, "permissions cannot replace regular-file type");
	v = values(); v.uid = UINT32_MAX; refuse_both(v, EINVAL, "UID sentinel refuses");
	v = values(); v.gid = UINT32_MAX; refuse_both(v, EINVAL, "GID sentinel refuses");
	v = values(); v.change.nanoseconds = 1000000000; refuse_both(v, EINVAL, "invalid nanoseconds refuse");
	v = values(); v.access.nanoseconds = -1; refuse_both(v, EINVAL, "negative nanoseconds refuse");
	v = values(); v.birth.nanoseconds = -1;
	memcpy(&wide_old, &wide, sizeof(wide));
	check(darling_recorded_regular_stat_project(&v, &legacy) == 0 &&
		darling_recorded_regular_stat_project64(&v, &wide) == -EINVAL &&
		memcmp(&wide, &wide_old, sizeof(wide)) == 0, "wide birth validation cannot alter output");
	v = values(); v.links = 0; v.uid = v.gid = 0; v.flags = 0; v.generation = 0;
	check(darling_recorded_regular_stat_project64(&v, &wide) == 0 && MATCH_COMMON(wide, v),
		"explicit zero owner, link and flag values are not missing fields");
	check(darling_recorded_regular_stat_project(NULL, &legacy) == -EFAULT &&
		darling_recorded_regular_stat_project64(&v, NULL) == -EFAULT,
		"null internal storage refuses");
	delivery_controls();
	dispatch_controls();
	source_values = values();
	source_error = 0;
	check(darling_readonly_stat_path_guest("/object", 4096, &legacy) == 0 &&
		MATCH_COMMON(legacy, source_values) &&
		darling_readonly_stat64_path_guest("/object", 4096, &wide) == 0 &&
		MATCH_COMMON(wide, source_values), "both path stat layouts reuse recorded projection");
	memcpy(&wide_old, &wide, sizeof(wide));
	source_error = -EACCES;
	check(darling_readonly_stat64_path_guest("/object", 4096, &wide) == -EACCES &&
		!memcmp(&wide_old, &wide, sizeof(wide)), "path source refusal preserves guest output");
	source_error = 0;
	check(darling_readonly_stat64_path_guest("/object", 4096, NULL) == -EFAULT,
		"path stat uses counted fault-aware guest copyout");
	source_kind = DARLING_RECORDED_KIND_DIRECTORY;
	check(darling_readonly_typed_stat_guest("/object", 4096, 0, &legacy) == 0 &&
		legacy.st_mode == (S_IFDIR | source_values.permissions) && legacy.st_uid == source_values.uid &&
		darling_readonly_typed_stat64_guest("/object", 4096, 0, &wide) == 0 &&
		wide.st_mode == legacy.st_mode && wide.st_ino == legacy.st_ino,
		"both typed layouts project directory mode with shared identity");
	source_kind = DARLING_RECORDED_KIND_SYMLINK;
	check(darling_readonly_typed_stat64_guest("/object", 4096, 2, &wide) == 0 &&
		wide.st_mode == (S_IFLNK | source_values.permissions) &&
		wide.st_ino == source_values.inode && wide.st_rdev == 0,
		"typed symlink projects explicit type without special-device fabrication");
	memcpy(&wide_old, &wide, sizeof(wide));
	source_kind = 99;
	check(darling_readonly_typed_stat64_guest("/object", 4096, 0, &wide) == -EINVAL &&
		!memcmp(&wide_old, &wide, sizeof(wide)), "invalid type never reaches guest copyout");
	source_kind = DARLING_RECORDED_KIND_DIRECTORY;
	source_values.uid = 60010;
	source_values.gid = 60020;
	source_values.permissions = 0700;
	check(darling_development_typed_stat_guest("/home", 4096, 0, &legacy) == 0 &&
		development_calls == 1 && development_policy == 0 && legacy.st_uid == 60010 &&
		legacy.st_gid == 60020 && legacy.st_mode == (S_IFDIR | 0700) &&
		darling_development_typed_stat64_guest("/home", 4096, 2, &wide) == 0 &&
		development_calls == 2 && development_policy == 2 && wide.st_uid == legacy.st_uid &&
		wide.st_gid == legacy.st_gid && wide.st_mode == legacy.st_mode && wide.st_ino == legacy.st_ino,
		"development attachment delivers recorded directory ownership through both layouts");
	memcpy(&wide_old, &wide, sizeof(wide));
	source_error = -ESTALE;
	check(darling_development_typed_stat64_guest("/home", 4096, 0, &wide) == -ESTALE &&
		development_calls == 3 && !memcmp(&wide_old, &wide, sizeof(wide)),
		"stale development attachment preserves guest output");
	source_error = 0;
	source_values = values();
	path_dispatch_controls();
	printf("recorded stat projection and delivery: %u checks, %u failures\n", checks, failures);
	return failures ? 1 : 0;
}
