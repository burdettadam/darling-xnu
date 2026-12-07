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
#include <darling/emulation/xnu_syscall/bsd/helper/bpf/bpf_device.h>

_Static_assert(sizeof(struct stat) == 120 && sizeof(struct stat64) == 144,
	"selected x86_64 legacy and wide public stat layouts");
_Static_assert(sizeof(((struct stat*)0)->st_ino) == 4 &&
	sizeof(((struct stat64*)0)->st_ino) == 8 &&
	sizeof(((struct stat*)0)->st_nlink) == 2 &&
	sizeof(((struct stat*)0)->st_atimespec.tv_sec) == 8,
	"selected public field widths");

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
static int capture_error, adopt_error, native_error, capture_bpf;
static unsigned captures, adoptions, releases, native_calls;
static uint32_t captured_route;
static const struct darling_readonly_operand* live_operand;

/* Controlled capture and authentication boundaries. The retained-fd adapter
 * and actual cookie capture are exercised independently in their own suites. */
long bpf_device_capture_stat(int fd, struct bpf_stat_snapshot* snapshot)
{
	++captures;
	if (fd != 19 || !snapshot || live_operand)
		abort();
	if (capture_error)
		return capture_error;
	*snapshot = (struct bpf_stat_snapshot){ .is_bpf = capture_bpf,
		.mode = capture_bpf ? 0020600 : 0, .rdev = capture_bpf ? 17 : 0 };
	return 27;
}

int darling_readonly_adopt_retained(int* owned_fd, struct darling_readonly_operand* operand)
{
	++adoptions;
	if (!owned_fd || *owned_fd != 27 || operand->fd != -1 ||
		operand->route != UINT32_MAX || live_operand)
		abort();
	*owned_fd = -1;
	if (adopt_error)
		return adopt_error;
	operand->fd = 27;
	operand->route = captured_route;
	live_operand = operand;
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
static int native_legacy(int fd, const struct bpf_stat_snapshot* snapshot, struct stat* output)
{
	++native_calls;
	if (!live_operand || fd != 27 || fd != live_operand->fd ||
		live_operand->route != DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE || !output ||
		!snapshot || snapshot->is_bpf != capture_bpf ||
		snapshot->mode != (capture_bpf ? 0020600u : 0u) ||
		snapshot->rdev != (capture_bpf ? 17 : 0))
		abort();
	return native_error;
}

static int native_wide(int fd, const struct bpf_stat_snapshot* snapshot, struct stat64* output)
{
	++native_calls;
	if (!live_operand || fd != 27 || fd != live_operand->fd ||
		live_operand->route != DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE || !output ||
		!snapshot || snapshot->is_bpf != capture_bpf ||
		snapshot->mode != (capture_bpf ? 0020600u : 0u) ||
		snapshot->rdev != (capture_bpf ? 17 : 0))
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
	check(adoptions == 9, "only successful captures transfer exactly one alias");
	captured_route = DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE;
	capture_bpf = 1;
	native_error = 0;
	check(darling_readonly_fstat_dispatch(19, &legacy, native_legacy) == 0 &&
		darling_readonly_fstat64_dispatch(19, &wide, native_wide) == 0 &&
		captures == 12 && adoptions == 11 && releases == 11 &&
		native_calls == 4 && !live_operand,
		"authenticated native callbacks receive the retained BPF snapshot for both ABIs");
	check(darling_readonly_fstat64_dispatch(19, &wide, NULL) == -EOPNOTSUPP &&
		captures == 13 && adoptions == 12 && releases == 12 &&
		native_calls == 4 && !live_operand,
		"missing BPF-aware callback fails closed");
	captured_route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
	check(darling_readonly_fstat_dispatch(19, &legacy, native_legacy) == -EBADMSG &&
		captures == 14 && adoptions == 13 && releases == 13 &&
		native_calls == 4 && source_calls == 5 && copy_calls == prior_copies && !live_operand,
		"BPF snapshot cannot override the authenticated managed route");
	adopt_error = -EACCES;
	check(darling_readonly_fstat64_dispatch(19, &wide, native_wide) == -EACCES &&
		captures == 15 && adoptions == 14 && releases == 13 &&
		native_calls == 4 && source_calls == 5 && copy_calls == prior_copies && !live_operand,
		"authentication refusal is terminal even with a BPF identity");
	adopt_error = 0;
	capture_error = -EOPNOTSUPP;
	check(darling_readonly_fstat_dispatch(19, &legacy, native_legacy) == -EOPNOTSUPP &&
		captures == 16 && adoptions == 14 && releases == 13 &&
		native_calls == 4 && source_calls == 5 && copy_calls == prior_copies && !live_operand,
		"unrecognized packet capture cannot enter classification or delivery");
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
	printf("recorded stat projection and delivery: %u checks, %u failures\n", checks, failures);
	return failures ? 1 : 0;
}
