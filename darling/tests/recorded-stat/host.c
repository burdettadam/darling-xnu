/* Selected public declarations on Linux x86_64; not a guest syscall ABI run. */
#include <sys/stat.h>
#include <darling/emulation/conversion/stat/recorded.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <stddef.h>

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
	printf("recorded stat projection: %u checks, %u failures\n", checks, failures);
	return failures ? 1 : 0;
}
