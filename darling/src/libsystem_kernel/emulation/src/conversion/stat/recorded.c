/* Use the same Darwin public layout selection as conversion/stat/common.c. */
#if !defined(__aarch64__) && !defined(__arm64__)
#define _DARWIN_NO_64_BIT_INODE
#endif
#include <sys/stat.h>
#include <darling/emulation/conversion/stat/recorded.h>
#include <darling/emulation/conversion/duct_errno.h>

static int check_time(struct darling_recorded_stat_time time, unsigned width)
{
	if (time.nanoseconds < 0 || time.nanoseconds >= 1000000000)
		return -LINUX_EINVAL;
	if (width == 4 && (time.seconds < INT32_MIN || time.seconds > INT32_MAX))
		return -LINUX_EOVERFLOW;
	return 0;
}

static int validate(const struct darling_recorded_regular_stat* v,
	unsigned inode_width, unsigned time_width, int wide)
{
	if (!v)
		return -LINUX_EFAULT;
	// Darwin stat(2) specifies a zero birth time when the filesystem does
	// not provide one. Keep absence explicit in the transport; do not derive
	// a synthetic value from ctime.
	uint32_t required = DARLING_RECORDED_STAT_BASE;
	if (v->present & ~DARLING_RECORDED_STAT_ALL)
		return -LINUX_EINVAL;
	if ((v->present & required) != required)
		return -LINUX_ENODATA;
	if (!(v->present & DARLING_RECORDED_STAT_BIRTH) &&
		(v->birth.seconds || v->birth.nanoseconds))
		return -LINUX_EINVAL;
	if (!v->inode || v->permissions > 07777 || v->uid == UINT32_MAX ||
		v->gid == UINT32_MAX || !v->block_size)
		return -LINUX_EINVAL;
	if ((inode_width == 4 && v->inode > UINT32_MAX) || v->links > UINT16_MAX ||
		v->size > INT64_MAX || v->blocks512 > INT64_MAX || v->block_size > INT32_MAX)
		return -LINUX_EOVERFLOW;
	int result = check_time(v->access, time_width);
	if (!result) result = check_time(v->modification, time_width);
	if (!result) result = check_time(v->change, time_width);
	if (!result && wide && (v->present & DARLING_RECORDED_STAT_BIRTH))
		result = check_time(v->birth, time_width);
	return result;
}

#define ASSIGN_TIME(dst, src) do { \
	(dst).tv_sec = (src).seconds; \
	(dst).tv_nsec = (src).nanoseconds; \
} while (0)

/* Identity, owner, mode, link count and generation are supplied by guest
 * policy, never native pipe status or calling-process IDs. Regular files
 * have no special-device number; reserved storage is explicitly zeroed. */
#define PROJECT_COMMON(dst, v, type) do { \
	(dst).st_dev = (v)->device; \
	(dst).st_ino = (v)->inode; \
	(dst).st_mode = (type) | (v)->permissions; \
	(dst).st_nlink = (v)->links; \
	(dst).st_uid = (v)->uid; \
	(dst).st_gid = (v)->gid; \
	(dst).st_size = (v)->size; \
	(dst).st_blocks = (v)->blocks512; \
	(dst).st_blksize = (v)->block_size; \
	(dst).st_flags = (v)->flags; \
	(dst).st_gen = (v)->generation; \
	ASSIGN_TIME((dst).st_atimespec, (v)->access); \
	ASSIGN_TIME((dst).st_mtimespec, (v)->modification); \
	ASSIGN_TIME((dst).st_ctimespec, (v)->change); \
} while (0)

static int project64(const struct darling_recorded_regular_stat* v, unsigned int type,
	darling_stat64_t* output)
{
	if (!output)
		return -LINUX_EFAULT;
	darling_stat64_t candidate;
	int result = validate(v, sizeof(candidate.st_ino), sizeof(candidate.st_atimespec.tv_sec), 1);
	if (result)
		return result;
	__builtin_memset(&candidate, 0, sizeof(candidate));
	PROJECT_COMMON(candidate, v, type);
	ASSIGN_TIME(candidate.st_birthtimespec, v->birth);
	__builtin_memcpy(output, &candidate, sizeof(candidate));
	return 0;
}

static int project(const struct darling_recorded_regular_stat* v, unsigned int type,
	struct stat* output)
{
#if defined(__aarch64__) || defined(__arm64__)
	return project64(v, type, output);
#else
	if (!output)
		return -LINUX_EFAULT;
	struct stat candidate;
	int result = validate(v, sizeof(candidate.st_ino), sizeof(candidate.st_atimespec.tv_sec), 0);
	if (result)
		return result;
	__builtin_memset(&candidate, 0, sizeof(candidate));
	PROJECT_COMMON(candidate, v, type);
	__builtin_memcpy(output, &candidate, sizeof(candidate));
	return 0;
#endif
}

static unsigned int recorded_type(uint32_t kind)
{
	switch (kind) {
	case DARLING_RECORDED_KIND_REGULAR: return S_IFREG;
	case DARLING_RECORDED_KIND_DIRECTORY: return S_IFDIR;
	case DARLING_RECORDED_KIND_SYMLINK: return S_IFLNK;
	default: return 0;
	}
}

int darling_recorded_regular_stat_project(const struct darling_recorded_regular_stat* v,
	struct stat* output)
{
	return project(v, S_IFREG, output);
}

int darling_recorded_regular_stat_project64(const struct darling_recorded_regular_stat* v,
	darling_stat64_t* output)
{
	return project64(v, S_IFREG, output);
}

int darling_recorded_path_stat_project(const struct darling_recorded_path_stat* v,
	struct stat* output)
{
	if (!v || !output)
		return -LINUX_EFAULT;
	unsigned int type = recorded_type(v->kind);
	return type ? project(&v->fields, type, output) : -LINUX_EINVAL;
}

int darling_recorded_path_stat_project64(const struct darling_recorded_path_stat* v,
	darling_stat64_t* output)
{
	if (!v || !output)
		return -LINUX_EFAULT;
	unsigned int type = recorded_type(v->kind);
	return type ? project64(&v->fields, type, output) : -LINUX_EINVAL;
}
