#ifndef VCHROOT_OBJECT_GUEST_STAT_H
#define VCHROOT_OBJECT_GUEST_STAT_H

#include <stdint.h>
#include <time.h>

/* Native fixture storage for the fields written by the actual converters.
 * The two public conversion bodies are exercised; this is not a Darwin ABI
 * layout test. Native struct stat remains separate in the fixture process. */
#define VCHROOT_OBJECT_STAT_FIELDS \
    uint64_t st_dev, st_ino, st_nlink; \
    uint32_t st_mode, st_uid, st_gid; \
    uint64_t st_rdev; \
    int64_t st_size, st_blksize, st_blocks; \
    struct timespec st_atimespec, st_mtimespec, st_ctimespec, st_birthtimespec; \
    uint32_t st_flags

struct vch_guest_stat { VCHROOT_OBJECT_STAT_FIELDS; };
struct vch_guest_stat64 { VCHROOT_OBJECT_STAT_FIELDS; };
#undef VCHROOT_OBJECT_STAT_FIELDS

long sys_stat(const char*, struct vch_guest_stat*);
long sys_stat64(const char*, struct vch_guest_stat64*);
long sys_lstat(const char*, struct vch_guest_stat*);
long sys_lstat64(const char*, struct vch_guest_stat64*);
long sys_fstatat(int, const char*, struct vch_guest_stat*, int);
long sys_fstatat64(int, const char*, struct vch_guest_stat64*, int);
long sys_fstat(int, struct vch_guest_stat*);
long sys_fstat64(int, struct vch_guest_stat64*);

#endif
