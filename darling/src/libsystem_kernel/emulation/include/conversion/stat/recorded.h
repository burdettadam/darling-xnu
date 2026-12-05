#ifndef DARLING_RECORDED_REGULAR_STAT_H
#define DARLING_RECORDED_REGULAR_STAT_H

#include <stdint.h>
#include <darling/emulation/conversion/stat/types.h>

/* Trusted internal projection input. Availability is explicit, not inferred
 * from zero values. No public syscall, authority lookup, native-to-guest
 * identity mapping, timestamp policy or guest-memory access occurs here. */
#define DARLING_RECORDED_STAT_IDENTITY UINT32_C(1)
#define DARLING_RECORDED_STAT_CORE UINT32_C(2)
#define DARLING_RECORDED_STAT_TIMES UINT32_C(4)
#define DARLING_RECORDED_STAT_ALLOCATION UINT32_C(8)
#define DARLING_RECORDED_STAT_FLAGS_GENERATION UINT32_C(16)
#define DARLING_RECORDED_STAT_BIRTH UINT32_C(32)
#define DARLING_RECORDED_STAT_BASE UINT32_C(31)
#define DARLING_RECORDED_STAT_ALL UINT32_C(63)

struct darling_recorded_stat_time {
	int64_t seconds;
	int32_t nanoseconds;
};

struct darling_recorded_regular_stat {
	uint32_t present;
	int32_t device;
	uint64_t inode, links, size, blocks512, block_size;
	uint32_t uid, gid, permissions, flags, generation;
	struct darling_recorded_stat_time access, modification, change, birth;
};

/* Only regular-file projections. Both arguments are valid trusted internal
 * storage (null is refused); no field is synthesized for missing metadata.
 * The legacy inode layout does not require birth time; the wide layout does.
 * The caller must supply policy-selected guest fields, not the inert pipe
 * or arbitrary native ownership/identity. Negative Linux errno on failure
 * leaves output unchanged; successful outputs zero reserved fields/padding.
 * This does not provide public stat errno precedence or copyout semantics. */
int darling_recorded_regular_stat_project(const struct darling_recorded_regular_stat* values,
	struct stat* output);
int darling_recorded_regular_stat_project64(const struct darling_recorded_regular_stat* values,
	darling_stat64_t* output);

#endif
