#ifndef DARLING_RECORDED_REGULAR_STAT_H
#define DARLING_RECORDED_REGULAR_STAT_H

#include <stdint.h>
#include <darling/emulation/conversion/stat/types.h>

/* Trusted internal projection input. Availability is explicit, not inferred
 * from zero values. No public syscall, authority lookup, native-to-guest
 * identity mapping, timestamp policy or guest-memory access occurs here. */
#include <darlingserver/recorded-regular-stat.h>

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
