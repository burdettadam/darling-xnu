/* Private selected regular-file stat delivery. No public syscall routing. */
#ifndef DARLING_READONLY_GUEST_STAT_H
#define DARLING_READONLY_GUEST_STAT_H

#include <darling/emulation/conversion/stat/types.h>

struct darling_readonly_operand;

/* Operand is trusted internal storage and retains the classified descriptor.
 * Fetch one authenticated metadata tuple, project to the selected ABI in
 * private storage, then copy exactly one complete object to guest memory.
 * Source and conversion errors never copy; a short copy returns -EFAULT
 * without retry or rollback of its already written prefix. Negative Linux
 * errno throughout. Neither helper selects a native fallback. */
int darling_readonly_regular_stat_guest(const struct darling_readonly_operand* operand,
	struct stat* output);
int darling_readonly_regular_stat64_guest(const struct darling_readonly_operand* operand,
	darling_stat64_t* output);

#endif
