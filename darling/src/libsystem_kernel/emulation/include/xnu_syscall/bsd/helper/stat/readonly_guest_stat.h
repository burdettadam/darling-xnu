/* Private selected regular-file stat delivery. No public syscall routing. */
#ifndef DARLING_READONLY_GUEST_STAT_H
#define DARLING_READONLY_GUEST_STAT_H

#include <darling/emulation/conversion/stat/types.h>

struct darling_readonly_operand;
struct bpf_stat_snapshot;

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

/* Dormant descriptor dispatcher for an explicitly selected caller. Capture and
 * classify the fd once, then retain it for either route. Native callbacks use
 * only the retained fd and immutable BPF identity snapshot, and return negative
 * Linux errno. They must honor a BPF snapshot or refuse it; they must not
 * look up BPF identity by descriptor number. They are responsible for native
 * ABI conversion and guest copyout. A NULL callback refuses the
 * native route with -EOPNOTSUPP. A failed classification or managed operation
 * is terminal, never native fallback. The dispatcher always releases its
 * retained operand. Public wrappers remain unchanged. */
typedef int (*darling_native_stat_guest_fn)(int retained_fd,
	const struct bpf_stat_snapshot* snapshot, struct stat* output);
typedef int (*darling_native_stat64_guest_fn)(int retained_fd,
	const struct bpf_stat_snapshot* snapshot, darling_stat64_t* output);

int darling_readonly_fstat_dispatch(int fd, struct stat* output,
	darling_native_stat_guest_fn native_stat);
int darling_readonly_fstat64_dispatch(int fd, darling_stat64_t* output,
	darling_native_stat64_guest_fn native_stat);

#endif
