/* Internal, counted copies within the current native process. */
#ifndef DARLING_EMULATION_USER_MEMORY_H
#define DARLING_EMULATION_USER_MEMORY_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Return the number of bytes transferred, including a positive short count,
 * or negative Linux errno when no bytes were transferred. These helpers use
 * one native process_vm operation and never retry or fall back to memcpy.
 * Transfers are not atomic; a short result has already changed a prefix of
 * the destination. The caller owns the trusted side and both ranges must not
 * overlap. No permission probe precedes the actual transfer.
 *
 * Zero length returns zero without accessing either address. A length that
 * cannot fit a native signed long returns -EINVAL; a wrapping address range
 * returns -EFAULT. Other faults and native failures retain their Linux errno.
 * These are memory primitives, not Darwin syscall or cancellation contracts.
 */
long darling_copyin_counted(void* trusted_destination, const void* guest_source,
	size_t count);
long darling_copyout_counted(void* guest_destination, const void* trusted_source,
	size_t count);

/* Acquire a NUL-terminated guest string into trusted storage. Capacity includes
 * its terminator; success returns its length excluding NUL. The caller supplies
 * the actual native page size (a nonzero power of two representable as long).
 * Distinct page-bounded copies stop at the first copied NUL. A short copy is
 * accepted only if its prefix contains NUL; otherwise return -EFAULT without
 * retry. No terminator within capacity returns -ENAMETOOLONG (also for zero
 * capacity). Invalid page size or unrepresentable capacity returns -EINVAL;
 * wrapping declared ranges return -EFAULT before copying. Other native errors
 * propagate unchanged. The trusted buffer may contain a prefix on failure;
 * source changes across copies are not atomic. Ranges must not overlap. */
long darling_copyinstr(char* trusted_destination, const char* guest_source,
	size_t capacity, size_t native_page_size);

/* Complete-object callers keep their Boolean result. Failure is not rollback:
 * a positive short transfer may already have changed a destination prefix. */
static inline bool darling_copyin_complete(void* destination, const void* source,
	size_t count)
{
	long transferred = darling_copyin_counted(destination, source, count);
	return transferred >= 0 && (size_t)transferred == count;
}

static inline bool darling_copyout_complete(void* destination, const void* source,
	size_t count)
{
	long transferred = darling_copyout_counted(destination, source, count);
	return transferred >= 0 && (size_t)transferred == count;
}

#ifdef __cplusplus
}
#endif

#endif
