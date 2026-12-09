#ifndef DARLING_READONLY_GUEST_CWD_H
#define DARLING_READONLY_GUEST_CWD_H

#include <stddef.h>
#include <stdint.h>

typedef long (*darling_native_chdir_bsd_fn)(const char* path);

/* Fault-aware capture followed by one authenticated cwd operation. Native
 * callbacks receive the retained pathname and already return BSD errno.
 * THREAD_CLEAR accepts NULL and does not access guest memory. */
long darling_readonly_chdir_dispatch_bsd(const char* path, size_t native_page_size,
	uint32_t operation, darling_native_chdir_bsd_fn native_chdir);

typedef long (*darling_native_fchdir_bsd_fn)(int descriptor);
/* Selected descriptor changes use the single transport-owned SCM_RIGHTS
 * input and retained-directory publication. Legacy keeps its original slot
 * callback; no failed managed change permits native fallback. */
long darling_readonly_fchdir_dispatch_bsd(int descriptor, uint32_t operation,
	darling_native_fchdir_bsd_fn native_fchdir);

#endif
