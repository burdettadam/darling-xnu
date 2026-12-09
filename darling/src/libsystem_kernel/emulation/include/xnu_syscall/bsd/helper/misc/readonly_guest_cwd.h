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

#endif
