/* Dormant public pathname queries; access never grants an open or execution. */
#ifndef DARLING_READONLY_GUEST_PATH_H
#define DARLING_READONLY_GUEST_PATH_H

#include <stddef.h>

typedef long (*darling_native_readlinkat_bsd_fn)(int, const char*, char*, size_t);
typedef long (*darling_native_faccessat_bsd_fn)(int, const char*, int, int);

long darling_readonly_readlink_dispatch_bsd(int directory, const char* path, size_t page_size,
	char* output, size_t count, darling_native_readlinkat_bsd_fn native_readlink);
long darling_readonly_access_dispatch_bsd(int directory, const char* path, size_t page_size,
	int mode, int flags, darling_native_faccessat_bsd_fn native_access);

#endif
