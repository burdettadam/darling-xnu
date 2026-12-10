/* Selected filesystem metadata is projected from its authority, not from the
 * native descriptor that carries a retained logical object. */
#ifndef DARLING_READONLY_GUEST_STATFS_H
#define DARLING_READONLY_GUEST_STATFS_H

#include <stddef.h>
#include <darling/emulation/conversion/stat/common.h>

typedef long (*darling_native_statfs_bsd_fn)(const char*, struct bsd_statfs*);
typedef long (*darling_native_statfs64_bsd_fn)(const char*, struct bsd_statfs64*);
typedef long (*darling_native_fstatfs_bsd_fn)(int, struct bsd_statfs*);
typedef long (*darling_native_fstatfs64_bsd_fn)(int, struct bsd_statfs64*);

long darling_readonly_statfs_dispatch_bsd(const char* path, size_t native_page_size,
	struct bsd_statfs* output, darling_native_statfs_bsd_fn native_statfs);
long darling_readonly_statfs64_dispatch_bsd(const char* path, size_t native_page_size,
	struct bsd_statfs64* output, darling_native_statfs64_bsd_fn native_statfs);
long darling_readonly_fstatfs_dispatch_bsd(int descriptor, struct bsd_statfs* output,
	darling_native_fstatfs_bsd_fn native_statfs);
long darling_readonly_fstatfs64_dispatch_bsd(int descriptor, struct bsd_statfs64* output,
	darling_native_fstatfs64_bsd_fn native_statfs);

#endif
