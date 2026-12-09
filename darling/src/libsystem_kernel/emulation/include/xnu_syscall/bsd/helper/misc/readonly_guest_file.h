/* Internal helpers for the opt-in public file-metadata candidate. */
#ifndef DARLING_READONLY_GUEST_FILE_H
#define DARLING_READONLY_GUEST_FILE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef long (*darling_native_open_bsd_fn)(int directory, const char* captured_path,
	int flags, unsigned int mode, bool cancelable);
long darling_readonly_open_dispatch_bsd(int directory, const char* path, size_t page_size,
	int flags, unsigned int mode, bool cancelable, darling_native_open_bsd_fn native_open);

/* An explicit Legacy selection invokes the original native descriptor-number
 * API before capture. After Managed selection, callbacks receive the retained
 * object except for explicitly per-slot operations.
 * Every callback and public result is in BSD errno space. No Managed operation
 * here copies file data or acknowledges a caller-reported transfer count. */
typedef long (*darling_native_descriptor_bsd_fn)(int descriptor, void* context);
enum darling_readonly_fd_operation {
	DARLING_READONLY_FD_NATIVE_ONLY,
	DARLING_READONLY_FD_GET_STATUS,
	DARLING_READONLY_FD_SET_STATUS,
	DARLING_READONLY_FD_DUP_CLOEXEC,
	DARLING_READONLY_FD_GET_DESCRIPTOR_FLAGS,
	DARLING_READONLY_FD_SET_DESCRIPTOR_FLAGS,
};
long darling_readonly_descriptor_dispatch_bsd(int descriptor,
	enum darling_readonly_fd_operation operation, long argument,
	darling_native_descriptor_bsd_fn native_call, void* context);
long darling_readonly_dup2_dispatch_bsd(int source, int destination,
	darling_native_descriptor_bsd_fn native_call, void* context);
typedef long long (*darling_native_seek_bsd_fn)(int descriptor, long long offset, int origin);
long long darling_readonly_seek_dispatch_bsd(int descriptor, long long offset, int origin,
	darling_native_seek_bsd_fn native_seek);

#endif
