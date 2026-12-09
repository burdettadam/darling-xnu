/* Internal dispatch for the isolated startup-owned pipe profile. */
#ifndef DARLING_OWNED_PIPE_H
#define DARLING_OWNED_PIPE_H

#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_guest_file.h>

enum darling_owned_pipe_operation {
	DARLING_OWNED_PIPE_OBJECT,
	DARLING_OWNED_PIPE_DUP,
	DARLING_OWNED_PIPE_DUP_CLOEXEC,
	DARLING_OWNED_PIPE_GET_DESCRIPTOR_FLAGS,
	DARLING_OWNED_PIPE_SET_DESCRIPTOR_FLAGS,
	DARLING_OWNED_PIPE_UNSUPPORTED,
};

/* Legacy invokes the original callback before allocating an alias. Selected
 * object operations invoke it only on a retained, positively admitted endpoint.
 * Slot flags address the original alias; close uses the existing native close. */
long darling_owned_pipe_dispatch_bsd(int descriptor,
	enum darling_owned_pipe_operation operation, long argument,
	darling_native_descriptor_bsd_fn native_call, void* context);
long darling_owned_pipe_dup2_bsd(int source, int destination,
	darling_native_descriptor_bsd_fn native_call, void* context);
long long darling_owned_pipe_seek_bsd(int descriptor, long long offset, int origin,
	darling_native_seek_bsd_fn native_seek);

#endif
