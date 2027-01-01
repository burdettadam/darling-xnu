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
	DARLING_OWNED_PIPE_WRITE,
	DARLING_OWNED_PIPE_MANAGED_ONLY,
	DARLING_OWNED_PIPE_READ,
	DARLING_SESSION_RECORD_LOCK,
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

/* The composed profile uses the same capture, alias and slot operations, but
 * additionally admits the classifier's regular-file lease route, and typed
 * directory leases only in the directory profile. Object
 * callbacks for that route receive the retained lease, never its inert native
 * pipe. A missing managed callback refuses an object operation; the common
 * alias/flag operations require no logical-file callback. */
struct darling_readonly_operand;
typedef long (*darling_managed_descriptor_bsd_fn)(
	const struct darling_readonly_operand* operand, void* context);
long darling_owned_descriptor_dispatch_bsd(int descriptor,
	enum darling_owned_pipe_operation operation, long argument,
	darling_native_descriptor_bsd_fn native_call,
	darling_managed_descriptor_bsd_fn managed_call, void* context);
long darling_owned_descriptor_dup2_bsd(int source, int destination,
	darling_native_descriptor_bsd_fn native_call, void* context);
long long darling_owned_descriptor_seek_bsd(int descriptor, long long offset, int origin,
	darling_native_seek_bsd_fn native_seek);

#endif
