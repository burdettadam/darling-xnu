/* Dormant internal adapter for the selected read-only filesystem transport.
 * No public syscall or Darwin descriptor ABI is activated by this interface. */
#ifndef DARLING_READONLY_DESCRIPTOR_H
#define DARLING_READONLY_DESCRIPTOR_H

#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>
#include <darlingserver/readonly-filesystem-protocol.h>
#include <darlingserver/recorded-regular-stat.h>
#include <darlingserver/recorded-statfs.h>

#ifdef __cplusplus
extern "C" {
#endif

/* A single owner of a real native descriptor, never a server numeric handle.
 * Initialize before acquisition; do not copy, concurrently mutate or close fd
 * independently. Keep this operand alive through classification and dispatch.
 * A native route must use this retained fd, never the original descriptor
 * number. Release after either native or managed dispatch. */
struct darling_readonly_operand {
	int fd;
	uint32_t route;
};
#define DARLING_READONLY_OPERAND_INITIALIZER { -1, UINT32_MAX }

struct darling_readonly_metadata {
	uint32_t kind, uid, gid, mode;
	uint64_t size, links, content_revision;
};

struct darling_readonly_description {
	struct darling_readonly_metadata metadata;
	uint64_t offset;
	uint32_t access, flags;
};

/* All errors are negative Linux errno, for conversion by a later public
 * wrapper. Errors are terminal: in particular ENXIO/EBADF/unsupported/transport
 * failure never permits native fallback. Except for the explicitly named
 * *_guest path or destination below, caller storage is trusted, valid internal
 * memory; other entry points are not guest copyin/copyout boundaries.
 * Successful calls alone publish outputs. Acquire/open require an empty
 * operand. A returned operand always owns a close-on-exec native descriptor.
 */
int darling_readonly_probe(void);
int darling_readonly_acquire(int fd, struct darling_readonly_operand* operand);
/* Separately negotiated descriptor routing for the opt-in public-open
 * candidate. Legacy selection is an explicit Server result. The original
 * managed-only adapter above keeps its existing capability contract. */
int darling_readonly_acquire_dispatch(int fd, struct darling_readonly_operand* operand);
/* Capture once at the requested minimum for an admitted CLOEXEC duplication.
 * The caller may transfer this owned alias directly after classification. */
int darling_readonly_acquire_dispatch_minimum(int fd, int minimum,
	struct darling_readonly_operand* operand);
/* Appended typed classification for ordinary owned pipe endpoints. The
 * descriptor sent by the transport is captured by SCM_RIGHTS. Object
 * operations use acquire_owned_pipe, retaining their own local alias through
 * the operation; descriptor-flag operations still address the original slot. */
int darling_readonly_classify_owned_pipe(int fd, uint32_t* route, uint32_t* access);
int darling_readonly_acquire_owned_pipe(int fd, int minimum,
	struct darling_readonly_operand* operand);
/* The appended directory contract retains the older classifiers unchanged.
 * Managed kind/access identify a regular or directory lease; ordinary owned
 * pipes keep their explicit route and endpoint direction. */
int darling_readonly_classify_node(int fd, uint32_t* route, uint32_t* kind, uint32_t* access);
int darling_readonly_acquire_node(int fd, int minimum, struct darling_readonly_operand* operand,
	uint32_t* kind);
/* Direct descriptor arguments are captured by the single SCM_RIGHTS request,
 * avoiding a preliminary local alias that would consume an open result slot.
 * Absolute/AT_FDCWD callers use open_node_path and do not inspect a dirfd. */
int darling_readonly_open_node_path(const char* path, size_t length,
	uint32_t final_symlink, uint32_t options, struct darling_readonly_operand* operand,
	struct darling_readonly_metadata* metadata);
int darling_readonly_open_node_at(int directory, const char* path, size_t length,
	uint32_t final_symlink, uint32_t options, struct darling_readonly_operand* operand,
	struct darling_readonly_metadata* metadata);
int darling_readonly_node_stat(const struct darling_readonly_operand* operand,
	struct darling_recorded_path_stat* output);
/* Resolve an already captured name in the selected managed namespace.
 * Absolute names ignore directory. A route change must never fall back. */
#if defined(DARLING_TEST_PUBLIC_DIRECTORY) && !defined(VARIANT_DYLD)
__attribute__((visibility("hidden")))
int darling_managed_at_stat(int directory, const char* captured, size_t length,
	int flags, struct darling_recorded_path_stat* values);
#endif
int darling_readonly_stat_at(int directory, const char* path, size_t length,
	uint32_t final_symlink, struct darling_recorded_path_stat* output);
/* Captured paths are internal bytes; only output is guest storage. Zero count
 * still resolves the final link. A short output copy reports EFAULT, retaining
 * any written prefix. No NUL is appended and no descriptor/cursor is changed.
 * Counts above the representable signed result range are rejected before
 * narrowing the otherwise bounded transport request. */
long darling_readonly_readlink_path_guest(const char* path, size_t length, char* output, size_t count);
long darling_readonly_readlink_at_guest(int directory, const char* path, size_t length,
	char* output, size_t count);
/* The explicit credential basis applies to traversal and final access. These
 * queries do not mint a description or authorize a subsequent open/exec. */
int darling_readonly_access_path(const char* path, size_t length, uint32_t mode,
	uint32_t credential_basis, uint32_t final_symlink);
int darling_readonly_access_at(int directory, const char* path, size_t length, uint32_t mode,
	uint32_t credential_basis, uint32_t final_symlink);
/* Prepare an ordinary executable's immutable bytes from an already captured
 * selected pathname. The returned descriptor is an owned read-only, sealed,
 * CLOEXEC source, not a managed data lease. Initialize *image_fd to -1; both
 * outputs remain unchanged on failure. Preparation creates no exec attempt,
 * changes no identity and alone does not enable the public execve route. The
 * caller owns closing it or transferring it into a later exec contract. */
int darling_readonly_prepare_exec(const char* path, size_t length,
	int* image_fd, uint64_t* image_size);
/* Public selected exec requires a separately advertised replacement contract.
 * This checks current capability only; preparation and checkout still validate
 * the caller, image source and exact transition independently. */
int darling_readonly_exec_probe(void);
int darling_readonly_descriptor_cwd(int descriptor, uint32_t operation);
/* Fetch and validate an authority-owned, NUL-terminated directory path before
 * counted delivery to the guest's MAXPATHLEN buffer. A short copy returns
 * EFAULT without rolling back the written prefix. No host fd path is used. */
int darling_readonly_descriptor_path_guest(const struct darling_readonly_operand* operand, char* output);
int darling_readonly_get_node_status_flags(const struct darling_readonly_operand* operand, int* flags);
int darling_readonly_set_node_status_flags(const struct darling_readonly_operand* operand, int flags);
int darling_readonly_open_absolute(const char* path, size_t length,
	struct darling_readonly_operand* operand, struct darling_readonly_metadata* metadata);
/* The original open follows the final symlink through its unchanged RPC. This
 * separately negotiated private entry accepts only FINAL_SYMLINK_FOLLOW or
 * FINAL_SYMLINK_REJECT. Reject applies only to the final component; it does not
 * prevent prefix-symlink traversal. No public open flags are accepted here. */
int darling_readonly_open_absolute_policy(const char* path, size_t length, uint32_t final_symlink,
	struct darling_readonly_operand* operand, struct darling_readonly_metadata* metadata);
/* Already selected Managed open, with absolute or authenticated cwd-relative
 * captured bytes. Successful output always owns a CLOEXEC native lease. */
int darling_readonly_open_cwd(const char* path, size_t length, uint32_t final_symlink,
	struct darling_readonly_operand* operand, struct darling_readonly_metadata* metadata);
/* Acquire a NUL-terminated guest pathname before any RPC, using the caller's
 * actual native page size. Only path is untrusted; operand/metadata remain
 * trusted internal storage. Empty paths return -ENOENT. The existing private
 * absolute-path, final-symlink and PATH_CAPACITY limits otherwise apply. No
 * public open flags, relative routing or syscall entry point are activated. */
int darling_readonly_open_absolute_policy_guest(const char* path, size_t native_page_size,
	uint32_t final_symlink, struct darling_readonly_operand* operand,
	struct darling_readonly_metadata* metadata);
/* Dormant admission for an already-selected absolute regular-file path.
 * Accept only BSD O_RDONLY|O_CLOEXEC with optional O_NOFOLLOW. Other flag
 * combinations are unsupported, including removal of CLOEXEC before guest
 * inheritance is qualified. Acquire into private storage and apply the guest
 * descriptor limit to the received fd before publishing either output.
 * Errors use negative Linux errno; no routing decision or fallback is made. */
int darling_readonly_open_absolute_flags_guest(const char* path, size_t native_page_size,
	int flags, struct darling_readonly_operand* operand, struct darling_readonly_metadata* metadata);
void darling_readonly_release(struct darling_readonly_operand* operand);

/* Each read is one bounded server operation, at most READ_LIMIT bytes. There
 * is no client cursor, chunk/retry loop, cancellation or public memory-fault
 * contract. A transport failure may follow a committed sequential operation;
 * it must not be retried. Read-at preserves the shared server cursor. */
long darling_readonly_read(const struct darling_readonly_operand* operand,
	void* destination, size_t count);
long darling_readonly_read_at(const struct darling_readonly_operand* operand,
	void* destination, size_t count, int64_t offset);

/* One bounded positional operation followed by counted guest delivery. The
 * operand remains trusted internal storage; only destination may be a guest
 * address. Count must be <= READ_LIMIT and offset must be nonnegative. Even
 * zero count validates the operand/offset and performs the admitted read-at
 * RPC. Source refusal or malformed reply leaves destination untouched. After
 * a successful reply, copy only its actual bytes and return the delivered
 * count, including a positive short copy, or negative Linux errno if none were
 * delivered. EOF/zero bytes do not access destination. No shared cursor moves,
 * no retry/fallback occurs, and no partial copy is rolled back. This private
 * operation does not establish public pread or cancellation semantics. */
long darling_readonly_read_at_guest(const struct darling_readonly_operand* operand,
	void* destination, size_t count, int64_t offset);
/* Dormant bounded positional vector delivery. The caller's iovec array and
 * destinations are guest memory in the current native process. Snapshot at
 * most 16 vectors before the source RPC; the sum must fit READ_LIMIT. One
 * admitted read-at supplies all data. Delivery stops at the first short
 * copy or error, returns any positive delivered prefix, and never advances
 * the shared cursor. This is not the public IOV_MAX or preadv ABI. */
struct iovec;
#define DARLING_READONLY_VECTOR_LIMIT 16
long darling_readonly_readv_at_guest(const struct darling_readonly_operand* operand,
	const struct iovec* vectors, size_t vector_count, int64_t offset);
/* Negotiated delivery into the current admitted guest image. The Server owns
 * the transfer and commits its actual delivered prefix; no client copyout or
 * caller-reported count can move the shared cursor. One RPC covers the whole
 * scalar/vector request, including requests larger than the private read cap.
 * Positional mode preserves the shared cursor. Zero/EOF do not access a
 * destination. Errors and malformed replies are terminal and never retried.
 * Vector metadata is captured completely before the RPC, up to the public
 * transport IOV_MAX; its destinations are fixed-width addresses on the wire,
 * not a remotely fetched native iovec array. */
long darling_readonly_read_guest(const struct darling_readonly_operand* operand,
	void* destination, size_t count, uint32_t operation, int64_t offset);
long darling_readonly_readv_guest(const struct darling_readonly_operand* operand,
	const struct iovec* vectors, size_t vector_count, uint32_t operation, int64_t offset);
int darling_readonly_seek(const struct darling_readonly_operand* operand,
	int64_t displacement, int origin, uint64_t* offset);
/* Selected immutable-directory delivery is one Server-owned operation. The
 * complete record batch precedes basep; both counted writes must succeed
 * before the shared cursor advances. Errors are terminal, are never replayed,
 * and do not promise to undo bytes already written. The current negotiated
 * owner admits x86_64 only, with an eight-byte position in both layouts.
 * No optional wide EOF footer is written. */
long darling_readonly_directory_read_guest(const struct darling_readonly_operand* operand,
	void* destination, size_t count, void* basep, uint32_t layout);
int darling_readonly_directory_seek(const struct darling_readonly_operand* operand,
	int64_t displacement, int origin, uint64_t* position);
/* Trusted typed volume metadata for an already selected namespace or held
 * description. Guest paths are captured by the public wrapper. All strings
 * include their NUL, with zero trailing storage; malformed replies leave the
 * output unchanged. These operations do not touch the directory cursor. */
int darling_readonly_statfs_path(const char* path, size_t length,
	struct darling_recorded_statfs* output);
int darling_readonly_statfs_descriptor(const struct darling_readonly_operand* operand,
	struct darling_recorded_statfs* output);
/* Obtain a trusted private projection tuple from one admitted lease.
 * No guest copyout, public stat wrapper, cursor change or native fallback. */
int darling_readonly_regular_stat(const struct darling_readonly_operand* operand,
	struct darling_recorded_regular_stat* output);
int darling_readonly_describe(const struct darling_readonly_operand* operand,
	struct darling_readonly_description* description);

/* Only the recorded read access and APPEND status bit are supported. These
 * conversions use BSD O_RDONLY/O_APPEND; they do not inspect the inert pipe's
 * native O_WRONLY status or change per-alias native descriptor flags. */
/* Capture the guest pathname once, then negotiate and query the selected
 * regular-file authority. No descriptor allocation, final-object read
 * grant, or native fallback. Only output is trusted caller storage. */
int darling_readonly_regular_path_stat_guest(const char* path, size_t native_page_size,
	struct darling_recorded_regular_stat* output);

/* Absolute pathname metadata with explicit Follow/Retain policy and type.
 * No read grant, native descriptor or fallback is created. */
int darling_readonly_path_stat_guest(const char* path, size_t native_page_size,
	uint32_t final_symlink, struct darling_recorded_path_stat* output);

/* The selected writable Process attachment uses the same bounded typed
 * projection. Absence or refusal is terminal; this helper makes no native
 * routing decision and does not activate a public stat syscall. */
int darling_development_path_stat_guest(const char* path, size_t native_page_size,
	uint32_t final_symlink, struct darling_recorded_path_stat* output);

/* One authenticated namespace decision and, for Managed, typed metadata.
 * path is a trusted, already captured NUL-terminated string of length bytes.
 * Native is an explicit server result, never an interpretation of an error.
 * Successful outputs alone are published. Negative Linux errno throughout. */
int darling_readonly_path_stat_dispatch(const char* path, size_t length,
	uint32_t final_symlink, uint32_t* route, struct darling_recorded_path_stat* output);

/* Separately negotiated cwd-aware transport. The earlier dispatch retains
 * its absolute-only Managed contract. Relative paths use the authenticated
 * Process/Thread directory selected by the Server, never native cwd text. */
int darling_readonly_path_stat_cwd(const char* path, size_t length,
	uint32_t final_symlink, uint32_t* route, struct darling_recorded_path_stat* output);
/* Trusted captured paths are required only for PROCESS_CHDIR/THREAD_CHDIR.
 * THREAD_CLEAR and NATIVE_ONLY require NULL/zero. A successful Managed cwd
 * change is committed before its reply; a transport error must not be retried.
 * NATIVE_ONLY admits no Managed operation. No numeric directory fd is sent. */
int darling_readonly_cwd(uint32_t operation, const char* path, size_t length,
	uint32_t* route);
/* Select Native for a remaining native-only operation. A Managed selection,
 * refused selection or unavailable peer is terminal, in Linux errno space. */
int darling_readonly_native_path(void);
/* Select a namespace without changing cwd. Requires OPEN_DISPATCH, including
 * for an authenticated Legacy route; refusal never implies Native. */
int darling_readonly_file_route(uint32_t* route);
int darling_supervised_fork_route(uint32_t* route, bool* terminal);
int darling_validate_fork_terminals(const uint32_t slots[3], int reservation);
/* Only while the fork owner has exclusive descriptor-table access.
 * A failure after replacement begins requires retirement, never return
 * to guest code. The caller owns the anchor and incoming descriptors. */
int darling_park_fork_terminals(const uint32_t slots[3], int reservation, int* anchor);
/* On failure the caller must exit the native task without further guest calls. */
int darling_finish_fork_terminals(const uint32_t slots[3], int anchor, uint64_t operation, bool close_anchor_only);
int darling_install_command_terminal(const uint32_t slots[3], int received);
int darling_restore_fork_terminals(const uint32_t slots[3], int anchor, const int received[3]);
struct linux_stat;
int darling_session_pty_metadata(uint32_t number, struct linux_stat* status);
int darling_session_pty_master_slot(int fd, bool* master);
int darling_pair_cloexec_set(int fd, bool* handled);
bool darling_pair_read_matches(int fd, int retained);
int darling_acquire_read_node(int fd, struct darling_readonly_operand* operand, uint32_t* kind);

int darling_assigned_terminal_available(bool* assigned);
int darling_terminal_owner(uint32_t rdev, uint64_t device, uint64_t inode,
	uint32_t requested_uid, uint32_t requested_gid, uint32_t* guest_uid);
int darling_session_dup_source(int fd, int minimum, struct darling_readonly_operand* operand);
int darling_readonly_stat_node(int fd, struct darling_readonly_operand* operand,
	struct linux_stat* native_status_out, bool* has_native_status);
bool darling_session_pty_number(const char* captured, uint32_t* number);
int darling_session_pty_open(uint32_t number, bool metadata_only, struct darling_readonly_operand* operand);
int darling_session_accounting_open(bool writable, struct darling_readonly_operand* operand);
/* Only a managed success publishes endpoints. An explicit native route
 * leaves ends untouched for the caller's Linux pipe implementation. */
int darling_readonly_create_pipe(int ends[2], uint32_t* route);

int darling_readonly_get_status_flags(const struct darling_readonly_operand* operand,
	int* flags);
int darling_readonly_set_status_flags(const struct darling_readonly_operand* operand,
	int flags);

#ifdef __cplusplus
}
#endif

#endif
