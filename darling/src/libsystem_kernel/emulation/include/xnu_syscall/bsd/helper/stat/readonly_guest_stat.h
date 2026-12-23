/* Private selected regular-file stat delivery. No public syscall routing. */
#ifndef DARLING_READONLY_GUEST_STAT_H
#define DARLING_READONLY_GUEST_STAT_H

#include <stddef.h>
#include <stdint.h>
#include <darling/emulation/conversion/stat/types.h>

struct darling_readonly_operand;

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

/* Selected absolute pathname stat. Capture once, use effective-credential
 * metadata lookup without opening the file, then project and copy out.
 * Only regular files are currently supported. Caller must have selected
 * the managed namespace; failures never authorize a native fallback. */
int darling_readonly_stat_path_guest(const char* path, size_t native_page_size,
	struct stat* output);
int darling_readonly_stat64_path_guest(const char* path, size_t native_page_size,
	darling_stat64_t* output);

/* Typed selected-path delivery for stat/lstat. The caller chooses the
 * explicit final-symlink policy; no namespace classification or native
 * fallback is inferred from a failed managed lookup. */
int darling_readonly_typed_stat_guest(const char* path, size_t native_page_size,
	uint32_t final_symlink, struct stat* output);
int darling_readonly_typed_stat64_guest(const char* path, size_t native_page_size,
	uint32_t final_symlink, darling_stat64_t* output);

/* Explicit development attachment only. No public routing or native fallback. */
int darling_development_typed_stat_guest(const char* path, size_t native_page_size,
	uint32_t final_symlink, struct stat* output);
int darling_development_typed_stat64_guest(const char* path, size_t native_page_size,
	uint32_t final_symlink, darling_stat64_t* output);

/* Dormant path dispatch for the isolated public stat/lstat candidate. Copy
 * the guest pathname once, then receive an explicit authenticated Native or
 * Managed result. Native callbacks consume only that captured pathname and
 * return BSD errno, as the existing fstatat wrappers do. All results from
 * these two dispatchers are BSD errno; managed errors are converted once.
 * Missing callbacks, negotiation failures and managed refusals are terminal. */
typedef long (*darling_native_path_stat_bsd_fn)(const char* captured_path, struct stat* output);
typedef long (*darling_native_path_stat64_bsd_fn)(const char* captured_path, darling_stat64_t* output);
long darling_readonly_stat_path_dispatch_bsd(const char* path, size_t native_page_size,
	uint32_t final_symlink, struct stat* output, darling_native_path_stat_bsd_fn native_stat);
long darling_readonly_stat64_path_dispatch_bsd(const char* path, size_t native_page_size,
	uint32_t final_symlink, darling_stat64_t* output, darling_native_path_stat64_bsd_fn native_stat);

typedef long (*darling_native_at_stat_bsd_fn)(int directory, const char* captured_path,
	struct stat* output, int flags);
typedef long (*darling_native_at_stat64_bsd_fn)(int directory, const char* captured_path,
	darling_stat64_t* output, int flags);
/* The directory profile adds descriptor-relative lookup. Absolute paths and
 * AT_FDCWD use the existing authenticated effective cwd/path operation and
 * never inspect an irrelevant numeric dirfd. */
long darling_readonly_stat_at_dispatch_bsd(int directory, const char* path, size_t native_page_size,
	struct stat* output, int flags, darling_native_at_stat_bsd_fn native_stat);
long darling_readonly_stat64_at_dispatch_bsd(int directory, const char* path, size_t native_page_size,
	darling_stat64_t* output, int flags, darling_native_at_stat64_bsd_fn native_stat);

/* Dormant descriptor dispatcher for an explicitly selected caller. Capture and
 * classify the fd once, then retain it for either route. Native callbacks use
 * only the retained fd and return negative Linux errno; they are responsible
 * for native ABI conversion and guest copyout. A NULL callback refuses the
 * native route with -EOPNOTSUPP. A failed classification or managed operation
 * is terminal, never native fallback. The dispatcher always releases its
 * retained operand. Public wrappers remain unchanged. */
typedef int (*darling_native_stat_guest_fn)(int retained_fd, struct stat* output);
typedef int (*darling_native_stat64_guest_fn)(int retained_fd, darling_stat64_t* output);

int darling_readonly_fstat_dispatch(int fd, struct stat* output,
	darling_native_stat_guest_fn native_stat);
int darling_readonly_fstat64_dispatch(int fd, darling_stat64_t* output,
	darling_native_stat64_guest_fn native_stat);

/* New public candidate: explicit Legacy selection preserves the native
 * callback contract with the original descriptor and caller output. After
 * Managed selection, capture/classification precedes projection or a native
 * callback using the retained object, original subsystem state key and trusted
 * temporary storage; those paths use counted copyout. Results use BSD errno,
 * without an error-domain round trip for native callbacks. */
typedef long (*darling_native_stat_bsd_fn)(int retained_fd, int state_fd, struct stat* output);
typedef long (*darling_native_stat64_bsd_fn)(int retained_fd, int state_fd, darling_stat64_t* output);
long darling_fixture_fstat_bsd(int fd, struct stat* output, darling_native_stat_bsd_fn native_stat);
long darling_fixture_fstat64_bsd(int fd, darling_stat64_t* output, darling_native_stat64_bsd_fn native_stat);
long darling_readonly_fstat_open_dispatch_bsd(int fd, struct stat* output,
	darling_native_stat_bsd_fn native_stat);
long darling_readonly_fstat64_open_dispatch_bsd(int fd, darling_stat64_t* output,
	darling_native_stat64_bsd_fn native_stat);

/* The pipe profile shares ABI projection and counted output, but admits only
 * typed ordinary endpoints after a Managed namespace selection. */
long darling_owned_pipe_fstat_bsd(int fd, struct stat* output,
	darling_native_stat_bsd_fn native_stat);
long darling_owned_pipe_fstat64_bsd(int fd, darling_stat64_t* output,
	darling_native_stat64_bsd_fn native_stat);

#if defined(DARLING_TEST_PUBLIC_DIRECTORY) && !defined(VARIANT_DYLD)
/* Checked wide stat fields for the common attribute packer. Native selection
 * leaves the original operands untouched. Errors never select native. */
struct darling_attribute_status {
	int managed;
	int32_t device;
	uint64_t inode;
	uint32_t uid, gid, mode, flags, links;
};
int darling_readonly_attribute_status(int fd, int by_path, const char* path,
	int at_flags, struct darling_attribute_status* output);
#endif

#endif
