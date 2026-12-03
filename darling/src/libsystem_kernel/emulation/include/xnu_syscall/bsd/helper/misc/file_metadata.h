#ifndef DARLING_FILE_METADATA_H
#define DARLING_FILE_METADATA_H

#include <stdint.h>

// Native metadata operations on a descriptor owned by the caller throughout
// the request. These helpers preserve Linux permission checks; they provide
// object continuity, not guest ownership or credential authority. Results are
// native descriptors, zero, or negative Linux errno values.
int darling_metadata_pin(int fd);
long darling_metadata_mode_supported(int fd);
long darling_metadata_chmod(int fd, unsigned int mode);
long darling_metadata_flags(int fd, uint32_t flags);
// Filesystem ENOTSUP is distinct from Darwin's socket EOPNOTSUPP value.
long darling_metadata_result_to_bsd(long result);

struct darling_metadata_timespec {
	long tv_sec;
	long tv_nsec;
};

#define DARLING_METADATA_UTIME_OMIT ((1l << 30) - 2l)
long darling_metadata_utimens(int fd, const struct darling_metadata_timespec times[2]);

#endif
