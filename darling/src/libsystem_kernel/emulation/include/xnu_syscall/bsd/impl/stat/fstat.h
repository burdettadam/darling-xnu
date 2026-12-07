#ifndef LINUX_FSTAT_H
#define LINUX_FSTAT_H

struct stat;
#include <darling/emulation/conversion/stat/types.h>

long sys_fstat(int fd, struct stat* stat);
long sys_fstat64(int fd, darling_stat64_t* stat);

#ifndef VARIANT_DYLD
struct bpf_stat_snapshot;
/* Dormant native projection callbacks for the authenticated private
 * dispatcher. Only server-authorized FIFO and captured BPF device
 * projections are selected here. The caller retains the exact native fd
 * and immutable snapshot throughout. Return negative Linux errno and
 * perform one counted copyout; do not classify or fall back. */
int darling_native_fstat_guest(int retained_fd, const struct bpf_stat_snapshot* snapshot,
	struct stat* output);
int darling_native_fstat64_guest(int retained_fd, const struct bpf_stat_snapshot* snapshot,
	darling_stat64_t* output);
#endif

#endif // LINUX_FSTAT_H
