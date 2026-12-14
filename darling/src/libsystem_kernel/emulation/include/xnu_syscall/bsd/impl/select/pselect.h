#ifndef LINUX_PSELECT_H
#define LINUX_PSELECT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <darling/emulation/xnu_syscall/bsd/impl/time/gettimeofday.h>
#include <darling/emulation/conversion/signal/duct_signals.h>

// sys/_types/_fd_def.h uses 32-bit fd_mask words, including on LP64.
static inline size_t bsd_fd_set_bytes(int nfds)
{
	return nfds > 0 ? ((size_t)nfds + 31) / 32 * sizeof(uint32_t) : 0;
}

// Darwin's struct timespec, which is what pselect(2) takes
struct bsd_timespec
{
	long tv_sec;
	long tv_nsec;
};

long sys_pselect(int nfds, void* rfds, void* wfds, void* efds, const struct bsd_timespec* timeout, const sigset_t* mask);
long sys_pselect_nocancel(int nfds, void* rfds, void* wfds, void* efds, const struct bsd_timespec* timeout, const sigset_t* mask);

// the body of both, shared with select(); with `cancelable`, marking the thread for cancellation interrupts the wait
// Only select's internal native-word arrays already include Linux's padding.
long sys_pselect_common(int nfds, void* rfds, void* wfds, void* efds, const struct bsd_timespec* timeout,
		const sigset_t* mask, bool cancelable, bool native_storage);

#endif // LINUX_PSELECT_H
