/* Shared Linux signal-mask boundary for short, non-reentrant sections. */
#ifndef DARLING_ASYNC_SIGNAL_MASK_H
#define DARLING_ASYNC_SIGNAL_MASK_H

#include <stddef.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/signal/duct_signals.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

/* Preserve the existing psynch policy: defer asynchronous signals, not
 * synchronous fault signals. This is a thread-local mask, not a process
 * policy change. Callers must restore the exact prior mask, including on
 * error, after releasing all locks protected by it. Never span a
 * potentially blocking ordinary close/dup2 or a host callback. */
static inline long darling_block_async_signals(linux_sigset_t* old)
{
	linux_sigset_t block = ~0ull;
	block &= ~(1ull << (LINUX_SIGSEGV - 1));
	block &= ~(1ull << (LINUX_SIGBUS - 1));
	block &= ~(1ull << (LINUX_SIGILL - 1));
	block &= ~(1ull << (LINUX_SIGFPE - 1));
	block &= ~(1ull << (LINUX_SIGTRAP - 1));
	block &= ~(1ull << (LINUX_SIGSYS - 1));
	return LINUX_SYSCALL(__NR_rt_sigprocmask, 0 /* LINUX_SIG_BLOCK */,
		&block, old, sizeof(linux_sigset_t));
}

static inline long darling_restore_signal_mask(const linux_sigset_t* old)
{
	return LINUX_SYSCALL(__NR_rt_sigprocmask, 2 /* LINUX_SIG_SETMASK */,
		old, NULL, sizeof(linux_sigset_t));
}

#endif
