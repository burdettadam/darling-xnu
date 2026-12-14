#ifndef LINUX_SIGPROCMASK_H
#define LINUX_SIGPROCMASK_H

#include <darling/emulation/conversion/signal/duct_signals.h>

// Neither signal can be blocked. Linux removes SIGKILL itself, but the
// Linux signal representing Darwin SIGSTOP is an ordinary maskable signal.
static inline sigset_t bsd_blockable_mask(sigset_t mask)
{
	return mask & ~((1u << (SIGKILL - 1)) | (1u << (SIGSTOP - 1)));
}

long sys_sigprocmask(int how, const sigset_t* set, sigset_t* oldset);

#endif // LINUX_SIGPROCMASK_H
