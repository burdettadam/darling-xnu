#ifndef DARLING_CONVERSION_SIGNAL_CHILD_STATUS_H
#define DARLING_CONVERSION_SIGNAL_CHILD_STATUS_H

#include <darling/emulation/conversion/signal/duct_signals.h>

// SIGCHLD and waitid report an exit value for CLD_EXITED and a signal
// number for a child killed, stopped or continued by a signal.
static inline int child_status_linux_to_bsd(int code, int status)
{
	return code == CLD_EXITED ? status : signum_linux_to_bsd(status);
}

#endif
