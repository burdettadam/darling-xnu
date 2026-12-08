#define _GNU_SOURCE
#include <signal.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/syscall.h>
/* The Darwin compatibility header sets this marker itself. Native libc
 * has already supplied sigset_t; avoid a different macro replacement. */
#undef __sigset_t_defined
#include <darling/emulation/common/async_signal_mask.h>

static unsigned checks;
#define CHECK(x) do { ++checks; if (!(x)) { \
	fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); exit(1); \
} } while (0)

long linux_syscall(long a, long b, long c, long d, long e, long f, int number)
{
	long ret = syscall(number, a, b, c, d, e, f);
	return ret == -1 ? -errno : ret;
}

static volatile sig_atomic_t received;
static void on_signal(int signal_number)
{
	if (signal_number == SIGUSR1)
		++received;
}

static linux_sigset_t current_mask(void)
{
	linux_sigset_t mask = 0;
	CHECK(linux_syscall(2, 0, (long)&mask, sizeof(mask), 0, 0, SYS_rt_sigprocmask) == 0);
	return mask;
}

#define BIT(n) (1ull << ((n) - 1))
int main(void)
{
	struct sigaction sa = {0}, old_action;
	sa.sa_handler = on_signal;
	CHECK(sigemptyset(&sa.sa_mask) == 0);
	CHECK(sigaction(SIGUSR1, &sa, &old_action) == 0);
	linux_sigset_t original = current_mask();
	linux_sigset_t selected = (original | BIT(SIGUSR2)) & ~BIT(SIGUSR1);
	/* Synchronous fault signals are intentionally not added to the mask. */
	selected &= ~(BIT(SIGSEGV) | BIT(SIGBUS) | BIT(SIGILL) |
		BIT(SIGFPE) | BIT(SIGTRAP) | BIT(SIGSYS));
	CHECK(darling_restore_signal_mask(&selected) == 0);
	selected = current_mask();
	linux_sigset_t old = 0, nested = 0;
	CHECK(darling_block_async_signals(&old) == 0 && old == selected);
	linux_sigset_t blocked = current_mask();
	CHECK((blocked & BIT(SIGUSR1)) && (blocked & BIT(SIGUSR2)));
	CHECK(!(blocked & (BIT(SIGSEGV) | BIT(SIGBUS) | BIT(SIGILL) |
		BIT(SIGFPE) | BIT(SIGTRAP) | BIT(SIGSYS))));
	CHECK(raise(SIGUSR1) == 0 && received == 0);
	sigset_t pending;
	CHECK(sigpending(&pending) == 0 && sigismember(&pending, SIGUSR1) == 1);
	CHECK(darling_block_async_signals(&nested) == 0 && nested == blocked);
	CHECK(darling_restore_signal_mask(&nested) == 0);
	CHECK(current_mask() == blocked && received == 0);
	CHECK(darling_restore_signal_mask(&old) == 0);
	CHECK(current_mask() == selected && received == 1);
	CHECK(darling_restore_signal_mask(&original) == 0);
	CHECK(current_mask() == original);
	CHECK(sigaction(SIGUSR1, &old_action, NULL) == 0);
	printf("Shared asynchronous signal mask: %u checks\n", checks);
	return 0;
}
