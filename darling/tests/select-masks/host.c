// Darwin's sys/types.h and sys/_types/_fd_def.h give fd_mask 32 bits.
// Queue two independent waits with exactly ceil(nfds / 32) words per set.
// Finishing the first wait must leave the second request intact.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <unistd.h>

struct bsd_timespec { long tv_sec, tv_nsec; };
struct bsd_timeval { unsigned long tv_sec; int32_t tv_usec; };
long sys_pselect(int, void*, void*, void*, const struct bsd_timespec*, const unsigned*);
long sys_pselect_nocancel(int, void*, void*, void*, const struct bsd_timespec*, const unsigned*);
long sys_select(int, void*, void*, void*, struct bsd_timeval*);
long sys_select_nocancel(int, void*, void*, void*, struct bsd_timeval*);

static bool interrupt_wait, short_copy;
static unsigned copyouts;
static unsigned checks, failures, cancellation_checks, cancelable_waits;

// Forward waits to Linux except for the two injected error cases below.
long linux_syscall(long a, long b, long c, long d, long e, long f, int number)
{
	if (number == SYS_process_vm_readv && short_copy)
		return 1;
	if (number == SYS_process_vm_writev)
		++copyouts;
	if (interrupt_wait && number == SYS_pselect6)
		return -EINTR;
	long ret = syscall(number, a, b, c, d, e, f);
	return ret < 0 ? -errno : ret;
}

long pthread_cancelable_syscall_restart(long a, long b, long c, long d, long e, long f, int number)
{
	++cancelable_waits;
	return linux_syscall(a, b, c, d, e, f, number);
}

long pthread_syscall_restart(bool cancelable, long a, long b, long c, long d, long e, long f, int number)
{
	return cancelable ? pthread_cancelable_syscall_restart(a, b, c, d, e, f, number)
		: linux_syscall(a, b, c, d, e, f, number);
}

bool pthread_testcancel_presyscall(void) { ++cancellation_checks; return false; }
void sigset_bsd_to_linux(const unsigned* input, unsigned long long* output) { abort(); }
void libsimple_lock_lock(int* lock) { abort(); }
void libsimple_lock_unlock(int* lock) { abort(); }
int errno_linux_to_bsd(int error) { return error; }

static long wait_once(int mode, int nfds, uint32_t* reads, uint32_t* writes, uint32_t* excepts)
{
	struct bsd_timespec ts = {0};
	struct bsd_timeval tv = {0};
	switch (mode) {
		case 0: return sys_select(nfds, reads, writes, excepts, &tv);
		case 1: return sys_select_nocancel(nfds, reads, writes, excepts, &tv);
		case 2: return sys_pselect(nfds, reads, writes, excepts, &ts, NULL);
		default: return sys_pselect_nocancel(nfds, reads, writes, excepts, &ts, NULL);
	}
}

static void exercise(int mode, int reader, int writer, int nfds)
{
	int words = (nfds + 31) / 32;
	uint32_t sets[3][2 * words + 1];
	uint32_t read_bit = 1u << (reader % 32), write_bit = 1u << (writer % 32);
	memset(sets, 0, sizeof(sets));
	for (int i = 0; i < 2; ++i) {
		sets[0][i * words + reader / 32] = read_bit;
		sets[1][i * words + writer / 32] = write_bit;
		sets[2][i * words + reader / 32] = read_bit;
	}
	for (int i = 0; i < 2; ++i) {
		uint32_t *r = &sets[0][i * words], *w = &sets[1][i * words], *e = &sets[2][i * words];
		if (i && write(writer, "x", 1) != 1) abort();
		long rc = wait_once(mode, nfds, r, w, e);
		++checks;
		if (rc != 1 + i || r[reader / 32] != (i ? read_bit : 0) ||
				w[writer / 32] != write_bit || e[reader / 32] != 0) {
			printf("FAIL mode=%d nfds=%d wait=%d ready=%ld\n", mode, nfds, i, rc);
			++failures;
		}
	}
	char c;
	if (read(reader, &c, 1) != 1 || c != 'x') abort();
}

static volatile sig_atomic_t alarm_seen;

static void on_alarm(int signo)
{
	alarm_seen = 1;
}

// An extended pselect request can outgrow fd_set by either an odd or
// an even number of Darwin words. Exercise the mapped and direct paths
// with the same high pipe descriptor across timeout, EINTR and retry.
static void extended_wait(int reader, int writer)
{
	unsigned before = failures;
	int word = reader / 32;
	uint32_t bit = 1u << (reader % 32);
	uint32_t set[word + 2];
	memset(set, 0, sizeof(set));
	set[word] = bit;
	set[word + 1] = 0xfeedface;
	struct bsd_timespec brief = {0, 1000000}, bound = {2, 0};
	long rc = sys_pselect(reader + 1, set, NULL, NULL, &brief, NULL);
	if (rc != 0 || set[word] || set[word + 1] != 0xfeedface ||
			brief.tv_sec || brief.tv_nsec != 1000000)
		++failures;

	// Repeat so an early timer delivery cannot leave the wait asleep.
	const struct itimerval timer = {{0, 10000}, {0, 10000}}, off = {0};
	set[word] = bit;
	alarm_seen = 0;
	copyouts = 0;
	if (setitimer(ITIMER_REAL, &timer, NULL)) abort();
	rc = sys_pselect(reader + 1, set, NULL, NULL, &bound, NULL);
	if (setitimer(ITIMER_REAL, &off, NULL)) abort();
	if (!alarm_seen || rc != -EINTR || copyouts || set[word] != bit ||
			set[word + 1] != 0xfeedface || bound.tv_sec != 2 || bound.tv_nsec)
		++failures;

	if (write(writer, "y", 1) != 1) abort();
	rc = sys_pselect(reader + 1, set, NULL, NULL, &bound, NULL);
	if (rc != 1 || set[word] != bit || set[word + 1] != 0xfeedface ||
			bound.tv_sec != 2 || bound.tv_nsec)
		++failures;
	char c;
	if (read(reader, &c, 1) != 1 || c != 'y') abort();
	if (failures != before)
		fprintf(stderr, "FAIL extended pselect fd=%d failures=%u\n", reader, failures - before);
}

int main(void)
{
	int pair[2];
	if (pipe(pair)) return 1;
	struct sigaction action = {.sa_handler = on_alarm};
	sigemptyset(&action.sa_mask);
	if (sigaction(SIGALRM, &action, NULL)) return 1;
	sigset_t alarms;
	sigemptyset(&alarms);
	sigaddset(&alarms, SIGALRM);
	if (sigprocmask(SIG_UNBLOCK, &alarms, NULL)) return 1;
	unsigned extended = 0;
	const int widths[] = {32, 33, 64, 65, 96, 97, 1024, 1025, 1057};
	for (unsigned i = 0; i < sizeof(widths) / sizeof(widths[0]); ++i) {
		int fd = fcntl(pair[0], F_DUPFD_CLOEXEC, widths[i] - 1);
		if (fd != widths[i] - 1 || fd <= pair[1]) {
			fprintf(stderr, "test needs descriptor %d available\n", widths[i] - 1);
			return 1;
		}
		for (int mode = 0; mode < 4; ++mode)
			exercise(mode, fd, pair[1], fd + 1);
		if (fd >= 1024) {
			extended_wait(fd, pair[1]);
			extended += 3;
		}
		close(fd);
	}
	// Interrupted waits must retain the error and skip result copyout.
	uint32_t request = 1u << pair[0];
	copyouts = 0;
	interrupt_wait = true;
	if (wait_once(2, 32, &request, NULL, NULL) != -EINTR || request != (1u << pair[0]) || copyouts)
		++failures;
	interrupt_wait = false;
	// A short input transfer must stop before the kernel wait.
	short_copy = true;
	if (wait_once(2, 32, &request, NULL, NULL) != -EFAULT || copyouts)
		++failures;
	unsigned expected = checks / 2 + extended;
	if (cancellation_checks != expected + 2 || cancelable_waits != expected + 1)
		++failures;
	close(pair[0]);
	close(pair[1]);
	printf("%u queued waits, %u extended waits and 2 injected errors, %u failures\n",
			checks, extended, failures);
	return failures != 0;
}
