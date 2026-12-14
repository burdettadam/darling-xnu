// Darwin's sys/types.h and sys/_types/_fd_def.h give fd_mask 32 bits.
// Queue two independent waits with exactly ceil(nfds / 32) words per set.
// Finishing the first wait must leave the second request intact.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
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

// Exercise the wrappers with real Linux pipe readiness and zero timeouts.
// No signals, PTY exceptions or never-connected sockets participate.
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

int main(void)
{
	int pair[2];
	if (pipe(pair)) return 1;
	const int widths[] = {32, 33, 64, 65, 96, 97, 1024, 1025};
	for (unsigned i = 0; i < sizeof(widths) / sizeof(widths[0]); ++i) {
		int fd = fcntl(pair[0], F_DUPFD_CLOEXEC, widths[i] - 1);
		if (fd != widths[i] - 1 || fd <= pair[1]) {
			fprintf(stderr, "test needs descriptor %d available\n", widths[i] - 1);
			return 1;
		}
		for (int mode = 0; mode < 4; ++mode)
			exercise(mode, fd, pair[1], fd + 1);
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
	if (cancellation_checks != checks / 2 + 2 || cancelable_waits != checks / 2 + 1)
		++failures;
	close(pair[0]);
	close(pair[1]);
	printf("%u queued waits plus interruption and short copy, %u failures\n", checks, failures);
	return failures != 0;
}
