// dup2(fd, fd) on dup3-only architectures (arm64).
//
// Linux dup3() rejects oldfd == newfd with EINVAL without looking at the
// descriptor. The old emulation tried to map that to success with
// `ret == LINUX_EINVAL`, but raw syscalls return negative errnos, so the test
// never matched and on arm64 every dup2(fd, fd) failed with EINVAL: open fd
// (FD_CLOEXEC set or clear), closed fd and -1 alike. That also broke
// posix_spawn with an adddup2(fd, fd) action. The fix returns fd for an open
// descriptor (FD_CLOEXEC untouched) and EBADF for a closed or negative one.
//
// Build inside Darling or cross-compile against the SDK:
//   clang -o dup2-same-fd darling/tests/dup2-same-fd.c
// Exits 0 on success, non-zero on failure.

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;

static void check(bool ok, const char *what)
{
	if (!ok) {
		fprintf(stderr, "FAIL: %s (errno=%d: %s)\n", what, errno, strerror(errno));
		failures++;
	} else {
		printf("PASS: %s\n", what);
	}
}

// EBADF contract for closed and negative descriptors.
static void test_dup2_invalid_fds(void)
{
	int p[2];
	check(pipe(p) == 0, "pipe() for invalid fd test");
	int closed_fd = p[1];
	close(closed_fd);

	errno = 0;
	check(dup2(closed_fd, closed_fd) == -1 && errno == EBADF,
		"dup2(closed_fd, closed_fd) fails with EBADF");
	errno = 0;
	check(dup2(-1, -1) == -1 && errno == EBADF, "dup2(-1, -1) fails with EBADF");
	errno = 0;
	check(dup2(p[0], -1) == -1 && errno == EBADF, "dup2(valid, -1) fails with EBADF");
	errno = 0;
	check(dup2(-1, p[0]) == -1 && errno == EBADF, "dup2(-1, valid) fails with EBADF");

	close(p[0]);
}

static void test_dup2_open_same_fd(void)
{
	int p[2];
	check(pipe(p) == 0, "pipe() for open same-fd test");

	check(fcntl(p[0], F_SETFD, 0) == 0, "clear FD_CLOEXEC on p[0]");
	check(dup2(p[0], p[0]) == p[0], "dup2(fd, fd) returns fd when FD_CLOEXEC is clear");
	int fl = fcntl(p[0], F_GETFD);
	check(fl >= 0 && (fl & FD_CLOEXEC) == 0, "dup2(fd, fd) keeps FD_CLOEXEC clear");

	check(fcntl(p[0], F_SETFD, FD_CLOEXEC) == 0, "set FD_CLOEXEC on p[0]");
	check(dup2(p[0], p[0]) == p[0], "dup2(fd, fd) returns fd when FD_CLOEXEC is set");
	fl = fcntl(p[0], F_GETFD);
	check(fl >= 0 && (fl & FD_CLOEXEC) == FD_CLOEXEC, "dup2(fd, fd) keeps FD_CLOEXEC set");

	close(p[0]);
	close(p[1]);
}

// At startup, opening /dev/null returns the lowest vacant standard slot.
// The first dup2 in the repair loop must leave that same descriptor usable.
static int standard_slots(unsigned missing)
{
	int marker = open("/dev/null", O_RDONLY);
	if (marker < 0)
		return 1;
	for (int fd = 0; fd < 3; ++fd) {
		if (dup2(marker, fd) != fd || fcntl(fd, F_SETFD, FD_CLOEXEC))
			return 2;
	}
	if (marker > STDERR_FILENO)
		close(marker);
	int first = -1;
	for (int fd = 0; fd < 3; ++fd) {
		if (missing & (1u << fd)) {
			errno = 0;
			if (close(fd) || fcntl(fd, F_GETFL) != -1 || errno != EBADF)
				return 3;
			if (first == -1)
				first = fd;
		}
	}
	int source = open("/dev/null", O_RDWR);
	if (source != first)
		return 4;
	for (int fd = 0; fd < 3; ++fd) {
		bool replace = (missing & (1u << fd)) != 0;
		if (replace && dup2(source, fd) != fd)
			return 5;
		int flags = fcntl(fd, F_GETFL);
		if (flags == -1 || (flags & O_ACCMODE) != (replace ? O_RDWR : O_RDONLY) ||
			fcntl(fd, F_GETFD) != (replace ? 0 : FD_CLOEXEC))
			return 6;
	}
	return 0;
}

static void test_standard_slots(void)
{
	for (unsigned mask = 1; mask < 8; ++mask) {
		pid_t child = fork();
		if (child == 0)
			_exit(standard_slots(mask));
		if (child < 0) {
			check(false, "fork for standard slots");
			return;
		}
		int status;
		pid_t result;
		do {
			result = waitpid(child, &status, 0);
		} while (result < 0 && errno == EINTR);
		if (result != child) {
			check(false, "wait for standard slots");
			return;
		}
		if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
			fprintf(stderr, "FAIL: standard slots mask=%u status=%d\n", mask, status);
			failures++;
		}
	}
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);

	test_dup2_invalid_fds();
	test_dup2_open_same_fd();
	test_standard_slots();

	printf("SUMMARY: failures=%d\n", failures);
	return failures != 0;
}
