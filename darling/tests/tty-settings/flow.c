// Exercise the Darwin tcflow requests on a private Linux pseudoterminal.
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pty.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <darling/emulation/conversion/ioctl/termios.h>
#include <darling/emulation/xnu_syscall/bsd/helper/ioctl/termios.h>

#define CHECK(expr) do { if (!(expr)) { \
	fprintf(stderr, "flow line %d: %s\n", __LINE__, #expr); exit(1); \
} } while (0)

long __real_ioctl(int fd, int request, void *arg)
{
	int rc = ioctl(fd, request, arg);
	return rc < 0 ? -errno : rc;
}

int __simple_sprintf(char *buffer, const char *format, ...) { abort(); }

static int flow(int fd, int request)
{
	int rc = -1;
	CHECK(handle_termios(fd, request, NULL, &rc) == IOCTL_HANDLED);
	return rc;
}

static void expect_byte(int master, unsigned char expected)
{
	struct pollfd pfd = { .fd = master, .events = POLLIN };
	unsigned char byte;
	CHECK(poll(&pfd, 1, 1000) == 1 && read(master, &byte, 1) == 1 && byte == expected);
}

int main(void)
{
	int master, slave, pipefd[2];
	struct termios term;
	alarm(5);
	CHECK(openpty(&master, &slave, NULL, NULL, NULL) == 0);
	int flags = fcntl(slave, F_GETFL);
	CHECK(flags >= 0 && fcntl(slave, F_SETFL, flags | O_NONBLOCK) == 0);
	CHECK(flow(slave, BSD_TIOCSTOP) == 0);
	CHECK(write(slave, "x", 1) == -1 && errno == EAGAIN);
	CHECK(flow(slave, BSD_TIOCSTART) == 0);
	CHECK(write(slave, "y", 1) == 1);
	expect_byte(master, 'y');

	// Use nondefault characters. Newline must bypass normal ONLCR output.
	CHECK(tcgetattr(slave, &term) == 0);
	term.c_oflag |= OPOST | ONLCR;
	term.c_cc[VSTOP] = '\n';
	term.c_cc[VSTART] = 'R';
	CHECK(tcsetattr(slave, TCSANOW, &term) == 0);
	CHECK(flow(slave, BSD_TIOCIXOFF) == 0);
	expect_byte(master, '\n');
	CHECK(flow(slave, BSD_TIOCIXON) == 0);
	expect_byte(master, 'R');
	term.c_cc[VSTART] = term.c_cc[VSTOP] = _POSIX_VDISABLE;
	CHECK(tcsetattr(slave, TCSANOW, &term) == 0);
	CHECK(flow(slave, BSD_TIOCIXOFF) == 0 && flow(slave, BSD_TIOCIXON) == 0);
	CHECK(write(slave, "z", 1) == 1);
	expect_byte(master, 'z');

	CHECK(pipe(pipefd) == 0);
	const int requests[] = { BSD_TIOCSTOP, BSD_TIOCSTART, BSD_TIOCIXOFF, BSD_TIOCIXON };
	for (size_t i = 0; i < sizeof(requests) / sizeof(requests[0]); ++i) {
		CHECK(flow(pipefd[1], requests[i]) == -ENOTTY);
		CHECK(flow(-1, requests[i]) == -EBADF);
	}
	CHECK(close(pipefd[0]) == 0 && close(pipefd[1]) == 0);
	CHECK(close(slave) == 0 && close(master) == 0);
	puts("PTY output stop/resume and input flow characters passed");
	return 0;
}
