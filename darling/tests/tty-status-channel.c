// Exercise job control and a local status channel together, without a login
// shell. Build as a standalone test against the target's libSystem and libutil.
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#ifdef __APPLE__
#include <libutil.h>
#else
#include <pty.h>
#endif

#define CHECK(expr) do { \
	if (!(expr)) { \
		fprintf(stderr, "FAIL line %d: %s (errno %d)\n", __LINE__, #expr, errno); \
		_exit(1); \
	} \
} while (0)

static void readable(int fd, int use_pselect)
{
	fd_set set;
	CHECK(fd >= 0 && fd < FD_SETSIZE);
	FD_ZERO(&set);
	FD_SET(fd, &set);
	if (use_pselect) {
		struct timespec timeout = { 3, 0 };
		CHECK(pselect(fd + 1, &set, NULL, NULL, &timeout, NULL) == 1);
	} else {
		struct timeval timeout = { 3, 0 };
		CHECK(select(fd + 1, &set, NULL, NULL, &timeout) == 1);
	}
	CHECK(FD_ISSET(fd, &set));
}

static void report_group(int tty, int fd)
{
	char request;
	alarm(5);
	CHECK(setpgid(0, 0) == 0);
	CHECK(send(fd, "R", 1, 0) == 1);
	CHECK(recv(fd, &request, 1, 0) == 1 && request == 'G');
	pid_t group = tcgetpgrp(tty);
	CHECK(group == getpgrp());
	CHECK(send(fd, &group, sizeof(group), 0) == sizeof(group));
	// Keep the foreground group alive until the leader has reclaimed the tty.
	CHECK(recv(fd, &request, 1, 0) == 0);
	_exit(37);
}

static void session(int use_pselect)
{
	int master, tty, pair[2], status;
	char ready;
	alarm(8);
	CHECK(setsid() > 0);
	CHECK(openpty(&master, &tty, NULL, NULL, NULL) == 0);
	CHECK(ioctl(tty, TIOCSCTTY, 0) == 0);
	CHECK(signal(SIGTTOU, SIG_IGN) != SIG_ERR);
	CHECK(tcgetpgrp(tty) == getpgrp());
	CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
	int fd = pair[0];
	CHECK(fcntl(fd, F_SETFD, FD_CLOEXEC) == 0);
	CHECK(fcntl(fd, F_GETFD) == FD_CLOEXEC);
	CHECK(recv(fd, &ready, 1, MSG_DONTWAIT) == -1 &&
		(errno == EAGAIN || errno == EWOULDBLOCK));

	pid_t child = fork();
	CHECK(child >= 0);
	if (child == 0) {
		close(master);
		close(fd);
		report_group(tty, pair[1]);
	}
	close(pair[1]);
	// The ready byte orders setpgid before tcsetpgrp, with no timing sleeps.
	readable(fd, use_pselect);
	CHECK(recv(fd, &ready, 1, 0) == 1 && ready == 'R');
	CHECK(tcsetpgrp(tty, child) == 0);
	CHECK(tcgetpgrp(tty) == child);
	CHECK(send(fd, "G", 1, 0) == 1);
	readable(fd, use_pselect);
	pid_t group;
	CHECK(recv(fd, &group, sizeof(group), MSG_WAITALL) == sizeof(group));
	CHECK(group == child);
	CHECK(tcsetpgrp(tty, getpgrp()) == 0);
	CHECK(tcgetpgrp(tty) == getpgrp());
	CHECK(close(fd) == 0);
	CHECK(waitpid(child, &status, 0) == child);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 37);
	CHECK(waitpid(child, &status, WNOHANG) == -1 && errno == ECHILD);
	_exit(0);
}

int main(void)
{
	for (int use_pselect = 0; use_pselect <= 1; use_pselect++) {
		int status;
		pid_t leader = fork();
		CHECK(leader >= 0);
		if (leader == 0)
			session(use_pselect);
		CHECK(waitpid(leader, &status, 0) == leader);
		CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
		printf("PASS tty status channel with %s\n", use_pselect ? "pselect" : "select");
	}
	return 0;
}
