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
#include <stdlib.h>
#include <sys/param.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#else
#include <pty.h>
#endif

#define CHECK(expr) do { \
	if (!(expr)) { \
		fprintf(stderr, "FAIL line %d: %s (errno %d)\n", __LINE__, #expr, errno); \
		_exit(1); \
	} \
} while (0)

#ifdef __APPLE__
static dev_t controlling_device(pid_t expected_group)
{
	int mib[] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid() };
	struct kinfo_proc info;
	size_t size = sizeof(info);
	CHECK(sysctl(mib, 4, &info, &size, NULL, 0) == 0);
	CHECK(size == sizeof(info));
	if (expected_group > 0)
		CHECK(info.kp_eproc.e_tpgid == expected_group);
	return info.kp_eproc.e_tdev;
}

// devname(3) returns a name relative to /dev. Check the device number
// instead of assuming a particular spelling for the terminal.
static void check_device_name(dev_t device, const char *name)
{
	char path[MAXPATHLEN];
	struct stat st;
	CHECK(name != NULL && *name != '\0');
	int len = snprintf(path, sizeof(path), "/dev/%s", name);
	CHECK(len > 0 && (size_t)len < sizeof(path));
	CHECK(stat(path, &st) == 0 && S_ISCHR(st.st_mode) && st.st_rdev == device);
}
#endif

enum direction { READ_READY, WRITE_READY };

static void wait_ready(int fd, int use_pselect, enum direction direction)
{
	fd_set set;
	fd_set *read_set = direction == READ_READY ? &set : NULL;
	fd_set *write_set = direction == WRITE_READY ? &set : NULL;
	CHECK(fd >= 0 && fd < FD_SETSIZE);
	FD_ZERO(&set);
	FD_SET(fd, &set);
	if (use_pselect) {
		struct timespec timeout = { 3, 0 };
		CHECK(pselect(fd + 1, read_set, write_set, NULL, &timeout, NULL) == 1);
	} else {
		struct timeval timeout = { 3, 0 };
		CHECK(select(fd + 1, read_set, write_set, NULL, &timeout) == 1);
	}
	CHECK(FD_ISSET(fd, &set));
}

static volatile sig_atomic_t resized;

static void on_resize(int signo)
{
	(void)signo;
	resized = 1;
}

static const struct winsize updated = { 43, 132, 1056, 688 };

// Send a two-integer status in pieces. Keep a copy of the reader until
// its first word has been consumed. Otherwise both writes can be queued
// before recv starts and a missing MSG_WAITALL would pass unnoticed.
static void send_report(int fd, int reader, pid_t group)
{
	int report[] = { group, 37 };
	CHECK(send(fd, report, sizeof(int), 0) == sizeof(int));
	for (;;) {
		char byte;
		ssize_t n = recv(reader, &byte, 1, MSG_PEEK | MSG_DONTWAIT);
		if (n == -1 && (errno == EAGAIN || errno == EWOULDBLOCK))
			break;
		CHECK(n == 1);
		usleep(1000); // Yield to the reader. The child's alarm bounds the wait.
	}
	CHECK(close(reader) == 0);
	CHECK(send(fd, report + 1, sizeof(int), 0) == sizeof(int));
	// Only the first word of the next record arrives before EOF.
	CHECK(send(fd, report, sizeof(int), 0) == sizeof(int));
	CHECK(shutdown(fd, SHUT_WR) == 0);
}

static void report_group(int tty, int fd, int reader)
{
	char request;
	sigset_t mask;
	struct winsize size;
	struct timespec timeout = { 3, 0 };
	alarm(5);
	CHECK(setpgid(0, 0) == 0);
	// Keep the notification pending until the parent confirms the resize.
	CHECK(sigemptyset(&mask) == 0 && sigaddset(&mask, SIGWINCH) == 0);
	CHECK(sigprocmask(SIG_BLOCK, &mask, NULL) == 0);
	CHECK(signal(SIGWINCH, on_resize) != SIG_ERR);
	CHECK(send(fd, "R", 1, 0) == 1);
	CHECK(recv(fd, &request, 1, 0) == 1 && request == 'G');
	pid_t group = tcgetpgrp(tty);
	CHECK(group == getpgrp());
	CHECK(!resized);
	CHECK(sigprocmask(SIG_SETMASK, NULL, &mask) == 0);
	CHECK(sigdelset(&mask, SIGWINCH) == 0);
	CHECK(pselect(0, NULL, NULL, NULL, &timeout, &mask) == -1 && errno == EINTR);
	CHECK(resized);
	CHECK(ioctl(tty, TIOCGWINSZ, &size) == 0);
	CHECK(size.ws_row == updated.ws_row && size.ws_col == updated.ws_col);
	CHECK(size.ws_xpixel == updated.ws_xpixel && size.ws_ypixel == updated.ws_ypixel);
	send_report(fd, reader, group);
	// SHUT_WR still allows a reply after the leader has reclaimed the tty.
	CHECK(recv(fd, &request, 1, 0) == 1 && request == 'A');
	CHECK(close(fd) == 0);
	_exit(37);
}

static void session(int use_pselect)
{
	int master, tty, pair[2], status;
	char ready;
	alarm(8);
	CHECK(setsid() > 0);
#ifdef __APPLE__
	CHECK(controlling_device(0) == NODEV);
#endif
	CHECK(openpty(&master, &tty, NULL, NULL, NULL) == 0);
	CHECK(ioctl(tty, TIOCSCTTY, 0) == 0);
#ifdef __APPLE__
	struct stat st;
	char name[MAXPATHLEN];
	dev_t device = controlling_device(getpgrp());
	CHECK(device != NODEV);
	CHECK(fstat(tty, &st) == 0 && S_ISCHR(st.st_mode) && st.st_rdev == device);
	check_device_name(device, devname(device, S_IFCHR));
	CHECK(devname_r(device, S_IFCHR, name, sizeof(name)) == name);
	check_device_name(device, name);
#endif
	CHECK(signal(SIGTTOU, SIG_IGN) != SIG_ERR);
	CHECK(tcgetpgrp(tty) == getpgrp());
	CHECK(isatty(tty) == 1);
	struct winsize initial = { 24, 80, 0, 0 };
	CHECK(ioctl(master, TIOCSWINSZ, &initial) == 0);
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
		report_group(tty, pair[1], fd);
	}
	close(pair[1]);
	// The ready byte orders setpgid before tcsetpgrp, with no timing sleeps.
	wait_ready(fd, use_pselect, READ_READY);
	CHECK(recv(fd, &ready, 1, 0) == 1 && ready == 'R');
	CHECK(tcsetpgrp(tty, child) == 0);
	CHECK(tcgetpgrp(tty) == child);
#ifdef __APPLE__
	// The session leader now belongs to a different group than the foreground job.
	CHECK(controlling_device(child) == device);
#endif
	CHECK(ioctl(master, TIOCSWINSZ, &updated) == 0);
	CHECK(send(fd, "G", 1, 0) == 1);
	wait_ready(fd, use_pselect, READ_READY);
	int report[2];
	CHECK(recv(fd, report, sizeof(report), MSG_WAITALL) == sizeof(report));
	CHECK(report[0] == child && report[1] == 37);
	report[0] = report[1] = -1;
	CHECK(recv(fd, report, sizeof(report), MSG_WAITALL) == sizeof(int));
	CHECK(report[0] == child && report[1] == -1);
	CHECK(recv(fd, report, sizeof(report), MSG_WAITALL) == 0);
	CHECK(tcsetpgrp(tty, getpgrp()) == 0);
	CHECK(tcgetpgrp(tty) == getpgrp());
	wait_ready(fd, use_pselect, WRITE_READY);
	CHECK(send(fd, "A", 1, 0) == 1);
	CHECK(waitpid(child, &status, 0) == child);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 37);
	CHECK(waitpid(child, &status, WNOHANG) == -1 && errno == ECHILD);

	// Write readiness also covers an immediate error. Reaping the child
	// above ensures the last peer descriptor is closed before this send.
	struct sigaction ignore = { 0 }, previous;
	ignore.sa_handler = SIG_IGN;
	CHECK(sigemptyset(&ignore.sa_mask) == 0);
	CHECK(sigaction(SIGPIPE, &ignore, &previous) == 0);
	wait_ready(fd, use_pselect, WRITE_READY);
	CHECK(send(fd, report, sizeof(report), 0) == -1 && errno == EPIPE);
	CHECK(sigaction(SIGPIPE, &previous, NULL) == 0);
	CHECK(close(fd) == 0);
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
