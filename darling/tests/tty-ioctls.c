// Terminal ioctls through the BSD interface, on a pseudo terminal made with openpty():
//  - openpty, TIOCPTYGNAME and ptsname_r identify the same slave
//  - isatty() is true for the terminal and false (ENOTTY) for a pipe and a regular file
//  - tcdrain() (ioctl TIOCDRAIN) returns 0 on a terminal and fails with
//    ENOTTY on a pipe
//  - tcgetattr()/tcsetattr() round trip with TCSANOW, TCSADRAIN and TCSAFLUSH
//  - tcflow() accepts all four actions and sends enabled flow characters unchanged
//  - TIOCGETA on something that is not a terminal fails with ENOTTY and does not write to the caller's buffer
//  - TIOCEXCL and TIOCNXCL succeed on a terminal
//  - TIOCGWINSZ returns what TIOCSWINSZ stored
// The expectations follow isatty(3), tcdrain(3), tcgetattr(3), tcflow(3) and tty(4). No display is needed.
#include <errno.h>
#include <fcntl.h>
#include <limits.h>

#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/ttycom.h>
#include <termios.h>
#include <unistd.h>
#include <util.h>

static int failures;

#define CHECK(cond, msg) do { if (!(cond)) { printf("FAIL: %s (errno %d)\n", msg, errno); failures++; } } while (0)

static void check_slave_name(int master, int slave, const char *name, int pipe_fd)
{
	char path[IOCPARM_LEN(TIOCPTYGNAME)];
	struct stat named, opened;
	size_t len = strnlen(name, PATH_MAX);
	if (!len || len >= sizeof(path)) {
		CHECK(0, "openpty returns a name that fits TIOCPTYGNAME");
		return;
	}
	CHECK(stat(name, &named) == 0 && fstat(slave, &opened) == 0 &&
		S_ISCHR(named.st_mode) && S_ISCHR(opened.st_mode) && named.st_rdev == opened.st_rdev,
		"openpty names the opened slave device");
	memset(path, 0xa5, sizeof(path));
	CHECK(ioctl(master, TIOCPTYGNAME, path) == 0 && !memcmp(path, name, len + 1),
		"TIOCPTYGNAME returns the complete slave name");
	memset(path, 0xa5, sizeof(path));
	CHECK(ptsname_r(master, path, len + 1) == 0 && !memcmp(path, name, len + 1),
		"ptsname_r accepts an exact fit including the terminator");
	errno = 0;
	CHECK(ptsname_r(master, path, len) == -1 && errno == ERANGE,
		"ptsname_r needs room for the terminator");

	char untouched[sizeof(path)];
	memset(untouched, 0xa5, sizeof(untouched));
	memcpy(path, untouched, sizeof(path));
	errno = 0;
	CHECK(ioctl(pipe_fd, TIOCPTYGNAME, path) == -1 && errno == ENOTTY &&
		!memcmp(path, untouched, sizeof(path)), "TIOCPTYGNAME leaves the buffer alone on a pipe");
}


static void check_noncanonical_values(int fd, struct termios settings)
{
	// termios(4) defines MIN and TIME as numeric values in noncanonical mode.
	const cc_t cases[][2] = { {1, 0}, {0, 0}, {0, 1}, {1, 1}, {255, 0}, {0, 255} };
	settings.c_lflag &= ~(tcflag_t)ICANON;
	settings.c_cc[VEOL] = _POSIX_VDISABLE;
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
		struct termios observed;
		settings.c_cc[VMIN] = cases[i][0];
		settings.c_cc[VTIME] = cases[i][1];
		CHECK(tcsetattr(fd, TCSANOW, &settings) == 0 && tcgetattr(fd, &observed) == 0 &&
			!(observed.c_lflag & ICANON) && observed.c_cc[VMIN] == cases[i][0] &&
			observed.c_cc[VTIME] == cases[i][1] && observed.c_cc[VEOL] == _POSIX_VDISABLE,
			"noncanonical MIN and TIME retain numeric values alongside disabled VEOL");
	}
}

static void check_soft_settings(int fd, struct termios settings)
{
	const int actions[] = { TCSANOW, TCSADRAIN, TCSAFLUSH };
	struct termios before, observed;
	if (cfsetispeed(&settings, B9600) || cfsetospeed(&settings, B9600) ||
		tcsetattr(fd, TCSANOW, &settings) || tcgetattr(fd, &before)) {
		CHECK(0, "prepare initial terminal settings");
		return;
	}
	CHECK(cfgetispeed(&before) == B9600 && cfgetospeed(&before) == B9600,
		"ordinary tcsetattr sets both speeds");
	settings = before;
	settings.c_cflag ^= CLOCAL;
	CHECK(cfsetispeed(&settings, B19200) == 0 && cfsetospeed(&settings, B19200) == 0,
		"prepare different terminal speeds");
	for (size_t i = 0; i < sizeof(actions) / sizeof(actions[0]); ++i) {
		settings.c_lflag ^= ECHO;
		CHECK(tcsetattr(fd, actions[i] | TCSASOFT, &settings) == 0 &&
			tcgetattr(fd, &observed) == 0 &&
			(observed.c_lflag & ECHO) == (settings.c_lflag & ECHO) &&
			observed.c_cflag == before.c_cflag &&
			cfgetispeed(&observed) == cfgetispeed(&before) &&
			cfgetospeed(&observed) == cfgetospeed(&before),
			"TCSASOFT changes echo while preserving control flags and speeds");
	}
	CHECK(tcsetattr(fd, TCSANOW, &settings) == 0 && tcgetattr(fd, &observed) == 0 &&
		(observed.c_cflag & CLOCAL) == (settings.c_cflag & CLOCAL) &&
		cfgetospeed(&observed) == B19200, "ordinary tcsetattr can still change control settings");
}

static void check_output_flags(int fd, struct termios settings)
{
	const tcflag_t flags[] = { OCRNL, ONOCR, ONLRET };
	const tcflag_t tabs[] = { TAB0, TAB1, TAB2, TAB3 };
	const tcflag_t delays[] = { 0, OFILL, OFDEL, NL1, CR1, CR2, CR3, FF1, BS1, VT1,
		OFILL | OFDEL | NL1 | CR3 | FF1 | BS1 | VT1 };
	const tcflag_t mask = OPOST | ONLCR | TABDLY | OCRNL | ONOCR | ONLRET |
		OFILL | OFDEL | NLDLY | CRDLY | FFDLY | BSDLY | VTDLY;
	const size_t count = sizeof(flags) / sizeof(flags[0]);
	for (unsigned int i = 0; i < (1u << count); ++i) {
		struct termios observed;
		settings.c_oflag = OPOST;
		for (size_t bit = 0; bit < count; ++bit) {
			if (i & (1u << bit))
				settings.c_oflag |= flags[bit];
		}
		for (size_t j = 0; j < sizeof(tabs) / sizeof(tabs[0]); ++j) {
			settings.c_oflag = (settings.c_oflag & ~(tcflag_t)TABDLY) | tabs[j];
			CHECK(tcsetattr(fd, TCSANOW, &settings) == 0, "set tab, CR and NL output flags");
			CHECK(tcgetattr(fd, &observed) == 0 && (observed.c_oflag & mask) == settings.c_oflag,
				"tab delays and expansion round trip independently of CR and NL flags");
		}
	}
	for (size_t i = 0; i < sizeof(delays) / sizeof(delays[0]); ++i) {
		struct termios observed;
		settings.c_oflag = OPOST | ONLCR | TAB3 | delays[i];
		CHECK(tcsetattr(fd, TCSADRAIN | TCSASOFT, &settings) == 0, "set output delays and fill flags");
		CHECK(tcgetattr(fd, &observed) == 0 && (observed.c_oflag & mask) == settings.c_oflag,
			"soft update preserves output delays, fill flags and tab expansion");
	}
}

static void check_flush_queues(int master, int slave, struct termios settings)
{
	// tty(4) defines a zero mask as both queues. pty(4) reports each
	// flushed direction to the master when packet mode is enabled.
	const int masks[] = { FWRITE, FREAD, FREAD | FWRITE, 0 };
	settings.c_lflag &= ~(tcflag_t)(ICANON | ECHO);
	settings.c_cc[VMIN] = 1;
	settings.c_cc[VTIME] = 0;
	int packets = 1;
	CHECK(tcsetattr(slave, TCSAFLUSH, &settings) == 0, "prepare noncanonical input for flush");
	CHECK(ioctl(master, TIOCPKT, &packets) == 0, "enable PTY flush notifications");
	for (size_t i = 0; i < sizeof(masks) / sizeof(masks[0]); ++i) {
		int mask = masks[i];
		int queues = mask ? mask : (FREAD | FWRITE);
		int expected = ((queues & FREAD) ? TIOCPKT_FLUSHREAD : 0) |
			((queues & FWRITE) ? TIOCPKT_FLUSHWRITE : 0);
		struct pollfd input = { .fd = slave, .events = POLLIN };
		struct pollfd status = { .fd = master, .events = POLLIN };
		unsigned char byte;
		CHECK(write(master, "q", 1) == 1 && poll(&input, 1, 1000) == 1,
			"slave has queued input before flush");
		CHECK(ioctl(slave, TIOCFLUSH, &mask) == 0, "flush selected terminal queues");
		CHECK(poll(&status, 1, 1000) == 1 && read(master, &byte, 1) == 1 &&
			(byte & (TIOCPKT_FLUSHREAD | TIOCPKT_FLUSHWRITE)) == expected,
			"packet reports the selected flush directions");
		if (queues & FREAD)
			CHECK(poll(&input, 1, 0) == 0, "input flush discards the pending byte");
		else
			CHECK(poll(&input, 1, 0) == 1 && read(slave, &byte, 1) == 1 && byte == 'q',
				"output-only flush preserves the pending input byte");
	}
	packets = 0;
	CHECK(ioctl(master, TIOCPKT, &packets) == 0, "disable PTY flush notifications");
}


int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	alarm(30);

	int master = -1, slave = -1;
	char name[PATH_MAX];
	memset(name, 0xa5, sizeof(name));
	if (openpty(&master, &slave, name, NULL, NULL) != 0) {
		printf("FAIL: openpty: %s\n", strerror(errno));
		return 1;
	}
	int pfd[2];
	if (pipe(pfd) != 0)
		return 1;
	check_slave_name(master, slave, name, pfd[0]);
	char path[] = "/tmp/tty-ioctls.XXXXXX";
	int file = mkstemp(path);
	if (file < 0)
		return 1;
	unlink(path);

	// isatty
	errno = 0;
	CHECK(isatty(slave) == 1, "isatty(slave) is 1");
	errno = 0;
	CHECK(isatty(pfd[0]) == 0 && errno == ENOTTY, "isatty(pipe) is 0 with ENOTTY");
	errno = 0;
	CHECK(isatty(file) == 0 && errno == ENOTTY, "isatty(file) is 0 with ENOTTY");

	// tcdrain
	errno = 0;
	CHECK(tcdrain(slave) == 0, "tcdrain(slave) with nothing pending returns 0");
	// output the master has not read yet keeps a drain waiting on some systems: let the master read it first
	CHECK(write(slave, "hello", 5) == 5, "write to the slave");
	char buf[64];
	CHECK(read(master, buf, sizeof(buf)) >= 5, "the master reads what the slave wrote");
	errno = 0;
	CHECK(tcdrain(slave) == 0, "tcdrain(slave) after the output was read returns 0");
	CHECK(ioctl(slave, TIOCDRAIN, 0) == 0, "ioctl(TIOCDRAIN) returns 0");
	errno = 0;
	CHECK(tcdrain(pfd[1]) == -1 && errno == ENOTTY, "tcdrain(pipe) fails with ENOTTY");
	errno = 0;
	CHECK(tcdrain(file) == -1 && errno == ENOTTY, "tcdrain(file) fails with ENOTTY");

	// tcgetattr / tcsetattr
	struct termios t, u;
	CHECK(tcgetattr(slave, &t) == 0, "tcgetattr(slave)");
	struct termios orig = t;
	t.c_lflag &= ~(tcflag_t)ECHO;
	CHECK(tcsetattr(slave, TCSANOW, &t) == 0, "tcsetattr(TCSANOW)");
	CHECK(tcgetattr(slave, &u) == 0 && !(u.c_lflag & ECHO), "ECHO is off after TCSANOW");
	t.c_lflag |= ECHO;
	CHECK(tcsetattr(slave, TCSADRAIN, &t) == 0, "tcsetattr(TCSADRAIN)");
	CHECK(tcgetattr(slave, &u) == 0 && (u.c_lflag & ECHO), "ECHO is on after TCSADRAIN");
	t.c_lflag &= ~(tcflag_t)ECHO;
	CHECK(tcsetattr(slave, TCSAFLUSH, &t) == 0, "tcsetattr(TCSAFLUSH)");
	CHECK(tcgetattr(slave, &u) == 0 && !(u.c_lflag & ECHO), "ECHO is off after TCSAFLUSH");
	check_soft_settings(slave, orig);
	check_noncanonical_values(slave, orig);
	check_output_flags(slave, orig);
	check_flush_queues(master, slave, orig);

	CHECK(tcsetattr(slave, TCSANOW, &orig) == 0, "tcsetattr restores the original settings");

	// TIOCGETA on a non-terminal fails and leaves the caller's buffer alone
	struct termios untouched;
	memset(&untouched, 0xA5, sizeof(untouched));
	u = untouched;
	errno = 0;
	CHECK(tcgetattr(pfd[0], &u) == -1 && errno == ENOTTY, "tcgetattr(pipe) fails with ENOTTY");
	CHECK(memcmp(&u, &untouched, sizeof(u)) == 0, "a failed tcgetattr does not write to the caller's struct");
	CHECK(tcsetattr(pfd[1], TCSANOW | TCSASOFT, &orig) == -1 && errno == ENOTTY,
		"tcsetattr with TCSASOFT fails on a pipe");

	// tcflow
	CHECK(tcflow(slave, TCOOFF) == 0, "tcflow(TCOOFF) returns 0");
	CHECK(tcflow(slave, TCOON) == 0, "tcflow(TCOON) returns 0");
	t = orig;
	t.c_iflag |= IXOFF;
	t.c_oflag |= OPOST | ONLCR;
	t.c_cc[VSTOP] = '\n';
	t.c_cc[VSTART] = 'R';
	CHECK(tcsetattr(slave, TCSANOW, &t) == 0, "set flow characters with output processing enabled");
	const int send_actions[] = { TCIOFF, TCION };
	const char flow_chars[] = { '\n', 'R' };
	struct pollfd readable = { .fd = master, .events = POLLIN };
	for (size_t i = 0; i < sizeof(send_actions) / sizeof(send_actions[0]); ++i) {
		CHECK(tcflow(slave, send_actions[i]) == 0, "sending a flow character returns 0");
		CHECK(poll(&readable, 1, 1000) == 1 && read(master, buf, sizeof(buf)) == 1 && buf[0] == flow_chars[i],
		      "flow characters bypass normal output processing");
	}
	t.c_cc[VSTART] = t.c_cc[VSTOP] = _POSIX_VDISABLE;
	CHECK(tcsetattr(slave, TCSANOW, &t) == 0, "disable both flow characters");
	CHECK(tcflow(slave, TCIOFF) == 0 && tcflow(slave, TCION) == 0, "disabled flow characters return 0");
	CHECK(write(slave, "x", 1) == 1 && poll(&readable, 1, 1000) == 1 &&
	      read(master, buf, sizeof(buf)) == 1 && buf[0] == 'x', "disabled flow characters emit no bytes");
	CHECK(tcsetattr(slave, TCSANOW, &orig) == 0, "restore settings after tcflow");
	const int flow_actions[] = { TCOOFF, TCOON, TCIOFF, TCION };
	for (size_t i = 0; i < sizeof(flow_actions) / sizeof(flow_actions[0]); ++i) {
		errno = 0;
		CHECK(tcflow(pfd[1], flow_actions[i]) == -1 && errno == ENOTTY, "tcflow(pipe) fails with ENOTTY");
		errno = 0;
		CHECK(tcflow(-1, flow_actions[i]) == -1 && errno == EBADF, "tcflow(-1) fails with EBADF");
	}

	// exclusive use
	CHECK(ioctl(slave, TIOCEXCL, 0) == 0, "ioctl(TIOCEXCL) on the terminal");
	CHECK(ioctl(slave, TIOCNXCL, 0) == 0, "ioctl(TIOCNXCL) on the terminal");

	// window size
	struct winsize ws = { .ws_row = 31, .ws_col = 97 }, got;
	CHECK(ioctl(master, TIOCSWINSZ, &ws) == 0, "ioctl(TIOCSWINSZ)");
	CHECK(ioctl(slave, TIOCGWINSZ, &got) == 0 && got.ws_row == 31 && got.ws_col == 97, "TIOCGWINSZ returns what TIOCSWINSZ stored");

	if (failures == 0)
		printf("PASS: tty ioctls on a pseudo terminal\n");
	return failures ? 1 : 0;
}
