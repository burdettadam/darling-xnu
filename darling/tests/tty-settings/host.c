// A Linux PTY may normalize or reject non-CS8 widths. Observe the actual
// termios handler at the ioctl boundary, including those settings.
#include <stdio.h>
#include <stdlib.h>
// The TCGETS control word uses kernel baud encodings.
#include <asm/termbits.h>
#include <darling/emulation/xnu_syscall/bsd/helper/ioctl/termios.h>
#include <darling/emulation/conversion/ioctl/termios.h>

static struct linux_termios native;
static int reads, writes, expected_request, checks, failures;

long __real_ioctl(int fd, int request, void *arg)
{
	if (request == LINUX_TCGETS) {
		*(struct linux_termios *)arg = native;
		reads++;
	} else if (request == expected_request) {
		native = *(const struct linux_termios *)arg;
		writes++;
	} else {
		abort();
	}
	return 0;
}

int __simple_sprintf(char *buffer, const char *format, ...) { abort(); }
long sys_write_nocancel(int fd, const void *buf, size_t size) { abort(); }

static void check(int cmd, struct bsd_termios *settings, unsigned long expected, int soft)
{
	int rc = -1;
	checks++;
	reads = writes = 0;
	if (handle_termios(42, cmd, settings, &rc) != IOCTL_HANDLED || rc != 0)
		abort();
	int get = cmd == (int)BSD_TIOCGETA;
	unsigned long actual = get ? settings->c_cflag : native.c_cflag;
	if (actual != expected || reads != (get || soft) || writes != !get) {
		if (failures < 4)
			fprintf(stderr, "cmd=%#x soft=%d expected=%#lx got=%#lx reads=%d writes=%d\n",
				(unsigned)cmd, soft, expected, actual, reads, writes);
		failures++;
	}
}

// Compare against Linux's kernel encodings, independently of the adapter.
static const struct {
	unsigned int code;
	unsigned long baud;
} rates[] = {
	{ B0, 0 }, { B50, 50 }, { B75, 75 }, { B110, 110 }, { B134, 134 },
	{ B150, 150 }, { B200, 200 }, { B300, 300 }, { B600, 600 },
	{ B1200, 1200 }, { B1800, 1800 }, { B2400, 2400 }, { B4800, 4800 },
	{ B9600, 9600 }, { B19200, 19200 }, { B38400, 38400 },
	{ B57600, 57600 }, { B115200, 115200 }, { B230400, 230400 },
	{ B460800, 460800 }, { B500000, 500000 }, { B576000, 576000 },
	{ B921600, 921600 }, { B1000000, 1000000 }, { B1152000, 1152000 },
	{ B1500000, 1500000 }, { B2000000, 2000000 }, { B2500000, 2500000 },
	{ B3000000, 3000000 }, { B3500000, 3500000 }, { B4000000, 4000000 },
};

static void check_speeds(void)
{
	const unsigned count = sizeof(rates) / sizeof(rates[0]);
	expected_request = LINUX_TCSETS;
	for (unsigned i = 0; i < count; i++) {
		for (unsigned j = 0; j < count; j++) {
			unsigned int flags = CREAD | CS8 | rates[i].code | (rates[j].code << IBSHIFT);
			struct bsd_termios settings = {0};
			native.c_cflag = flags;
			check(BSD_TIOCGETA, &settings, BSD_CREAD | BSD_CS8, 0);
			unsigned long input = rates[j].code == B0 ? rates[i].baud : rates[j].baud;
			if (settings.c_ospeed != rates[i].baud || settings.c_ispeed != input) {
				if (!failures)
					fprintf(stderr, "expected speeds %lu/%lu got %lu/%lu\n",
						rates[i].baud, input, settings.c_ospeed, settings.c_ispeed);
				failures++;
			}
			// Zero input follows output. Equal speeds use one code on write.
			settings.c_ospeed = rates[i].baud;
			settings.c_ispeed = rates[j].baud;
			native.c_cflag = 0;
			check(BSD_TIOCSETA, &settings, i == j ? flags & ~CIBAUD : flags, 0);
			native.c_cflag = flags;
			settings.c_cflag = BSD_CIGNORE;
			settings.c_ospeed = settings.c_ispeed = 0;
			check(BSD_TIOCSETA, &settings, flags, 1);
		}
	}

	// Darwin also names four rates without exact Linux TCSETS codes.
	struct bsd_termios settings = { .c_ospeed = 7200, .c_ispeed = 76800 };
	check(BSD_TIOCSETA, &settings, B4800 | (B57600 << IBSHIFT), 0);
	settings.c_ospeed = 14400;
	settings.c_ispeed = 28800;
	check(BSD_TIOCSETA, &settings, B9600, 0);
}

// Compare Linux <asm/termbits.h> with bsd/sys/termios.h. Darwin has no
// IUCLC, OLCUC or XCASE. Exercise all eight combinations independently.
static void check_soft_case_flags(int setter, int request)
{
	expected_request = request;
	for (unsigned bits = 0; bits < 8; ++bits) {
		unsigned int input = bits & 1 ? IUCLC : 0;
		unsigned int output = bits & 2 ? OLCUC : 0;
		unsigned int local = bits & 4 ? XCASE : 0;
		native.c_iflag = input | ICRNL;
		native.c_oflag = output | ONLCR;
		native.c_lflag = local | ICANON;
		native.c_cflag = CS8 | B9600;
		struct bsd_termios settings = {
			.c_iflag = BSD_IXON, .c_oflag = BSD_OPOST,
			.c_lflag = BSD_ECHO, .c_cflag = BSD_CIGNORE,
		};
		check(setter, &settings, CS8 | B9600, 1);
		if (native.c_iflag != (input | IXON) || native.c_oflag != (output | OPOST) ||
				native.c_lflag != (local | ECHO)) {
			fprintf(stderr, "soft update %#x lost case flags %#x or retained stale flags\n",
					(unsigned)setter, bits);
			failures++;
		}
		// A full replacement still starts from the caller's settings.
		settings.c_cflag = BSD_CS8;
		check(setter, &settings, CS8, 0);
		if (native.c_iflag != IXON || native.c_oflag != OPOST || native.c_lflag != ECHO) {
			fprintf(stderr, "full update %#x retained stale flags\n", (unsigned)setter);
			failures++;
		}
	}
}

int main(void)
{
	const unsigned int widths[] = { CS5, CS6, CS7, CS8 };
	const unsigned long guest[] = { BSD_CS5, BSD_CS6, BSD_CS7, BSD_CS8 };
	const int setters[] = { BSD_TIOCSETA, BSD_TIOCSETAW, BSD_TIOCSETAF };
	const int requests[] = { LINUX_TCSETS, LINUX_TCSETSW, LINUX_TCSETSF };
	const unsigned count = sizeof(widths) / sizeof(widths[0]);
	for (unsigned i = 0; i < count; i++) {
		unsigned int flags = widths[i] | CREAD | CLOCAL | CSTOPB | B9600;
		unsigned long bflags = guest[i] | BSD_CREAD | BSD_CLOCAL | BSD_CSTOPB;
		struct bsd_termios settings = {0};
		native.c_cflag = flags;
		check(BSD_TIOCGETA, &settings, bflags, 0);
		for (unsigned j = 0; j < sizeof(setters) / sizeof(setters[0]); j++) {
			expected_request = requests[j];
			settings.c_cflag = bflags;
			native.c_cflag = widths[(i + 1) % count] | B19200;
			check(setters[j], &settings, flags, 0);
			settings.c_cflag = BSD_CIGNORE | guest[(i + 1) % count];
			native.c_cflag = flags;
			check(setters[j], &settings, flags, 1);
		}
	}
	printf("terminal width checks=%d failures=%d\n", checks, failures);
	int before = checks;
	check_speeds();
	printf("terminal speed checks=%d total failures=%d\n", checks - before, failures);
	before = checks;
	for (unsigned j = 0; j < sizeof(setters) / sizeof(setters[0]); j++)
		check_soft_case_flags(setters[j], requests[j]);
	printf("case flag checks=%d total failures=%d\n", checks - before, failures);
	return failures != 0;
}
