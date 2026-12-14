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
		fprintf(stderr, "cmd=%#x soft=%d expected=%#lx got=%#lx reads=%d writes=%d\n",
			(unsigned)cmd, soft, expected, actual, reads, writes);
		failures++;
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
	return failures != 0;
}
