// Exercise FIODTYPE with real descriptors and modeled guest device names.
#include <errno.h>
#include <fcntl.h>
#include <pty.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <darling/emulation/conversion/ioctl/ioctl.h>
#include <darling/emulation/xnu_syscall/bsd/helper/ioctl/filio.h>
#include <darling/emulation/xnu_syscall/bsd/impl/ioctl/ioctl.h>

static const char *guest_path;

int fdpath(int fd, char *buf, size_t length)
{
	if (fd < 0)
		return -EBADF;
	if (strlen(guest_path) >= length)
		abort();
	strcpy(buf, guest_path);
	return 0;
}

long __real_ioctl(int fd, int request, void *arg)
{
	if (request != TCGETS)
		abort();
	return ioctl(fd, request, arg) < 0 ? -errno : 0;
}

void __simple_kprintf(const char *format, ...) {}

static void check(int fd, const char *path, int expected)
{
	int type = -1, rc = -1;
	guest_path = path;
	if (handle_filio(fd, BSD_FIODTYPE, &type, &rc) != IOCTL_HANDLED ||
			rc != 0 || type != expected) {
		fprintf(stderr, "FIODTYPE %s expected %d got %d rc=%d\n", path, expected, type, rc);
		exit(1);
	}
}

int main(void)
{
	enum { D_TAPE = 1, D_DISK = 2, D_TTY = 3 };
	int master, slave, other = open("/dev/null", O_RDWR);
	if (other < 0 || openpty(&master, &slave, NULL, NULL, NULL))
		return 1;
	check(slave, "/dev/console", D_TTY);
	check(master, "/Volumes/SystemRoot/dev/ptmx", D_TTY);
	check(slave, "/dev/pts/1", D_TTY);
	check(other, "/dev/console", D_DISK);
	check(other, "/dev/null", D_DISK);
	check(other, "/dev/st0", D_TAPE);
	check(slave, "/tmp/console", D_DISK);
	int rc, type = -1;
	if (handle_filio(-1, BSD_FIODTYPE, &type, &rc) != IOCTL_HANDLED ||
			rc != -EBADF || type != -1)
		return 1;
	if (handle_filio(slave, BSD_FIODTYPE, NULL, &rc) != IOCTL_HANDLED || rc != -EFAULT)
		return 1;
	close(master);
	close(slave);
	close(other);
	puts("terminal device type checks passed");
	return 0;
}
