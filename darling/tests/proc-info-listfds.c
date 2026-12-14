// Build in the guest with cc proc-info-listfds.c -o proc-info-listfds.
// A caller that sizes its buffer in bytes must be able to find aliases even
// when descriptor numbers are sparse and the open set grows past 64 entries.
#include <fcntl.h>
#include <libproc.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/proc_info.h>
#include <sys/socket.h>
#include <unistd.h>

static int expect_fd(const struct proc_fdinfo *list, size_t count, int fd, int type)
{
	int found = 0;
	for (size_t i = 0; i < count; ++i) {
		if (list[i].proc_fd != fd)
			continue;
		if (type >= 0 && list[i].proc_fdtype != (unsigned)type) {
			fprintf(stderr, "fd %d has unexpected type %u\n", fd, list[i].proc_fdtype);
			return 1;
		}
		++found;
	}
	if (found != (type >= 0 ? 1 : 0)) {
		fprintf(stderr, "fd %d appears %d times\n", fd, found);
		return 1;
	}
	return 0;
}

enum { alias_count = 65 };

static int check_list(const int *aliases, int file, int socket_fd, int hole)
{
	int bytes = proc_pidinfo(getpid(), PROC_PIDLISTFDS, 0, NULL, 0);
	if (bytes <= 0)
		return 1;
	struct proc_fdinfo *list = malloc(bytes);
	if (list == NULL)
		return 1;
	int used = proc_pidinfo(getpid(), PROC_PIDLISTFDS, 0, list, bytes);
	if (used <= 0 || used > bytes || used % PROC_PIDLISTFD_SIZE != 0) {
		free(list);
		return 1;
	}

	size_t count = used / PROC_PIDLISTFD_SIZE;
	int failed = expect_fd(list, count, file, PROX_FDTYPE_VNODE);
	failed |= expect_fd(list, count, socket_fd, PROX_FDTYPE_SOCKET);
	failed |= expect_fd(list, count, hole, -1);
	for (int i = 0; i < alias_count; ++i)
		failed |= expect_fd(list, count, aliases[i], PROX_FDTYPE_PIPE);
	free(list);
	return failed;
}

int main(void)
{
	int ends[2], sockets[2], aliases[alias_count];
	int file = open("/dev/null", O_RDONLY);
	if (file < 0 || pipe(ends) || socketpair(AF_UNIX, SOCK_STREAM, 0, sockets))
		return 2;
	for (int i = 0; i < alias_count; ++i) {
		aliases[i] = fcntl(ends[0], F_DUPFD, i == 0 ? 128 : 3);
		if (aliases[i] < 0)
			return 2;
	}
	int hole = fcntl(ends[1], F_DUPFD, 100);
	if (hole < 0 || close(hole) || fcntl(aliases[0], F_SETFD, FD_CLOEXEC))
		return 2;
	if (check_list(aliases, file, sockets[0], hole) ||
	    fcntl(aliases[0], F_GETFD) != FD_CLOEXEC || fcntl(ends[0], F_GETFD) != 0)
		return 1;
	puts("PASS: sparse descriptor list and alias flags");
	return 0;
}
