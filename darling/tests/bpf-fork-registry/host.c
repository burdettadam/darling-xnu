#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include "fork_registry.h"

static unsigned checks;
#define CHECK(condition) do { ++checks; if (!(condition)) { \
	fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #condition); exit(1); \
} } while (0)

static uint64_t cookie(int fd)
{
	uint64_t value = 0;
	socklen_t len = sizeof(value);
	return getsockopt(fd, SOL_SOCKET, SO_COOKIE, &value, &len) == 0 &&
		len == sizeof(value) ? value : 0;
}

static void expect(const struct darling_bpf_fork_slot* slots, size_t n,
	enum darling_bpf_fork_status expected)
{
	unsigned int counts[DARLING_BPF_REGISTRY_CAPACITY];
	for (size_t i = 0; i < DARLING_BPF_REGISTRY_CAPACITY; ++i)
		counts[i] = 12345;
	CHECK(darling_bpf_fork_plan(slots, n, counts) == expected);
	if (expected != DARLING_BPF_FORK_READY)
		for (size_t i = 0; i < DARLING_BPF_REGISTRY_CAPACITY; ++i)
			if (counts[i] != 12345)
				CHECK(0);
}

static void actual_child(struct darling_bpf_fork_slot* slots, size_t n)
{
	for (size_t i = 0; i < n; ++i)
		slots[i].observed_cookie = cookie(slots[i].fd);
	unsigned int counts[3] = {0};
	CHECK(darling_bpf_fork_plan(slots, n, counts) == DARLING_BPF_FORK_READY);
	CHECK(counts[0] == 2 && counts[1] == 2 && counts[2] == 1);
	/* Replace a numeric alias only in the child. The original cookie may
	 * still exist via another alias, but cannot authorize the reused fd. */
	CHECK(dup2(slots[2].fd, slots[1].fd) == slots[1].fd);
	slots[1].observed_cookie = cookie(slots[1].fd);
	expect(slots, n, DARLING_BPF_FORK_UNVERIFIED);
	_exit(0);
}

int main(void)
{
	int pair[2], other[2];
	CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0);
	CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, other) == 0);
	int alias = fcntl(pair[0], F_DUPFD_CLOEXEC, 0);
	CHECK(alias >= 0);
	uint64_t a = cookie(pair[0]), b = cookie(other[0]);
	CHECK(a && b && a != b && cookie(alias) == a);
	struct darling_bpf_fork_slot valid[] = {
		{pair[0], 1, a, a, 2}, {alias, 1, a, a, 2}, {other[0], 2, b, b, 1}
	};
	struct darling_bpf_fork_slot rows[3];
	unsigned int counts[3] = {0};
	CHECK(darling_bpf_fork_plan(NULL, 0, NULL) == DARLING_BPF_FORK_READY);
	CHECK(darling_bpf_fork_plan(valid, 3, counts) == DARLING_BPF_FORK_READY);
	CHECK(counts[0] == 2 && counts[1] == 2 && counts[2] == 1);
	CHECK(darling_bpf_fork_plan(NULL, 1, counts) == DARLING_BPF_FORK_INVALID);
	CHECK(darling_bpf_fork_plan(valid, 3, NULL) == DARLING_BPF_FORK_INVALID);
	CHECK(darling_bpf_fork_plan(valid, DARLING_BPF_REGISTRY_CAPACITY + 1, counts) == DARLING_BPF_FORK_INVALID);
#define RESET() do { for (size_t i = 0; i < 3; ++i) rows[i] = valid[i]; } while (0)
	RESET(); rows[1].fd = rows[0].fd; expect(rows, 3, DARLING_BPF_FORK_INVALID);
	RESET(); rows[1].fd = -1; expect(rows, 3, DARLING_BPF_FORK_INVALID);
	RESET(); rows[1].description = 0; expect(rows, 3, DARLING_BPF_FORK_INVALID);
	RESET(); rows[1].recorded_cookie = 0; expect(rows, 3, DARLING_BPF_FORK_UNVERIFIED);
	RESET(); rows[1].observed_cookie = 0; expect(rows, 3, DARLING_BPF_FORK_UNVERIFIED);
	RESET(); rows[1].observed_cookie = b; expect(rows, 3, DARLING_BPF_FORK_UNVERIFIED);
	RESET(); rows[1].description = 2; expect(rows, 3, DARLING_BPF_FORK_UNVERIFIED);
	RESET(); rows[2].description = 1; expect(rows, 3, DARLING_BPF_FORK_UNVERIFIED);
	RESET(); rows[0].references = rows[1].references = 1; expect(rows, 3, DARLING_BPF_FORK_INVALID);
	RESET(); rows[0].references = rows[1].references = 3; expect(rows, 3, DARLING_BPF_FORK_BUSY);
	RESET(); rows[1].references = 3; expect(rows, 3, DARLING_BPF_FORK_BUSY);
	CHECK(close(other[0]) == 0);
	RESET(); rows[2].observed_cookie = cookie(rows[2].fd);
	expect(rows, 3, DARLING_BPF_FORK_UNVERIFIED);
	/* Restore an independent actual socket before the fork check. */
	CHECK(close(other[1]) == 0);
	CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, other) == 0);
	valid[2] = (struct darling_bpf_fork_slot){other[0], 2, cookie(other[0]), cookie(other[0]), 1};
	CHECK(valid[2].recorded_cookie && valid[2].recorded_cookie != a);
	pid_t child = fork();
	CHECK(child >= 0);
	if (!child)
		actual_child(valid, 3);
	int status = 0;
	CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
	CHECK(cookie(alias) == a);
	CHECK(darling_bpf_fork_plan(valid, 3, counts) == DARLING_BPF_FORK_READY);
	CHECK(close(alias) == 0 && close(pair[0]) == 0 && close(pair[1]) == 0);
	CHECK(close(other[0]) == 0 && close(other[1]) == 0);
	printf("BPF fork registry planner: %u parent checks and successful actual Linux child controls\n", checks);
	return 0;
}
