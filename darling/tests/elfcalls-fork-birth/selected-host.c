#define _GNU_SOURCE
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <unistd.h>

#include ENDPOINT_INC

int main(void) {
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, pair)) return 4;
    char value[32];
    snprintf(value, sizeof(value), "%d", pair[0]);
    setenv("DARLING_SELECTED_FORK_INITIAL_MEMORY_OWNER_FD", value, 1);
    if (selected_child_endpoint("DARLING_SELECTED_FORK_INITIAL_MEMORY_OWNER_FD") != pair[0]) return 5;
    setenv("DARLING_SELECTED_FORK_INITIAL_MEMORY_OWNER_FD", "-1", 1);
    if (selected_child_endpoint("DARLING_SELECTED_FORK_INITIAL_MEMORY_OWNER_FD") != -1) return 6;
    setenv("DARLING_SELECTED_FORK_INITIAL_MEMORY_OWNER_FD", "garbage", 1);
    if (selected_child_endpoint("DARLING_SELECTED_FORK_INITIAL_MEMORY_OWNER_FD") != -1) return 7;
    close(pair[0]); close(pair[1]);
    puts("PASS selected endpoint shape");
    return 0;
}
