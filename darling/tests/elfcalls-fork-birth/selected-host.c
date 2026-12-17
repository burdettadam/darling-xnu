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
    if (selected_child_endpoint(pair[0]) != pair[0]) return 5;
    if (selected_child_endpoint(-1) != -1) return 6;
    int stream[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, stream)) return 7;
    if (selected_child_endpoint(stream[0]) != stream[0]) return 8;
    close(stream[0]); close(stream[1]);
    close(pair[0]); close(pair[1]);
    puts("PASS selected descriptor range");
    return 0;
}
