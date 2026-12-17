#define _GNU_SOURCE
#include <elfcalls.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <unistd.h>

struct elf_calls* _elfcalls;
size_t _elfcalls_size;
#define ELFCALLS_HAS_FIELD(field) (_elfcalls && _elfcalls_size >= offsetof(struct elf_calls, field) + sizeof(_elfcalls->field))
#include ACCESSOR_INC
#include ENDPOINT_INC

int main(void) {
    struct elf_calls table = {0};
    _elfcalls = &table;
    _elfcalls_size = offsetof(struct elf_calls, native_fork_with_child_resources);
    if (native_fork_resource_operations()) return 1;
    _elfcalls_size = sizeof(table);
    if (native_fork_resource_operations()) return 2;
    table.native_fork_with_child_resources = (void*)1;
    if (!native_fork_resource_operations()) return 3;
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
    puts("PASS selected endpoint and ABI");
    return 0;
}
