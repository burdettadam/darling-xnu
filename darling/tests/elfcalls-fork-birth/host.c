#include <elfcalls.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

struct elf_calls* _elfcalls;
size_t _elfcalls_size;
#define ELFCALLS_HAS_FIELD(field) (_elfcalls && _elfcalls_size >= offsetof(struct elf_calls, field) + sizeof(_elfcalls->field))
#include ACCESSOR_INC

static char events[16];
static int event_count, reply;
static void mark(char event) { events[event_count++] = event; }
static int ready(uint64_t operation) { (void)operation; mark('R'); return reply; }
static int cancel(uint64_t operation) { (void)operation; mark('C'); return 0; }
static int cancel_channel(int channel) { (void)channel; mark('D'); return 0; }
static int receive_channel(int channel) { (void)channel; mark('H'); return 3; }
static int create_child(int* channel) { (void)channel; return -ENOSYS; }
static void wait_for_fork_child(const struct elf_calls* loader, uint64_t operation, int child, int channel) {
	(void)operation; (void)child;
	loader->native_fork_child_pidfd(channel);
	mark('W');
}
#define dserver_rpc_fork_parent_ready ready
#define dserver_rpc_fork_cancel cancel

static int sequence(struct elf_calls* loader) {
	uint64_t operation = 7;
	int ret = 55, parent_channel = 9;
	mark('P'); /* Parent libc and psynch callbacks have returned. */
#include PARENT_INC
	return ret;
}

static int check(int okay, const char* name) {
	if (!okay) fprintf(stderr, "FAIL: %s\n", name);
	return okay ? 0 : 1;
}

int main(void) {
	struct elf_calls table = {0};
	table.native_fork_with_child_handle = create_child;
	table.native_fork_child_pidfd = receive_channel;
	table.native_fork_cancel_child_handle = cancel_channel;
	_elfcalls = &table;
	_elfcalls_size = offsetof(struct elf_calls, native_fork_cancel_child_handle);
	int failed = check(native_fork_operations() == NULL, "short table refuses appended callback");
	_elfcalls_size = sizeof(table);
	failed += check(native_fork_operations() == &table, "complete table accepted");
	table.native_fork_cancel_child_handle = NULL;
	failed += check(native_fork_operations() == NULL, "null callback refused");
	table.native_fork_cancel_child_handle = cancel_channel;
	event_count = 0; reply = 0;
	failed += check(sequence(&table) == 55 && event_count == 4 && !memcmp(events, "PRHW", 4),
		"ready precedes child receipt and wait");
	event_count = 0; reply = -EOPNOTSUPP;
	failed += check(sequence(&table) == 55 && event_count == 4 && !memcmp(events, "PRCD", 4),
		"ready refusal cancels operation and channel without receipt");
	if (!failed) puts("PASS");
	return failed != 0;
}
