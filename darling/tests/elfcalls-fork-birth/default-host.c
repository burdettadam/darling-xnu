#include <elfcalls.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

struct elf_calls* _elfcalls;
size_t _elfcalls_size;
#define ELFCALLS_HAS_FIELD(field) (_elfcalls && _elfcalls_size >= offsetof(struct elf_calls, field) + sizeof(_elfcalls->field))
#include ACCESSOR_INC

static int received;
static int child_handle(int channel) { (void)channel; ++received; return 3; }
static int create_child(int* channel) { (void)channel; return -1; }
static void wait_for_fork_child(const struct elf_calls* loader, uint64_t operation, int child, int channel) {
	(void)operation; (void)child; loader->native_fork_child_pidfd(channel);
}
static void sequence(struct elf_calls* loader) {
	uint64_t operation = 7;
	int ret = 55, parent_channel = 9;
#include PARENT_INC
}
int main(void) {
	struct elf_calls table = {0};
	table.native_fork_with_child_handle = create_child;
	table.native_fork_child_pidfd = child_handle;
	_elfcalls = &table; _elfcalls_size = sizeof(table);
	if (native_fork_operations() != &table) return 1;
	sequence(&table);
	if (received != 1) return 2;
	puts("PASS default-off old loader ABI");
	return 0;
}
