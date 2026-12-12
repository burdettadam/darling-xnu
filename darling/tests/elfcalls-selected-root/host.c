/* The production accessor is compiled unchanged with the matching root header.
 * This 64-bit host control models the old ARM64 table layout; it does not run
 * an ARM64 loader or claim emulated selected-runtime support. */
#include <elfcalls.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

struct elf_calls* _elfcalls;
size_t _elfcalls_size;
#include ACCESSOR_INC

static unsigned checks, failures, callback_calls;
static const char root[] = "/matched/runtime";
static const char* selected(void) { ++callback_calls; return root; }
static uint64_t old_hwcap(unsigned int word) { ++callback_calls; return word; }

static void check(int condition, const char* label)
{
    ++checks;
    if (!condition) {
        ++failures;
        printf("FAIL: %s\n", label);
    }
}

int main(void)
{
    _Static_assert(sizeof(void*) == 8, "old ARM64 layout control requires 64-bit pointers");
    struct old_arm64_table {
        unsigned char common_prefix[offsetof(struct elf_calls, selected_runtime_root_contract)];
        uint64_t (*guest_hwcap)(unsigned int);
    };
    _Static_assert(sizeof(struct old_arm64_table) < sizeof(struct elf_calls),
                   "tagged common table must exceed the old ARM64 extension");
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0) return 2;
    unsigned char* mapping = mmap(NULL, (size_t)page * 2, PROT_READ | PROT_WRITE,
                                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED || mprotect(mapping + page, (size_t)page, PROT_NONE)) return 2;
    struct old_arm64_table* old = (void*)(mapping + page - sizeof(*old));
    memset(old, 0, sizeof(*old));
    old->guest_hwcap = old_hwcap;
    _elfcalls = (struct elf_calls*)old;
    _elfcalls_size = sizeof(*old);
    check(elfcalls_get_selected_runtime_root() == NULL && callback_calls == 0,
          "old ARM64 extension is refused before reading past its table");
    if (munmap(mapping, (size_t)page * 2)) return 2;

    struct elf_calls current = {0};
    current.selected_runtime_root = selected;
    _elfcalls = &current;
    _elfcalls_size = sizeof(current);
    check(elfcalls_get_selected_runtime_root() == NULL && callback_calls == 0,
          "full-size table without a contract cannot invoke a callback");
    current.selected_runtime_root_contract = MLDR_SELECTED_RUNTIME_ROOT_CONTRACT ^ UINT64_C(1);
    check(elfcalls_get_selected_runtime_root() == NULL && callback_calls == 0,
          "wrong contract cannot be accepted by size alone");
    callback_calls = 0;
    current.selected_runtime_root_contract = MLDR_SELECTED_RUNTIME_ROOT_CONTRACT;
    _elfcalls_size = offsetof(struct elf_calls, selected_runtime_root);
    check(elfcalls_get_selected_runtime_root() == NULL && callback_calls == 0,
          "matching tag cannot authorize an unadvertised callback field");
    _elfcalls_size = 0;
    check(elfcalls_get_selected_runtime_root() == NULL && callback_calls == 0,
          "missing table-size metadata remains unavailable");
    _elfcalls_size = sizeof(current);
    current.selected_runtime_root = NULL;
    check(elfcalls_get_selected_runtime_root() == NULL && callback_calls == 0,
          "matching tagged table with no callback remains unavailable");
    current.selected_runtime_root = selected;
    check(elfcalls_get_selected_runtime_root() == root && callback_calls == 1,
          "matching advertised contract invokes the selected callback once");
    _elfcalls = NULL;
    check(elfcalls_get_selected_runtime_root() == NULL && callback_calls == 1,
          "null table remains unavailable regardless of advertised size");
    printf("selected-root accessor: %u checks, %u failures\n", checks, failures);
    return failures ? 1 : 0;
}
