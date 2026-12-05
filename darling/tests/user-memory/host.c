/* Native controls for the actual common copy module. No guest syscall ABI is
 * exercised. Page faults use real mappings, not simulated copy results. */
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#include <darling/emulation/common/user_memory.h>

static unsigned checks, failures, read_calls, write_calls, pid_calls;
static int forced_error;
static size_t string_page, short_read;

static void check(int condition, const char* label)
{
    ++checks;
    if (!condition) {
        ++failures;
        fprintf(stderr, "FAIL: %s (errno %d)\n", label, errno);
    }
}

long linux_syscall(long a1, long a2, long a3, long a4, long a5, long a6, int number)
{
    if (number == SYS_getpid)
        ++pid_calls;
    if (number == SYS_process_vm_readv || number == SYS_process_vm_writev) {
        if (number == SYS_process_vm_readv)
            ++read_calls;
        else
            ++write_calls;
        if (forced_error)
            return -forced_error;
    }
    if (number == SYS_process_vm_readv && string_page) {
        struct iovec local = *(struct iovec*)a2, remote = *(struct iovec*)a4;
        /* Model a kernel that refuses the whole cross-page iovec. Accepted
         * requests still use the real native copy; no successful copy is faked. */
        if (remote.iov_len > string_page - (uintptr_t)remote.iov_base % string_page)
            return -EFAULT;
        if (short_read && remote.iov_len > short_read)
            local.iov_len = remote.iov_len = short_read;
        long result = syscall(number, a1, &local, a3, &remote, a5, a6);
        return result < 0 ? -errno : result;
    }
    long result = syscall(number, a1, a2, a3, a4, a5, a6);
    return result < 0 ? -errno : result;
}

static unsigned char* mapping(size_t bytes)
{
    void* value = mmap(NULL, bytes, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (value == MAP_FAILED)
        abort();
    return value;
}

static void protection(void* address, size_t length, int flags)
{
    if (mprotect(address, length, flags))
        abort();
}

static int filled(const unsigned char* bytes, size_t count, unsigned char value)
{
    for (size_t index = 0; index < count; ++index)
        if (bytes[index] != value)
            return 0;
    return 1;
}

static void string_controls(size_t page)
{
    char* source = (char*)mapping(2 * page);
    char output[64];
    unsigned before = read_calls;
    check(darling_copyinstr(output, source, sizeof(output), 0) == -EINVAL &&
        darling_copyinstr(output, source, sizeof(output), 3) == -EINVAL &&
        darling_copyinstr(output, source, sizeof(output), SIZE_MAX) == -EINVAL &&
        darling_copyinstr(NULL, NULL, 0, page) == -ENAMETOOLONG &&
        darling_copyinstr(output, source, (size_t)LONG_MAX + 1, page) == -EINVAL &&
        darling_copyinstr(output, (char*)(UINTPTR_MAX - 7), 16, page) == -EFAULT &&
        darling_copyinstr((char*)(UINTPTR_MAX - 7), source, 16, page) == -EFAULT &&
        read_calls == before, "string page, capacity and range bounds refuse before native reads");

    string_page = page;
    memcpy(source + page - 8, "/object", 8);
    protection(source + page, page, PROT_NONE);
    memset(output, 0x6d, sizeof(output));
    before = read_calls;
    check(darling_copyinstr(output, source + page - 8, sizeof(output), page) == 7 &&
        memcmp(output, "/object", 8) == 0 && output[8] == 0x6d && read_calls == before + 1,
        "string ending at a guard boundary succeeds without a cross-page request");
    source[page - 1] = 'x';
    memset(output, 0x6d, sizeof(output));
    before = read_calls;
    check(darling_copyinstr(output, source + page - 8, sizeof(output), page) == -EFAULT &&
        memcmp(output, "/objectx", 8) == 0 && output[8] == 0x6d && read_calls == before + 2,
        "unterminated readable prefix faults on its next page without retry or rollback");
    source[page - 1] = '\0';
    before = read_calls;
    check(darling_copyinstr(output, source + page - 1, sizeof(output), page) == 0 &&
        output[0] == '\0' && read_calls == before + 1,
        "empty string at the final readable byte does not require the following page");

    protection(source + page, page, PROT_READ | PROT_WRITE);
    const char across[] = "across-page-value";
    memcpy(source + page - 4, across, sizeof(across));
    before = read_calls;
    check(darling_copyinstr(output, source + page - 4, sizeof(across), page) == (long)sizeof(across) - 1 &&
        memcmp(output, across, sizeof(across)) == 0 && read_calls == before + 2,
        "a string spanning accessible pages uses separate bounded reads");
    memset(source, 'x', 16); source[16] = '\0';
    check(darling_copyinstr(output, source, 16, page) == -ENAMETOOLONG &&
        darling_copyinstr(output, source, 17, page) == 16 && output[16] == '\0',
        "capacity includes the required terminator and accepts it at the exact limit");

    short_read = 3;
    memcpy(source, "ab\0suffix", 10);
    before = read_calls;
    long terminated = darling_copyinstr(output, source, 16, page);
    source[2] = 'c';
    long incomplete = darling_copyinstr(output, source, 16, page);
    check(terminated == 2 && incomplete == -EFAULT && read_calls == before + 2,
        "a real short copy succeeds only with a terminator and never retries the missing suffix");
    short_read = 0; forced_error = EINTR;
    before = read_calls;
    check(darling_copyinstr(output, source, sizeof(output), page) == -EINTR &&
        read_calls == before + 1, "interrupted string acquisition remains terminal");
    forced_error = 0; string_page = 0;
    check(munmap(source, 2 * page) == 0, "string controls release their native mapping");
}

int main(void)
{
    long native_page = sysconf(_SC_PAGESIZE);
    if (native_page <= 0)
        abort();
    size_t page = (size_t)native_page;
    string_controls(page);
    unsigned char* source = mapping(3 * page);
    unsigned char* destination = mapping(3 * page);
    unsigned char* hole = mapping(3 * page);
    if (munmap(hole + page, page))
        abort();
    memset(source, 0x3b, 3 * page);
    memset(destination, 0x6d, 3 * page);

    unsigned before_read = read_calls, before_write = write_calls;
    check(darling_copyin_counted(destination, source, 2 * page) == (long)(2 * page) &&
        filled(destination, 2 * page, 0x3b) && destination[2 * page] == 0x6d &&
        read_calls == before_read + 1 && write_calls == before_write,
        "copyin transfers across accessible pages using one native readv");
    memset(destination, 0x6d, 3 * page);
    before_write = write_calls;
    check(darling_copyout_counted(destination, source, 2 * page) == (long)(2 * page) &&
        filled(destination, 2 * page, 0x3b) && destination[2 * page] == 0x6d &&
        write_calls == before_write + 1,
        "copyout transfers across accessible pages using one native writev");
    check(darling_copyin_complete(destination, source, 8) &&
        darling_copyout_complete(destination, source, 8),
        "complete-object adapters accept an exact positive transfer");
    int dumpable = prctl(PR_GET_DUMPABLE);
    if (dumpable < 0 || prctl(PR_SET_DUMPABLE, 0))
        abort();
    check(darling_copyin_counted(destination, source, 8) == 8 &&
        darling_copyout_counted(destination, source, 8) == 8,
        "self-copy works while the current native process is non-dumpable");
    if (prctl(PR_SET_DUMPABLE, dumpable))
        abort();

    protection(source + page, page, PROT_NONE);
    memset(destination, 0x6d, 3 * page);
    before_read = read_calls;
    check(darling_copyin_counted(destination, source + page - 13, 29) == 13 &&
        filled(destination, 13, 0x3b) && filled(destination + 13, 16, 0x6d) &&
        read_calls == before_read + 1,
        "copyin preserves the native positive short count at a guard page without retry");
    memset(destination, 0x6d, 3 * page);
    check(!darling_copyin_complete(destination, source + page - 13, 29) &&
        filled(destination, 13, 0x3b) && filled(destination + 13, 16, 0x6d),
        "complete copyin reports failure while preserving the already copied prefix");
    check(darling_copyin_counted(destination, source + page, 1) == -EFAULT &&
        destination[13] == 0x6d, "copyin from a guard page returns EFAULT without a signal");
    check(darling_copyin_counted(destination, hole + page, 1) == -EFAULT,
        "copyin from an unmapped page returns EFAULT");

    memset(destination, 0x6d, 3 * page);
    protection(destination + page, page, PROT_NONE);
    before_write = write_calls;
    check(darling_copyout_counted(destination + page - 17, source, 31) == 17 &&
        filled(destination + page - 17, 17, 0x3b) && destination[page - 18] == 0x6d &&
        write_calls == before_write + 1,
        "copyout preserves a positive short prefix at a guard page without retry");
    memset(destination + page - 17, 0x6d, 17);
    check(!darling_copyout_complete(destination + page - 17, source, 31) &&
        filled(destination + page - 17, 17, 0x3b),
        "complete copyout reports failure without pretending to roll back its prefix");
    check(darling_copyout_counted(destination + page, source, 1) == -EFAULT,
        "copyout into a guard page returns EFAULT without a signal");
    check(darling_copyout_counted(hole + page, source, 1) == -EFAULT,
        "copyout into an unmapped page returns EFAULT");
    protection(destination + page, page, PROT_READ);
    check(darling_copyout_counted(destination + page, source, 16) == -EFAULT &&
        filled(destination + page, 16, 0x6d),
        "copyout cannot write through a read-only mapping");
    protection(source + 2 * page, page, PROT_READ);
    check(darling_copyin_counted(destination, source + 2 * page, 16) == 16 &&
        filled(destination, 16, 0x3b), "copyin accepts a readable read-only source");
    check(darling_copyin_counted(destination + page, source, 16) == -EFAULT &&
        filled(destination + page, 16, 0x6d),
        "the native boundary also reports an inaccessible local destination");
    check(darling_copyout_counted(destination, source + page, 16) == -EFAULT,
        "the native boundary also reports an inaccessible local source");

    unsigned before_pid = pid_calls;
    before_read = read_calls; before_write = write_calls;
    check(darling_copyin_counted(NULL, NULL, 0) == 0 &&
        darling_copyout_counted(hole + page, (void*)UINTPTR_MAX, 0) == 0 &&
        darling_copyin_complete((void*)UINTPTR_MAX, NULL, 0) &&
        darling_copyout_complete(NULL, (void*)UINTPTR_MAX, 0) &&
        pid_calls == before_pid && read_calls == before_read && write_calls == before_write,
        "zero-length copies and complete adapters never inspect pointers or issue syscalls");
    check(darling_copyin_counted(destination, source, (size_t)LONG_MAX + 1) == -EINVAL &&
        darling_copyout_counted(destination, source, SIZE_MAX) == -EINVAL &&
        !darling_copyin_complete(destination, source, SIZE_MAX) &&
        !darling_copyout_complete(destination, source, SIZE_MAX) &&
        pid_calls == before_pid && read_calls == before_read && write_calls == before_write,
        "unrepresentable counts are refused before native calls or signed truncation");
    check(darling_copyin_counted(destination, (void*)(UINTPTR_MAX - 7), 16) == -EFAULT &&
        darling_copyout_counted((void*)(UINTPTR_MAX - 7), source, 16) == -EFAULT &&
        darling_copyin_counted((void*)(UINTPTR_MAX - 7), source, 16) == -EFAULT &&
        darling_copyout_counted(destination, (void*)(UINTPTR_MAX - 7), 16) == -EFAULT &&
        pid_calls == before_pid && read_calls == before_read && write_calls == before_write,
        "wrapping source and destination ranges are refused before any transfer");
    check(darling_copyin_counted(destination, NULL, 1) == -EFAULT &&
        darling_copyout_counted(NULL, source, 1) == -EFAULT,
        "nonempty null ranges are native memory faults");

    const int errors[] = {EINTR, EPERM, ENOSYS, ENOMEM};
    for (size_t index = 0; index < sizeof(errors) / sizeof(errors[0]); ++index) {
        memset(destination, 0x6d, 32);
        forced_error = errors[index];
        before_read = read_calls; before_write = write_calls;
        check(darling_copyin_counted(destination, source, 32) == -errors[index] &&
            read_calls == before_read + 1 && filled(destination, 32, 0x6d),
            "native readv refusal is terminal and never falls back to unchecked memory");
        check(darling_copyout_counted(destination, source, 32) == -errors[index] &&
            write_calls == before_write + 1 && filled(destination, 32, 0x6d),
            "native writev refusal is terminal and never falls back to unchecked memory");
    }
    forced_error = 0;

    /* Establish that this common helper has no inherited cached process ID.
     * This checks the native helper, not guest descriptor fork inheritance. */
    pid_t child = fork();
    if (child < 0)
        abort();
    if (child == 0) {
        source[0] = 0x47;
        destination[0] = 0;
        _exit(darling_copyin_counted(destination, source, 1) == 1 &&
            destination[0] == 0x47 ? 0 : 1);
    }
    int status = 0;
    check(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
        "copy uses the current native process after fork rather than an inherited PID");

    check(munmap(source, 3 * page) == 0 && munmap(destination, 3 * page) == 0 &&
        munmap(hole, 3 * page) == 0, "all native fixture mappings are released");
    printf("counted user memory: %u checks, %u failures\n", checks, failures);
    return failures ? 1 : 0;
}
