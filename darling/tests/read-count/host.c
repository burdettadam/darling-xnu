#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/bsd_syscall_table.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bpf/bpf_device.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/cancelable.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/syscall.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/read.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/pread.h>

/* Exercise the actual generic dispatcher and wrappers. The native boundary
 * records arguments rather than attempting a multigigabyte memory transfer. */
void* __bsd_syscall_table[BSD_SYSCALL_TABLE_SIZE] = {
    [3] = sys_read, [153] = sys_pread,
    [396] = sys_read_nocancel, [414] = sys_pread_nocancel,
};

volatile int bpf_device_fd_count;
static long arguments[6], native_result;
static int native_number, native_calls, cancelable_calls, cancel_checks;
static int pending_cancel, bpf_handled, bpf_calls, conversions;
static size_t bpf_count;
static unsigned checks, failures;

static void check(bool condition, const char* name)
{
    ++checks;
    if (!condition) {
        ++failures;
        printf("FAIL: %s\n", name);
    }
}

long linux_syscall(long a1, long a2, long a3, long a4, long a5, long a6, int nr)
{
    ++native_calls;
    native_number = nr;
    arguments[0] = a1; arguments[1] = a2; arguments[2] = a3;
    arguments[3] = a4; arguments[4] = a5; arguments[5] = a6;
    return native_result;
}

long pthread_cancelable_syscall_restart(long a1, long a2, long a3,
    long a4, long a5, long a6, int nr)
{
    ++cancelable_calls;
    return linux_syscall(a1, a2, a3, a4, a5, a6, nr);
}

bool pthread_testcancel_presyscall(void)
{
    ++cancel_checks;
    return pending_cancel != 0;
}

int errno_linux_to_bsd(int error)
{
    ++conversions;
    return error == -LINUX_EOVERFLOW ? -84 : error;
}

long __real_ioctl(int fd, int request, void* argument)
{
    (void)fd; (void)request; (void)argument;
    return -LINUX_ENOTTY;
}

int bpf_device_read(int fd, void* buffer, size_t count, long* result)
{
    (void)fd; (void)buffer;
    ++bpf_calls;
    bpf_count = count;
    if (bpf_handled) *result = native_result;
    return bpf_handled;
}

long __unknown_syscall(int number, ...)
{
    (void)number;
    return -LINUX_ENOSYS;
}

static void reset(void)
{
    native_calls = cancelable_calls = cancel_checks = 0;
    bpf_calls = conversions = pending_cancel = bpf_handled = 0;
    bpf_device_fd_count = 0;
}

int main(void)
{
    static const struct { int number; bool positional, cancelable; } entries[] = {
        {3, false, true}, {153, true, true},
        {396, false, false}, {414, true, false},
    };
    const size_t counts[] = {
        0, 17, (size_t)INT_MAX, (size_t)INT_MAX + 1,
        (size_t)UINT_MAX + 17, SIZE_MAX,
    };
    const uintptr_t offset = (UINT64_C(1) << 40) + 23;
    char buffer;
    for (size_t entry = 0; entry < sizeof(entries) / sizeof(entries[0]); ++entry) {
        for (size_t index = 0; index < sizeof(counts) / sizeof(counts[0]); ++index) {
            reset();
            size_t count = counts[index];
            native_result = count == SIZE_MAX ? -LINUX_EINVAL :
                count > (size_t)INT_MAX ? (long)INT_MAX + 1 : (long)count;
            long result = sys_syscall(entries[entry].number, 9,
                (uintptr_t)&buffer, count, offset, 0, 0);
            check(native_calls == 1 && arguments[0] == 9 &&
                arguments[1] == (long)&buffer && (size_t)arguments[2] == count &&
                native_number == (entries[entry].positional ? __NR_pread64 : __NR_read) &&
                (!entries[entry].positional || (uintptr_t)arguments[3] == offset) &&
                cancel_checks == entries[entry].cancelable &&
                cancelable_calls == entries[entry].cancelable && result == native_result,
                "count/result width and cancellation path through syscall dispatcher");
        }
        reset();
        pending_cancel = 1;
        native_result = 17;
        long result = sys_syscall(entries[entry].number, 9,
            (uintptr_t)&buffer, 17, offset, 0, 0);
        check(entries[entry].cancelable ?
            (result == -LINUX_EINTR && native_calls == 0 && cancel_checks == 1) :
            (result == 17 && native_calls == 1 && cancel_checks == 0 && cancelable_calls == 0),
            "pending cancellation preserves cancelable/nocancel split");
        reset();
        native_result = -LINUX_EOVERFLOW;
        result = sys_syscall(entries[entry].number, 9,
            (uintptr_t)&buffer, 17, offset, 0, 0);
        check(result == -84 && conversions == 1 && native_calls == 1,
            "negative native result still passes through Darwin errno conversion");
    }

    const size_t large = (size_t)UINT_MAX + 17;
    for (int handled = 0; handled < 2; ++handled) {
        reset();
        bpf_device_fd_count = 1;
        bpf_handled = handled;
        native_result = 17;
        long result = sys_read_nocancel(9, &buffer, large);
        check(result == 17 && bpf_calls == 1 && bpf_count == large &&
            native_calls == !handled && (handled || (size_t)arguments[2] == large),
            "BPF hook sees the complete count without changing native fallback");
    }
    // pselect6 passes optional pointers through the same argument packer.
    // The cast to the native word must cover the entire conditional.
    long timeout[2] = {0}, mask[2] = {0};
    for (int mode = 0; mode < 2; ++mode) {
        reset();
        native_result = 0;
        int choices = 0;
        LINUX_SYSCALL_C(mode, __NR_pselect6, 1, &buffer, mode ? &buffer : NULL,
            NULL, ++choices && mode ? timeout : NULL, mode ? NULL : mask);
        check(native_calls == 1 && cancelable_calls == mode && choices == 1 &&
            native_number == __NR_pselect6 && arguments[1] == (long)&buffer &&
            arguments[2] == (mode ? (long)&buffer : 0) && arguments[3] == 0 &&
            arguments[4] == (mode ? (long)timeout : 0) && arguments[5] == (mode ? 0 : (long)mask),
            "conditional wait arguments retain pointer width and dispatch exactly once");
    }
    printf("read-count: %u checks, %u failures\n", checks, failures);
    return failures ? 1 : 0;
}
