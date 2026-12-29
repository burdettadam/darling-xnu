/* The production receive hook runs on real Linux sockets and memory syscalls.
 * Omit unrelated Darwin TLS/thread declarations, without replacing the hook. */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>
#define _LKM_H
#define _ELFCALLS_WRAPPER_H
#define LINUX_DUCT_SIGNALS_H
typedef unsigned long long linux_sigset_t;
const void* __dserver_socket_address(void);
int mach_driver_get_fd(void);
#include <darling/emulation/linux_premigration/resources/dserver-rpc-defs.h>

/* A warm controlled clock selects the production adaptive-spin branch. */
int __darling_shared_memory_possible;
int __dserver_rpc_spin;
struct dserver_rpc_spin_state __dserver_rpc_spin_states[DSERVER_RPC_SPIN_SLOTS];
unsigned int dserver_rpc_spin_now_us(void) { return 0; }

static unsigned memory_calls;
static int mapped_cloexec = -1;
static void* mapped;
static int failures;
static bool expect_refusal;
static int refused_fd_count;
static int fd_count(void);

long linux_syscall(long a1, long a2, long a3, long a4, long a5, long a6, int nr) {
    if (nr == SYS_mmap || nr == SYS_munmap || nr == SYS_mprotect || nr == SYS_msync)
        ++memory_calls;
    if (nr == SYS_mmap && a5 >= 0)
        mapped_cloexec = !!(fcntl((int)a5, F_GETFD) & FD_CLOEXEC);
    long result = syscall(nr, a1, a2, a3, a4, a5, a6);
    if (nr == SYS_mmap && result != -1)
        mapped = (void*)result;
    return result < 0 ? -errno : result;
}
long close_internal(int fd) { return close(fd) < 0 ? -errno : 0; }
const void* __dserver_socket_address(void) { return NULL; }
int mach_driver_get_fd(void) { return -1; }
void __simple_printf(const char* format, ...) { (void)format; }
void __simple_abort(void) {
    if (!expect_refusal) _exit(99);
    bool clean = memory_calls == 0 && fd_count() == refused_fd_count;
    if (!clean) fputs("FAIL: S2C refusal must precede operations and release rights\n", stderr);
    _exit(clean ? 0 : 1);
}

static void check(bool value, const char* label) {
    if (!value) { ++failures; fprintf(stderr, "FAIL: %s\n", label); }
}
static int fd_count(void) {
    DIR* directory = opendir("/proc/self/fd");
    if (!directory) abort();
    int count = 0;
    while (readdir(directory)) ++count;
    closedir(directory);
    return count;
}
static void queue(int socket, const void* data, size_t size, int descriptor, size_t count) {
    char control[CMSG_SPACE(4 * sizeof(int))] = {0};
    struct iovec iov = {(void*)data, size};
    struct msghdr message = {.msg_iov = &iov, .msg_iovlen = 1};
    if (count) {
        message.msg_control = control;
        message.msg_controllen = CMSG_SPACE(count * sizeof(int));
        struct cmsghdr* header = CMSG_FIRSTHDR(&message);
        header->cmsg_level = SOL_SOCKET;
        header->cmsg_type = SCM_RIGHTS;
        header->cmsg_len = CMSG_LEN(count * sizeof(int));
        for (size_t index = 0; index < count; ++index)
            memcpy(CMSG_DATA(header) + index * sizeof(int), &descriptor, sizeof(int));
    }
    if (sendmsg(socket, &message, 0) != (ssize_t)size) abort();
}
static const uint64_t ordinary_reply = UINT64_C(0x1234567800000042);

static void rejected(unsigned which) {
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, pair)) abort();
    int file = memfd_create("s2c-receive-control", MFD_CLOEXEC);
    if (file < 0) abort();
    unsigned char bytes[sizeof(dserver_s2c_call_t) + 1] = {0};
    dserver_s2c_call_mmap_t request = {.header = {DSERVER_S2C_CALL_NUMBER, dserver_s2c_msgnum_mmap, 11}, .fd = -1};
    size_t size = sizeof(request), rights = 0;
    if (which == 0) { size = sizeof(request.header); rights = 1; }
    if (which == 1) { size = sizeof(bytes); }
    if (which == 2) { rights = 4; }
    if (which == 3) { request.header.s2c_number = dserver_s2c_msgnum_munmap; size = sizeof(dserver_s2c_call_munmap_t); rights = 1; }
    if (which == 4) { size = sizeof(request.header.call_number); rights = 1; }
    memcpy(bytes, &request, sizeof(request));
    queue(pair[1], bytes, size, file, rights);
    queue(pair[1], &ordinary_reply, sizeof(ordinary_reply), -1, 0);
    close(file);
    int before = fd_count();
    dserver_s2c_call_t data = {0};
    char control[CMSG_SPACE(sizeof(int))];
    struct iovec iov = {&data, sizeof(data)};
    struct linux_msghdr message = {.msg_iov = &iov, .msg_iovlen = 1,
        .msg_control = control, .msg_controllen = sizeof(control)};
    expect_refusal = true;
    refused_fd_count = before;
    dserver_rpc_hooks_receive_message_cloexec(pair[0], &message);
    check(false, "invalid S2C envelope must terminate the protocol");
    check(memory_calls == 0, "invalid S2C envelope performs no memory operation");
    check(fd_count() == before, "invalid S2C envelope releases delivered rights");
    close(pair[0]); close(pair[1]);
}

static void accepted(bool cloexec, bool final_reply) {
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, pair)) abort();
    int file = memfd_create("s2c-receive-control", MFD_CLOEXEC);
    if (file < 0 || ftruncate(file, 4096) || pwrite(file, "x", 1, 0) != 1) abort();
    void* obsolete = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (obsolete == MAP_FAILED) abort();
    dserver_s2c_call_munmap_t unmap = {.header = {DSERVER_S2C_CALL_NUMBER, dserver_s2c_msgnum_munmap, 10},
        .address = (uintptr_t)obsolete, .length = 4096};
    dserver_s2c_call_mmap_t map = {.header = {DSERVER_S2C_CALL_NUMBER, dserver_s2c_msgnum_mmap, 11},
        .length = 4096, .protection = PROT_READ, .flags = MAP_PRIVATE, .fd = 0};
    queue(pair[1], &unmap, sizeof(unmap), -1, 0);
    queue(pair[1], &map, sizeof(map), file, 1);
    if (final_reply) queue(pair[1], &ordinary_reply, sizeof(ordinary_reply), file, 1);
    close(file);
    int before = fd_count();
    dserver_s2c_call_t data = {0};
    char control[CMSG_SPACE(sizeof(int))];
    struct iovec iov = {&data, sizeof(data)};
    struct linux_msghdr message = {.msg_iov = &iov, .msg_iovlen = 1,
        .msg_control = control, .msg_controllen = sizeof(control)};
    long result = cloexec ? dserver_rpc_hooks_receive_message_cloexec(pair[0], &message) :
        dserver_rpc_hooks_receive_message(pair[0], &message);
    check(memory_calls == 2 && mapped && *(char*)mapped == 'x', "valid S2C operations execute in order");
    for (unsigned seq = 10; seq <= 11; ++seq) {
        dserver_s2c_replyhdr_t reply = {0};
        check(recv(pair[1], &reply, sizeof(reply), MSG_DONTWAIT) == sizeof(reply) &&
            reply.call_number == DSERVER_S2C_CALL_NUMBER && reply.sequence == seq &&
            reply.s2c_number == (seq == 10 ? dserver_s2c_msgnum_munmap : dserver_s2c_msgnum_mmap),
            "each callback echoes its own sequence and operation");
    }
    check(mapped_cloexec == (int)cloexec, "S2C descriptor uses selected receive flags");
    if (final_reply) {
        check(result == sizeof(ordinary_reply) && !memcmp(&data, &ordinary_reply, sizeof(ordinary_reply)),
            "ordinary reply is returned unchanged after S2C");
        struct linux_cmsghdr* header = message.msg_control;
        int descriptor = -1;
        if (message.msg_controllen >= CMSG_LEN(sizeof(descriptor)))
            memcpy(&descriptor, header->cmsg_data, sizeof(descriptor));
        check(descriptor >= 0 && fd_count() == before + 1, "next reply receives its owned rights after controllen reset");
        if (descriptor >= 0) {
            check(!!(fcntl(descriptor, F_GETFD) & FD_CLOEXEC) == (int)cloexec, "ordinary rights retain selected receive flags");
            close(descriptor);
        }
    } else check(result == -EAGAIN, "later receive error remains a negative hook result");
    check(fd_count() == before, "S2C ownership is fully retired before reply or later error");
    if (mapped) munmap(mapped, 4096);
    close(pair[0]); close(pair[1]);
}

int main(void) {
    const char* cases[] = {"incomplete mmap body", "truncated mmap datagram",
        "truncated descriptor set", "unexpected unmap descriptor", "incomplete S2C header",
        "ordinary receive continuation", "close-on-exec receive continuation", "later receive error"};
    unsigned failed = 0;
    for (unsigned mode = 0; mode < 2; ++mode) {
    for (unsigned index = 0; index < sizeof(cases) / sizeof(cases[0]); ++index) {
        pid_t child = fork();
        if (child < 0) abort();
        if (child == 0) {
            __dserver_rpc_spin = mode ? 4 : 0;
            if (index < 5) rejected(index);
            else accepted(index != 5, index != 7);
            _exit(failures ? 1 : 0);
        }
        int status;
        if (waitpid(child, &status, 0) != child) abort();
        bool pass = WIFEXITED(status) && WEXITSTATUS(status) == 0;
        failed += !pass;
        printf("%s: %s [%s]\n", pass ? "PASS" : "FAIL", cases[index], mode ? "spin" : "sleep");
    }
    }
    printf("S2C receive: 16 cases, %u failures\n", failed);
    return failed ? 1 : 0;
}
