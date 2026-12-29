/* Real sys_fork control flow. Loader callbacks, RPC and Darwin bookkeeping
 * are local seams. A real Linux child exercises the refusal exit path. */
#define _GNU_SOURCE
#include <assert.h>
#include <stdlib.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/syscall.h>
#include <errno.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>
#include <elfcalls.h>
#include <darlingserver/rpc.h>
#include <darlingserver/rpc-supplement.h>
#include <darlingserver/readonly-filesystem-protocol.h>

#define LINUX_EOPNOTSUPP EOPNOTSUPP
#define LINUX_ESRCH ESRCH
#define LINUX_EPROTO EPROTO
#define LINUX_ENOSYS ENOSYS
#define LINUX_EINTR EINTR
#define LINUX_SYSCALL0(n) getpid()
#define LINUX_SYSCALL1(n, status) _exit(status)
#define errno_linux_to_bsd(e) ((e) - 1000)
typedef int _libkernel_functions_t;
void* _darling_libkernel_functions;
struct elf_calls* _elfcalls;
size_t _elfcalls_size;

static const uint64_t key = UINT64_C(0x200000003);
static int route, prepare_error, fork_result, pidfd, wait_error, guard_error, checkin_error;
static uint64_t issued;
static int prepared, before, parent, child, waited, cancelled, guarded, closed, consumed;
static int forker;
int darling_readonly_file_route(uint32_t* result) { *result = route; return 0; }
int get_perthread_wd(void) { return -1; }
void psynch_inproc_prefork(unsigned long long* mask) { *mask = 123; ++before; }
void psynch_inproc_postfork_parent(const unsigned long long* mask) { assert(*mask == 123); ++parent; }
void psynch_inproc_postfork_child(const unsigned long long* mask) { assert(*mask == 123); ++child; }
int native_fork(void) { assert(!prepared); return fork_result; }
int dserver_rpc_fork_wait_for_child(void) { abort(); }
int dserver_rpc_checkin(bool forked, int32_t pid, void* stack, int listener)
{
	assert(!prepared && forked && pid == forker && stack && listener == -1);
	return checkin_error;
}
int dserver_rpc_fork_prepare(uint64_t* operation)
{
	assert(!before);
	++prepared;
	*operation = issued;
	return prepare_error;
}
int dserver_rpc_fork_cancel(uint64_t operation)
{
	assert(operation == key && parent && !guarded);
	++cancelled;
	return -ESRCH;
}
int dserver_rpc_fork_wait(uint64_t operation, int32_t pid, int fd)
{
	assert(operation == key && pid == fork_result && guarded && fd == pidfd && !closed);
	return ++waited == 1 ? -EINTR : wait_error;
}
int dserver_rpc_fork_checkin(int32_t pid, uint64_t operation, uint64_t stack, int listener)
{
	assert(child && pid == forker && operation == key && stack && listener == -1);
	return checkin_error;
}
static int create(int* channel)
{
	assert(before && prepared && *channel == -1);
	if (fork_result > 0) *channel = 7;
	return fork_result;
}
static int receive(int channel)
{
	assert(parent && channel == 7);
	++consumed;
	return pidfd;
}
enum { guard_flag_prevent_close = 1, guard_flag_close_on_fork = 2 };
typedef struct { void (*close)(int); } guard_entry_options_t;
int guard_table_add(int fd, int flags, guard_entry_options_t* options)
{
	assert(flags == (guard_flag_prevent_close | guard_flag_close_on_fork));
	if (options) return 0;
	assert(fd == pidfd && !guarded);
	if (!guard_error) ++guarded;
	return guard_error;
}
void guard_table_remove(int fd) { assert(fd == pidfd && guarded); --guarded; }
void close_internal(int fd) { assert(fd == pidfd && !guarded); ++closed; }
void mach_sq_postfork_child(void) {}
void __darling_maxprot_after_fork(void) {}
void __darling_elf_postfork_child(void) {}
void guard_table_postfork_child(void) {}
void nofile_limit_postfork_child(void) {}
void bpf_device_postfork_child(void) {}
void workq_postfork_child(int tid) { assert(tid == forker); }
void ksyn_block_signals(unsigned long long* mask) { *mask = 456; }
void ksyn_restore_signals(const unsigned long long* mask) { assert(*mask == 456); }
void kqueue_prefork(void) {}
void kqueue_postfork(bool in_child) { assert(in_child == !!child); }
void sigexc_kqueue_postfork_child(void) {}
void dserver_ring_postfork_child(void) {}
void dserver_ring_postfork_checkin(void) {}
#ifndef DARLING_TEST_ORDINARY_FORK_OPERATIONS
typedef pthread_mutex_t libsimple_lock_t;
#define LIBSIMPLE_LOCK_INITIALIZER PTHREAD_MUTEX_INITIALIZER
#define libsimple_lock_lock pthread_mutex_lock
#define libsimple_lock_unlock pthread_mutex_unlock
#define libsimple_lock_init(lock) pthread_mutex_init(lock, NULL)
#define LINUX_O_CLOEXEC O_CLOEXEC
#define LINUX_ENOMEM ENOMEM
#define LINUX_EAGAIN EAGAIN
#define LINUX_SYSCALL(n, ...) ((n) == __NR_read ? ++waited : 0, syscall(n, __VA_ARGS__))
int darling_internal_fd(int fd) { assert(fd > 2); return fd; }
#endif
void vchroot_icase_postfork_child(void) {}
void aio_postfork_child(void) {}
void os_fault_with_payload_postfork_child(void) {}
void __dserver_per_thread_socket_refresh(void) {}
int __dserver_process_lifetime_pipe_refresh(void) { return -1; }
int __dserver_per_thread_socket(void) { return 19; }
int __dserver_get_process_lifetime_pipe(void) { return -1; }
void __dserver_close_socket(int fd) { (void)fd; }
void __dserver_close_process_lifetime_pipe(int fd) { assert(fd == -1); }
#define __simple_printf(...) ((void)0)
#define __simple_abort() _exit(99)
#define bsdthread_registered() false
#define set_thread_handles(x) ((void)0)
void kqueue_atfork(void) {}
int sys_fchdir(int fd) { (void)fd; return 0; }
int sys_pthread_fchdir(int fd) { (void)fd; return 0; }

#include "fork.inc"

static void reset(void)
{
	assert(!guarded);
	prepared = before = parent = child = waited = cancelled = closed = consumed = 0;
	prepare_error = wait_error = guard_error = checkin_error = 0;
	issued = key;
	fork_result = 42;
	pidfd = 0; /* descriptor zero is valid */
}

int main(void)
{
	struct elf_calls calls = {.native_fork_with_child_handle = create, .native_fork_child_pidfd = receive};
	_elfcalls = &calls;
	_elfcalls_size = sizeof(calls);
	forker = getpid();
	reset();
	route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
	assert(sys_fork() == errno_linux_to_bsd(-EOPNOTSUPP) && !prepared && !before);
	route = DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE;
#ifdef DARLING_TEST_ORDINARY_FORK_OPERATIONS
	_elfcalls_size = offsetof(struct elf_calls, native_fork_child_pidfd);
	assert(sys_fork() == errno_linux_to_bsd(-ENOSYS) && !prepared && !before);
	_elfcalls_size = sizeof(calls);
	calls.native_fork_child_pidfd = NULL;
	assert(sys_fork() == errno_linux_to_bsd(-ENOSYS) && !prepared && !before);
	calls.native_fork_child_pidfd = receive;
	calls.native_fork_with_child_handle = NULL;
	assert(sys_fork() == errno_linux_to_bsd(-ENOSYS) && !prepared && !before);
	calls.native_fork_with_child_handle = create;
	prepare_error = -EOPNOTSUPP;
	assert(sys_fork() == errno_linux_to_bsd(-EOPNOTSUPP) && prepared == 1 && !before && !cancelled);
	reset();
	issued = 0;
	assert(sys_fork() == errno_linux_to_bsd(-EPROTO) && prepared == 1 && !before && !cancelled);
	reset();
	fork_result = -EAGAIN;
	assert(sys_fork() == errno_linux_to_bsd(-EAGAIN) && parent == 1 && cancelled == 1 && !consumed);
	reset();
	assert(sys_fork() == 42 && consumed == 1 && waited == 2 && closed == 1 && !cancelled);
	reset();
	wait_error = -ESRCH;
	assert(sys_fork() == 42 && waited == 2 && closed == 1 && cancelled == 1);
	reset();
	pidfd = -EPIPE;
	assert(sys_fork() == 42 && consumed == 1 && !waited && !closed && cancelled == 1);
	reset();
	guard_error = -ENOMEM;
	assert(sys_fork() == 42 && !waited && closed == 1 && cancelled == 1);
#else
	assert(sys_fork() == 42 && !prepared && waited == 1 && !consumed);
#endif
	reset();
	fork_result = 0;
	assert(sys_fork() == 0 && child == 1 && !parent && !waited);
	reset();
	pid_t pid = fork();
	assert(pid >= 0);
	if (!pid) {
		fork_result = 0;
		checkin_error = -ESRCH;
		/* The native fork above creates only a sandbox for the exit assertion. */
		forker = getpid();
		sys_fork();
		_exit(1);
	}
	int status;
	assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 127);
	puts("PASS fork client");
}
