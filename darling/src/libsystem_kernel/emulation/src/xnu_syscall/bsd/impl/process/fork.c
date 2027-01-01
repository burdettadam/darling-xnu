#include <darling/emulation/xnu_syscall/bsd/impl/process/fork.h>

#include <_libkernel_init.h>
#if defined(DARLING_TEST_SELECTED_FORK_CHANNELS) && !defined(DARLING_TEST_SELECTED_FORK_BINDING_READY)
#error Selected fork channels require completed Server child binding
#endif
#if defined(DARLING_SUPERVISED_FORK) && (!defined(DARLING_TEST_SELECTED_FORK_BINDING_READY) || !defined(DARLING_TEST_PUBLIC_PATH_QUERIES) || !defined(DARLING_TEST_ORDINARY_FORK_OPERATIONS))
#error Supervised fork requires composed path queries, native fork operations and completed Server child binding
#endif
#if defined(DARLING_SUPERVISED_FORK) && defined(DARLING_TEST_SELECTED_FORK_CHANNELS)
#error Select only one managed fork authority
#endif
#if (defined(DARLING_SUPERVISED_FORK) || defined(DARLING_TEST_SELECTED_FORK_CHANNELS)) && !defined(VARIANT_DYLD)
#define SELECTED_FORK_OPERATIONS 1
#endif
#ifdef DARLING_TEST_SELECTED_FORK_CHANNELS
#include <fcntl.h>
#include <sys/socket.h>
#endif

#include <libsimple/lock.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/common/internal_fd.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/conversion/signal/duct_signals.h>
#include <darling/emulation/common/bsdthread/per_thread_wd.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fchdir.h>
#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/pthread_fchdir.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/linux_premigration/elfcalls_wrapper.h>
#include <darling/emulation/other/mach/lkm.h>
#include <darling/emulation/linux_premigration/signal/sigexc.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>
#include <darling/emulation/common/guarded/table.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/nofile_limit.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bpf/bpf_device.h>
#include <darling/emulation/xnu_syscall/bsd/impl/kqueue/kqueue.h>
#include <darling/emulation/xnu_syscall/bsd/impl/aio/aio.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/os_fault_with_payload.h>
#include <darling/emulation/common/tsd.h>
#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/bsdthread_register.h>
#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/workq_kernreturn.h>
#include <darling/emulation/xnu_syscall/bsd/impl/psynch/psynch_inproc.h>
#include <darling/emulation/xnu_syscall/mach/impl/mach_sq.h>

#if (defined(DARLING_TEST_PUBLIC_PATH_QUERIES) || defined(DARLING_TEST_FORK_BIRTH)) && !defined(VARIANT_DYLD)
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_descriptor.h>
#endif

#include <darlingserver/rpc.h>
#include <darling/emulation/linux_premigration/resources/dserver-rpc-ring.h>

extern _libkernel_functions_t _libkernel_functions;

#ifdef DARLING_TEST_SELECTED_FORK_CHANNELS
static int selected_child_endpoint(int fd)
{
	/* The typed native loader callback has already checked the live socket
	 * type and descriptor validity with Linux calls. Guest socket constants
	 * are not suitable for checking native endpoints a second time here. */
	return fd > 2 ? fd : -1;
}
#endif

#if defined(DARLING_TEST_ORDINARY_FORK_OPERATIONS) && !defined(VARIANT_DYLD)
#define ORDINARY_FORK_OPERATIONS 1

static bool wait_for_fork_child(const struct elf_calls* loader, uint64_t operation,
		int child, int channel)
{
	// The loader consumes the channel. Keep the resulting child reference
	// across interrupted waits without reopening the numeric PID.
	int pidfd = ELFCALL(loader, native_fork_child_pidfd)(channel);
	if (pidfd >= 0) {
		int result = guard_table_add(pidfd, guard_flag_prevent_close | guard_flag_close_on_fork, NULL);
		if (result == 0) {
			do {
				result = dserver_rpc_fork_wait(operation, child, pidfd);
			} while (result == -LINUX_EINTR);
			guard_table_remove(pidfd);
		}
		close_internal(pidfd);
		if (result == 0)
			return true;
	}
	// Native creation succeeded. Preserve the real PID for waitpid even
	// when registration failed or the child exited before checking in.
	dserver_rpc_fork_cancel(operation);
	return false;
}
#endif

// The descriptor table or child registration is no longer usable.
// Guest signal RPCs and cleanup handlers are unsafe at this point.
static __attribute__((noreturn)) void retire_unusable_fork(void)
{
	LINUX_SYSCALL1(__NR_exit_group, 127);
	__builtin_trap();
}

extern void ksyn_block_signals(unsigned long long* old);
extern void ksyn_restore_signals(const unsigned long long* old);

#ifndef ORDINARY_FORK_OPERATIONS
struct fork_sync_node {
	int read_fd;
	struct fork_sync_node* next;
};

// Serializes creating and closing the per-fork sync pipe's write end across
// concurrent forks so no unrelated child inherits it and delays the parent's EOF,
// and tracks waiting parent read ends so concurrent children close them.
static libsimple_lock_t fork_sync_lock = LIBSIMPLE_LOCK_INITIALIZER;
static struct fork_sync_node* fork_sync_readers = NULL;
#endif

#if defined(__x86_64__) || defined(__i386__)
// The ___fork stub reserves stack space of its own before it enters
// __darling_bsd_syscall, so this function is not entered with the stack
// alignment the ABI promises. The host libc's fork() may rely on it.
__attribute__((force_align_arg_pointer))
#endif
long sys_fork(void)
{
	int ret;
#if (defined(DARLING_TEST_PUBLIC_PATH_QUERIES) || defined(DARLING_TEST_FORK_BIRTH)) && !defined(VARIANT_DYLD)
	uint32_t route = UINT32_MAX;
#ifdef DARLING_SUPERVISED_FORK
	bool terminal = false;
	int terminal_anchor = -1;
	uint32_t slots[3] = {0};
	ret = darling_supervised_fork_route(&route, &terminal);
#else
	ret = darling_readonly_file_route(&route);
#endif
	if (ret)
		return errno_linux_to_bsd(ret);
	/* Selected child admission needs its own native birth binding, memory
	 * owner and installation completion. Refuse before native creation while
	 * that contract is unavailable, before taking any fork bookkeeping lock. */
	if (route != DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE
#ifdef SELECTED_FORK_OPERATIONS
			&& route != DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED
#endif
			)
		return errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
#endif
	int wdfd = get_perthread_wd();
	unsigned long long psynch_sigmask;
	unsigned long long kqueue_sigmask;
	// The child may check in after this process has died, when the kernel already reports the container's
	// reaper as its parent, so it names the process that forked it itself.
	int forker_pid = (int)LINUX_SYSCALL0(__NR_getpid);
	int forker_tid = (int)LINUX_SYSCALL0(__NR_gettid);

#ifdef ORDINARY_FORK_OPERATIONS
	const struct elf_calls* loader = native_fork_operations();
	if (!loader)
		return errno_linux_to_bsd(-LINUX_ENOSYS);
	uint64_t operation = 0;
	int parent_channel = -1;
#ifdef SELECTED_FORK_OPERATIONS
	int selected = route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
#ifndef DARLING_SUPERVISED_FORK
	int selected_fds[2] = {-1, -1};
#endif
	int reservation_fd = -1;
	if (selected) {
#ifdef DARLING_SUPERVISED_FORK
		if (terminal) {
			ret = dserver_rpc_fork_prepare_terminal(&operation, &reservation_fd,
					&slots[0], &slots[1], &slots[2]);
			if (!ret) ret = darling_validate_fork_terminals(slots, reservation_fd);
#if defined(LINUX_ABI_GUEST_BIG_ENDIAN) || defined(__NR_socketcall)
			if (!ret) ret = -LINUX_EOPNOTSUPP;
#endif
		} else {
			ret = dserver_rpc_fork_prepare_supervised(&operation, &reservation_fd);
		}
#else
		loader = native_selected_fork_operations();
		if (!loader) {
			__simple_printf("Selected fork refused: loader operations unavailable\n");
			return errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
		}
		ret = ELFCALL(loader, selected_fork_channels)(selected_fds);
		if (ret < 0) {
			__simple_printf("Selected fork refused: loader channels error=%d\n", ret);
			return errno_linux_to_bsd(ret);
		}
		if (selected_fds[0] == selected_fds[1] ||
			selected_child_endpoint(selected_fds[0]) < 0 ||
			selected_child_endpoint(selected_fds[1]) < 0) {
			for (int index = 0; index < 2; ++index)
				if (selected_fds[index] >= 0 && (index == 0 || selected_fds[index] != selected_fds[0]))
					close_internal(selected_fds[index]);
			__simple_printf("Selected fork refused: channel descriptors invalid\n");
			return errno_linux_to_bsd(-LINUX_EOPNOTSUPP);
		}
		ret = dserver_rpc_fork_prepare_selected(selected_fds[0], selected_fds[1],
				&operation, &reservation_fd);
		if (ret < 0)
			__simple_printf("Selected fork refused: Server prepare error=%d\n", ret);
		close_internal(selected_fds[0]);
		close_internal(selected_fds[1]);
#endif
	} else
#endif
	ret = dserver_rpc_fork_prepare(&operation);
	if (ret || !operation
#ifdef DARLING_SUPERVISED_FORK
			|| (selected && !(operation & (UINT64_C(1) << 63)))
#endif
#ifdef SELECTED_FORK_OPERATIONS
			|| (selected && reservation_fd < 0)
#endif
			) {
#ifdef SELECTED_FORK_OPERATIONS
		if (selected && reservation_fd >= 0) close_internal(reservation_fd);
		if (selected && operation) dserver_rpc_fork_cancel(operation);
#endif
		return errno_linux_to_bsd(ret < 0 ? ret : -LINUX_EPROTO);
	}
#endif
	// A signal handler that closes a descriptor needs the locks kqueue_prefork() holds.
	ksyn_block_signals(&kqueue_sigmask);
	// Before psynch: libkqueue takes pthread mutexes, which psynch serves.
	kqueue_prefork();
	psynch_inproc_prefork(&psynch_sigmask);

#ifdef ORDINARY_FORK_OPERATIONS
#ifdef DARLING_SUPERVISED_FORK
	if (terminal) {
		ret = darling_park_fork_terminals(slots, reservation_fd, &terminal_anchor);
		if (ret && terminal_anchor >= 0) retire_unusable_fork();
	}
	if (!terminal || !ret)
#endif
		ret = ELFCALL(loader, native_fork_with_child_handle)(&parent_channel);
#ifdef DARLING_SUPERVISED_FORK
	if (terminal_anchor >= 0 && (ret < 0 ||
			(!ret && darling_finish_fork_terminals(slots, terminal_anchor, operation, true))))
		retire_unusable_fork();
#endif
#else
	int sync_pipe[2] = { -1, -1 };
	struct fork_sync_node sync_node = { -1, NULL };
	libsimple_lock_lock(&fork_sync_lock);
	long pipe_err = LINUX_SYSCALL(__NR_pipe2, sync_pipe, LINUX_O_CLOEXEC);
	if (pipe_err < 0)
	{
		sync_pipe[0] = -1;
		sync_pipe[1] = -1;
		// Do not fall back to dserver_rpc_fork_wait_for_child(): darlingserver posts
		// _dtapeForkWaitSemaphore on every fork check-in, so earlier pipe-sync forks
		// leave stale tokens on it. Darling never lowers Linux RLIMIT_NOFILE, so pipe2
		// fails only on real host fd or memory exhaustion.
		ret = (pipe_err == -LINUX_ENOMEM) ? -LINUX_ENOMEM : -LINUX_EAGAIN;
	}
	else
	{
		// Keep the pipe out of the numbers the program uses: in a process with closed
		// standard descriptors it would take 0-2, and another thread's dup2() onto
		// them would replace the end we read.
		sync_pipe[0] = darling_internal_fd(sync_pipe[0]);
		sync_pipe[1] = darling_internal_fd(sync_pipe[1]);

		// Fork through the host libc rather than with a raw syscall. Its fork()
		// runs the atfork handlers of host libraries, takes the host allocator's
		// locks so that the child does not inherit them held by threads that no
		// longer exist, and updates the thread state the host libc keeps (such as
		// the cached thread ID). The child code below and the RPC socket refresh
		// in the loader both use the host allocator.
		ret = native_fork();
	}
#endif
	if (ret != 0)
	{
#ifndef ORDINARY_FORK_OPERATIONS
		if (sync_pipe[1] >= 0)
			LINUX_SYSCALL(__NR_close, sync_pipe[1]);
		if (ret > 0 && sync_pipe[0] >= 0)
		{
			sync_node.read_fd = sync_pipe[0];
			sync_node.next = fork_sync_readers;
			fork_sync_readers = &sync_node;
		}
		else if (ret < 0 && sync_pipe[0] >= 0)
		{
			LINUX_SYSCALL(__NR_close, sync_pipe[0]);
			sync_pipe[0] = -1;
		}
		libsimple_lock_unlock(&fork_sync_lock);
#endif
		psynch_inproc_postfork_parent(&psynch_sigmask);
		kqueue_postfork(false);
#if defined(DARLING_SUPERVISED_FORK) && defined(ORDINARY_FORK_OPERATIONS)
		if (terminal_anchor >= 0) {
			/* Close the anchor while the three parked slots still prove its identity.
			 * No code after the wait may close a reused anchor number. */
			if (ret <= 0 || !selected || !terminal || parent_channel < 3 ||
					reservation_fd < 3 || parent_channel == reservation_fd ||
					terminal_anchor == reservation_fd || terminal_anchor == parent_channel ||
					darling_finish_fork_terminals(slots, terminal_anchor, operation, true))
				retire_unusable_fork();
			terminal_anchor = -1;
			const long waited = LINUX_SYSCALL(__NR_close, -1L, operation, 0x42575431UL);
			/* A wakeup alone cannot certify the descriptors. The bound supervisor
			 * receipt and ParentReady are separate, synchronous operations. */
			if (waited != 0 || darling_validate_fork_terminals(slots, reservation_fd) ||
					dserver_rpc_fork_confirm_restoration(operation) ||
					darling_validate_fork_terminals(slots, reservation_fd) ||
					dserver_rpc_fork_parent_ready(operation))
				retire_unusable_fork();
		}
#endif
		ksyn_restore_signals(&kqueue_sigmask);
	}
#ifdef SELECTED_FORK_OPERATIONS
	if (selected && ret != 0)
		close_internal(reservation_fd);
#endif

	if (ret < 0) {
#ifdef ORDINARY_FORK_OPERATIONS
		dserver_rpc_fork_cancel(operation);
#endif
		ret = errno_linux_to_bsd(ret);
	} else if (ret == 0)
	{
		// in the child
#ifndef ORDINARY_FORK_OPERATIONS
		libsimple_lock_init(&fork_sync_lock);
		LINUX_SYSCALL(__NR_close, sync_pipe[0]);
		for (struct fork_sync_node* n = fork_sync_readers; n != NULL; n = n->next)
			LINUX_SYSCALL(__NR_close, n->read_fd);
		fork_sync_readers = NULL;
#endif

		dserver_ring_postfork_child();
		psynch_inproc_postfork_child(&psynch_sigmask);
		// before signals are let through again
		sigexc_kqueue_postfork_child();
		kqueue_postfork(true);
		ksyn_restore_signals(&kqueue_sigmask);
		mach_sq_postfork_child();

		/* release the maximum-protection table lock if another, now-gone
		 * thread held it when we forked (see mman.c). */
		extern void __darling_maxprot_after_fork(void);
		__darling_maxprot_after_fork();

		// Reset mldr's locks before the guard table closes the parent's descriptors through
		// its socket bitmap (the raw syscall path does not run the host's atfork handlers).
		__darling_elf_postfork_child();

		// the old RPC FD will be closed in `guard_table_postfork_child`;
		// we don't need to close it ourselves.
		// that should also take care of closing descriptors for any other threads.
		guard_table_postfork_child();
		nofile_limit_postfork_child();
		bpf_device_postfork_child();
		workq_postfork_child(forker_tid);
#if defined(TEST) || !defined(VARIANT_DYLD)
		extern void vchroot_icase_postfork_child(void);
		vchroot_icase_postfork_child();
#endif

		/* The child inherits no asynchronous I/O requests. */
		aio_postfork_child();
		os_fault_with_payload_postfork_child();

		// create a new dserver RPC socket
		__dserver_per_thread_socket_refresh();
		int newReadFd = __dserver_process_lifetime_pipe_refresh();

		// guard it
		guard_entry_options_t options;
		options.close = __dserver_close_socket;
		guard_table_add(__dserver_per_thread_socket(), guard_flag_prevent_close | guard_flag_close_on_fork, &options);

		// only guard the lifetime pipe if it's used. Where there is no pipe to check in (newReadFd is -1),
		// mldr may still hold a descriptor in its place, which the program must not close.
		if (__dserver_get_process_lifetime_pipe() != -1)
		{
			options.close = __dserver_close_process_lifetime_pipe;
			guard_table_add(__dserver_get_process_lifetime_pipe(), guard_flag_prevent_close | guard_flag_close_on_fork, &options);
		}

		int dummy_stack_variable;
#ifdef ORDINARY_FORK_OPERATIONS
		int checkin =
#ifdef SELECTED_FORK_OPERATIONS
			selected ? dserver_rpc_fork_checkin_selected(forker_pid, operation, reservation_fd,
				(uint64_t)(uintptr_t)&dummy_stack_variable, newReadFd) :
#endif
			dserver_rpc_fork_checkin(forker_pid, operation,
				(uint64_t)(uintptr_t)&dummy_stack_variable, newReadFd);
#ifdef SELECTED_FORK_OPERATIONS
		if (selected) close_internal(reservation_fd);
#endif
		if (checkin != 0) {
#else
		int checkin = dserver_rpc_checkin(true, forker_pid, &dummy_stack_variable, newReadFd);
		if (checkin == -LINUX_ESRCH) {
#endif
			// Registration was refused. The normal abort path uses guest signal
			// RPCs, which require a registered task. Exit the native child directly.
			retire_unusable_fork();
		}
#ifndef ORDINARY_FORK_OPERATIONS
		if (checkin < 0) {
			// we can't do ANYTHING if darlingserver fails to acknowledge us
			__simple_printf("Failed to checkin with darlingserver after fork\n");
			__simple_abort();
		}
#endif
#if defined(DARLING_SUPERVISED_FORK) && defined(ORDINARY_FORK_OPERATIONS)
        if (selected && terminal) {
            unsigned long long terminal_mask;
            ksyn_block_signals(&terminal_mask);
            int follower = -1;
            if (dserver_rpc_fork_command_terminal(operation,&follower) || follower < 3 ||
                    darling_install_command_terminal(slots,follower) ||
                    LINUX_SYSCALL(__NR_close,follower))
                retire_unusable_fork();
            ksyn_restore_signals(&terminal_mask);
        }
#endif
		dserver_ring_postfork_checkin();
#ifndef ORDINARY_FORK_OPERATIONS
		LINUX_SYSCALL(__NR_close, sync_pipe[1]);
#endif
		if (bsdthread_registered())
			set_thread_handles(_pthread_getspecific_direct(_PTHREAD_TSD_SLOT_PTHREAD_SELF));

		// Darling libSystem performs kqueue cleanup in its child hook.
		// When another libSystem calls fork, libkernel owns this step.
		if (_darling_libkernel_functions == NULL)
			kqueue_atfork();

		// Promote the caller's directory to the child's process cwd. Once
		// fchdir succeeds, the copied thread override would mask later chdir
		// calls in the child. Retire only the child's private descriptor.
		if (wdfd >= 0 && sys_fchdir(wdfd) == 0)
			sys_pthread_fchdir(-1);

		__dserver_close_process_lifetime_pipe(newReadFd);
	}
	else
	{
		// The child inherits our special ports (e.g. the bootstrap port) when it
		// checks in with darlingserver, so we must not return before that.
		// Only a fork that created a child waits: no child checks in after a
		// failed one.
#ifdef ORDINARY_FORK_OPERATIONS
#ifdef DARLING_SUPERVISED_FORK
		if (selected) {
			// Terminal parents already reported readiness while signals were blocked.
			if (terminal || dserver_rpc_fork_parent_ready(operation) == 0) {
				if (!wait_for_fork_child(loader, operation, ret, parent_channel) && terminal)
					retire_unusable_fork();
			} else {
				dserver_rpc_fork_cancel(operation);
				ELFCALL(loader, native_fork_cancel_child_handle)(parent_channel);
			}
		} else
#endif
		{
#ifdef DARLING_TEST_FORK_BIRTH
		int ready_status = dserver_rpc_fork_parent_ready(operation);
		if (ready_status == 0)
			wait_for_fork_child(loader, operation, ret, parent_channel);
		else {
			__simple_printf("Fork parent ready error=%d\n", ready_status);
			dserver_rpc_fork_cancel(operation);
			ELFCALL(loader, native_fork_cancel_child_handle)(parent_channel);
		}
#else
		wait_for_fork_child(loader, operation, ret, parent_channel);
#endif
		}
#else
		// The child inherits our special ports (e.g. the bootstrap port) and
		// becomes visible in darlingserver's process registry when it checks in,
		// so we must not return before that. A per-fork pipe avoids cross-wakeups
		// across concurrent forks and wakes on EOF if the child dies before check-in.
		char buf[16];
		long r;
		do {
			r = LINUX_SYSCALL(__NR_read, sync_pipe[0], buf, sizeof(buf));
		} while (r > 0 || r == -LINUX_EINTR);

		unsigned long long sync_sigmask;
		ksyn_block_signals(&sync_sigmask);
		libsimple_lock_lock(&fork_sync_lock);
		for (struct fork_sync_node** pp = &fork_sync_readers; *pp != NULL; pp = &(*pp)->next)
		{
			if (*pp == &sync_node)
			{
				*pp = sync_node.next;
				break;
			}
		}
		// Close before unlocking: a fork between the two would leave its child with a
		// descriptor that is no longer on the list.
		LINUX_SYSCALL(__NR_close, sync_pipe[0]);
		libsimple_lock_unlock(&fork_sync_lock);
		ksyn_restore_signals(&sync_sigmask);
#endif
	}

#if defined(__ppc__)
	// the ppc ___fork and ___vfork stubs tell the child by r4: 1 in the child, 0 in the parent
	int in_child = ret == 0;
	__asm__ __volatile__("lwz r4, %0" :: "m"(in_child) : "r4");
#endif
	return ret;
}
