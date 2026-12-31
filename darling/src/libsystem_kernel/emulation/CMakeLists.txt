project(emulation)

cmake_policy(SET CMP0005 NEW)
enable_language(ASM)

set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -std=gnu99 -fvisibility=hidden -fPIC -fno-builtin -ggdb -Wno-int-conversion -Wno-compare-distinct-pointer-types")
set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -nostdlib")

# The release this kernel emulates: macOS 26.4, build 25E246, Darwin 25.4.0.
# kern.osrelease, kern.version, kern.osversion and kern.osproductversion are
# answered from these values. They are also published as global properties so
# that the superproject generates SystemVersion.plist from the same release
# instead of repeating it.
set(EMULATED_RELEASE "25.4.0")
set(EMULATED_OSVERSION "25E246")
set(EMULATED_OSPRODUCTVERSION "26.4")

set_property(GLOBAL PROPERTY DARLING_KERNEL_RELEASE "${EMULATED_RELEASE}")
set_property(GLOBAL PROPERTY DARLING_OS_BUILD_VERSION "${EMULATED_OSVERSION}")
set_property(GLOBAL PROPERTY DARLING_OS_PRODUCT_VERSION "${EMULATED_OSPRODUCTVERSION}")

add_definitions(-DBSDTHREAD_WRAP_LINUX_PTHREAD
	-DEMULATED_SYSNAME="Darwin"
	-DEMULATED_RELEASE="${EMULATED_RELEASE}"
	-DEMULATED_VERSION="Darwin Kernel Version ${EMULATED_RELEASE}"
	-DEMULATED_OSVERSION="${EMULATED_OSVERSION}"
	-DEMULATED_OSPRODUCTVERSION="${EMULATED_OSPRODUCTVERSION}"
)

# include src/startup for rtsig.h
include_directories(
	${CMAKE_BINARY_DIR}/src/startup
	${CMAKE_BINARY_DIR}/src/external/xnu/darling/src/libsystem_kernel/libsyscall
	${CMAKE_CURRENT_BINARY_DIR}/src/other
	${CMAKE_BINARY_DIR}/src/external/darlingserver/include
	${CMAKE_SOURCE_DIR}/src/external/darlingserver/include
	# pef/macbinary.h, the MacBinary rules of LaunchCFMApp (execve_classic.c)
	${CMAKE_SOURCE_DIR}/src/libpef/include
)

mig(src/other/signal/mach_exc.defs)
mig(src/other/signal/exc.defs)

set(other_sources
	src/other/mach/lkm.c
	src/restartable.c
	src/objc_bp_assist.c

	${CMAKE_CURRENT_BINARY_DIR}/src/other/signal/mach_excUser.c
)

set(common_sources
	src/common/guarded/table.c
	src/common/base.c
	src/common/simple.c
	src/common/user_memory.c
	src/common/linux_abi.c
)

set(conversion_sources
	src/conversion/fcntl/open.c
	src/conversion/iovec.c
	src/conversion/network/cmsg.c
	src/conversion/network/duct.c
	src/conversion/network/getsockopt.c
	src/conversion/network/recvmsg.c
	src/conversion/process/wait4.c
	src/conversion/signal/duct_signals.c
	src/conversion/signal/sigaction.c
	src/conversion/stat/common.c
	src/conversion/stat/recorded.c
	src/conversion/errno.c
)

set(linux_premigration_sources
	src/linux_premigration/ext/clock_gettime.c
	src/linux_premigration/ext/clock_nanosleep.c
	src/linux_premigration/ext/epoll_create.c
	src/linux_premigration/ext/epoll_create1.c
	src/linux_premigration/ext/epoll_ctl.c
	src/linux_premigration/ext/epoll_wait.c
	src/linux_premigration/ext/eventfd.c
	src/linux_premigration/ext/eventfd_read.c
	src/linux_premigration/ext/darling-nanosleep.c
	src/linux_premigration/ext/eventfd_write.c
	src/linux_premigration/ext/fanotify.c
	src/linux_premigration/ext/file_handle.c
	src/linux_premigration/ext/for-iosurface.c
	src/linux_premigration/ext/for-libelfloader.c
	src/linux_premigration/ext/for-libkqueue.c
	src/linux_premigration/ext/for-platform-identity.c
	src/linux_premigration/ext/for-sandbox.c
	src/linux_premigration/ext/for-sysconfig.c
	src/linux_premigration/ext/host-pid.c
	src/linux_premigration/ext/for-xtrace.c
	src/linux_premigration/ext/futex.c
	src/linux_premigration/ext/inotify_add_watch.c
	src/linux_premigration/ext/inotify_init.c
	src/linux_premigration/ext/inotify_init1.c
	src/linux_premigration/ext/inotify_rm_watch.c
	src/linux_premigration/ext/mremap.c
	src/linux_premigration/ext/nanosleep.c
	src/linux_premigration/ext/sched_yield.c
	src/linux_premigration/ext/signalfd.c
	src/linux_premigration/ext/sysinfo.c
	src/linux_premigration/ext/syslog.c
	src/linux_premigration/ext/timerfd_create.c
	src/linux_premigration/ext/timerfd_gettime.c
	src/linux_premigration/ext/timerfd_settime.c
	src/linux_premigration/ext/uname.c
	src/linux_premigration/misc/ioctl.c
	src/linux_premigration/resources/dserver-rpc-defs.c
	src/linux_premigration/resources/dserver-rpc-ring.c
	src/linux_premigration/signal/arm64_insn_emu.c
	src/linux_premigration/signal/arm64_insn_table.c
	src/linux_premigration/signal/arm64_insn_table_crypto.c
	src/linux_premigration/signal/arm64_insn_table_fp.c
	src/linux_premigration/signal/arm64_insn_table_fp16.c
	src/linux_premigration/signal/arm64_insn_table_lse.c
	src/linux_premigration/signal/arm64_insn_table_misc.c
	src/linux_premigration/signal/arm64_insn_table_simd.c
	src/linux_premigration/signal/sig_restorer.S
	src/linux_premigration/signal/sigexc.c
	src/linux_premigration/elfcalls_wrapper.c
	src/linux_premigration/linux-syscall.S
	src/linux_premigration/name_equivalence.c
	src/linux_premigration/vchroot_userspace.c
)

set(xnu_syscall_bsd_sources
	src/xnu_syscall/bsd/bsd_syscall_table.c
	src/xnu_syscall/bsd/bsd_syscall.S

	src/xnu_syscall/bsd/helper/bpf/bpf_device.c
	src/xnu_syscall/bsd/helper/bpf/bpf_program.c

	src/xnu_syscall/bsd/helper/stat/guest_mount.c
	src/xnu_syscall/bsd/helper/stat/readonly_guest_stat.c
	src/xnu_syscall/bsd/helper/stat/readonly_guest_statfs.c
	src/xnu_syscall/bsd/helper/stat/id_paths.c
	src/xnu_syscall/bsd/helper/stat/mount_options.c
	src/xnu_syscall/bsd/helper/xattr/appledouble.c
	src/xnu_syscall/bsd/helper/xattr/xattr_store.c

	src/xnu_syscall/bsd/helper/ioctl/termios.c
	src/xnu_syscall/bsd/helper/ioctl/filio.c
	src/xnu_syscall/bsd/helper/ioctl/socket.c
	src/xnu_syscall/bsd/helper/misc/common_at.c
	src/xnu_syscall/bsd/helper/misc/readline.c
	src/xnu_syscall/bsd/helper/misc/boottime.c
	src/xnu_syscall/bsd/helper/misc/fdpath.c
	src/xnu_syscall/bsd/helper/misc/fstore_passthrough.c
	src/xnu_syscall/bsd/helper/misc/binpref.c
	src/xnu_syscall/bsd/helper/misc/nofile_limit.c
	src/xnu_syscall/bsd/helper/misc/ownership.c
	src/xnu_syscall/bsd/helper/misc/file_metadata.c
	src/xnu_syscall/bsd/helper/misc/readonly_descriptor.c
	src/xnu_syscall/bsd/helper/misc/exec_environment.c
	src/xnu_syscall/bsd/helper/misc/readonly_guest_open.c
	src/xnu_syscall/bsd/helper/misc/readonly_guest_cwd.c
	src/xnu_syscall/bsd/helper/misc/readonly_guest_file.c
	src/xnu_syscall/bsd/helper/misc/readonly_guest_path.c
	src/xnu_syscall/bsd/helper/misc/owned_pipe.c
	src/xnu_syscall/bsd/helper/misc/fd_confined.c
	src/xnu_syscall/bsd/helper/misc/posix_ipc_name.c
	src/xnu_syscall/bsd/helper/misc/host_platform.c
	src/xnu_syscall/bsd/helper/misc/platform_identity.c
	src/xnu_syscall/bsd/helper/misc/sysctl_hw.c
	src/xnu_syscall/bsd/helper/misc/sysctl_kern.c
	src/xnu_syscall/bsd/helper/misc/sysctl_machdep.c
	src/xnu_syscall/bsd/helper/misc/sysctl_net.c
	src/xnu_syscall/bsd/helper/misc/sysctl_proc.c
	src/xnu_syscall/bsd/helper/misc/sysctl_security.c
	src/xnu_syscall/bsd/helper/misc/sysctl_sysctl.c
	src/xnu_syscall/bsd/helper/misc/sysctl_unspec.c
	src/xnu_syscall/bsd/helper/misc/sysctl_vm.c
	src/xnu_syscall/bsd/helper/network/duct.c
	src/xnu_syscall/bsd/helper/network/kernel_control.c
	src/xnu_syscall/bsd/helper/network/route_socket.c
	src/xnu_syscall/bsd/helper/network/local_peercred.c
	src/xnu_syscall/bsd/helper/network/nosigpipe.c
	src/xnu_syscall/bsd/helper/network/sockopt_extra.c

	src/xnu_syscall/bsd/impl/audit/audit_addr.c
	src/xnu_syscall/bsd/impl/audit/auditon.c
	src/xnu_syscall/bsd/impl/audit/audit.c
	src/xnu_syscall/bsd/impl/audit/audit_session_join.c
	src/xnu_syscall/bsd/impl/audit/audit_session_port.c
	src/xnu_syscall/bsd/impl/audit/audit_session_self.c
	src/xnu_syscall/bsd/impl/bsdthread/bsdthread_create.c
	src/xnu_syscall/bsd/impl/bsdthread/bsdthread_ctl.c
	src/xnu_syscall/bsd/impl/bsdthread/bsdthread_register.c
	src/xnu_syscall/bsd/impl/bsdthread/bsdthread_terminate.c
	src/xnu_syscall/bsd/impl/bsdthread/disable_threadsignal.c
	src/xnu_syscall/bsd/impl/bsdthread/pthread_canceled.c
	src/xnu_syscall/bsd/impl/bsdthread/pthread_chdir.c
	src/xnu_syscall/bsd/impl/bsdthread/pthread_fchdir.c
	src/xnu_syscall/bsd/impl/bsdthread/pthread_kill.c
	src/xnu_syscall/bsd/impl/bsdthread/pthread_markcancel.c
	src/xnu_syscall/bsd/impl/bsdthread/workq_kernreturn.c
	src/xnu_syscall/bsd/impl/bsdthread/workq_open.c
	src/xnu_syscall/bsd/impl/conf/fpathconf.c
	src/xnu_syscall/bsd/impl/conf/pathconf.c
	src/xnu_syscall/bsd/impl/dirent/getdirentries.c
	src/xnu_syscall/bsd/impl/fcntl/fcntl.c
	src/xnu_syscall/bsd/impl/fcntl/open.c
	src/xnu_syscall/bsd/impl/fcntl/openat.c
	src/xnu_syscall/bsd/impl/guarded/change_fdguard_np.c
	src/xnu_syscall/bsd/impl/guarded/guarded_close_np.c
	src/xnu_syscall/bsd/impl/guarded/guarded_kqueue_np.c
	src/xnu_syscall/bsd/impl/guarded/guarded_open_np.c
	src/xnu_syscall/bsd/impl/hfs/stub.c
	src/xnu_syscall/bsd/impl/ioctl/ioctl.c
	src/xnu_syscall/bsd/impl/kqueue/kevent.c
	src/xnu_syscall/bsd/impl/kqueue/kevent64.c
	src/xnu_syscall/bsd/impl/kqueue/kevent_id.c
	src/xnu_syscall/bsd/impl/kqueue/kevent_qos.c
	src/xnu_syscall/bsd/impl/kqueue/kqueue.c
	src/xnu_syscall/bsd/impl/misc/abort_with_payload.c
	src/xnu_syscall/bsd/impl/misc/mremap_encrypted.c
	src/xnu_syscall/bsd/impl/misc/clonefile.c
	src/xnu_syscall/bsd/impl/misc/csops.c
	src/xnu_syscall/bsd/impl/misc/csrctl.c
	src/xnu_syscall/bsd/impl/misc/fileport_makefd.c
	src/xnu_syscall/bsd/impl/misc/fileport_makeport.c
	src/xnu_syscall/bsd/impl/bsdthread/work_interval_ctl.c
	src/xnu_syscall/bsd/impl/misc/fsctl.c
	src/xnu_syscall/bsd/impl/misc/fsgetpath.c
	src/xnu_syscall/bsd/impl/misc/openbyid_np.c
	src/xnu_syscall/bsd/impl/misc/getentropy.c
	src/xnu_syscall/bsd/impl/misc/gethostuuid.c
	src/xnu_syscall/bsd/impl/misc/getlogin.c
	src/xnu_syscall/bsd/impl/misc/persona.c
	src/xnu_syscall/bsd/impl/misc/getrlimit.c
	src/xnu_syscall/bsd/impl/misc/getrusage.c
	src/xnu_syscall/bsd/impl/misc/iopolicysys.c
	src/xnu_syscall/bsd/impl/misc/memorystatus_control.c
	src/xnu_syscall/bsd/impl/misc/memorystatus_get_level.c
	src/xnu_syscall/bsd/impl/misc/kdebug_trace.c
	src/xnu_syscall/bsd/impl/misc/mac_syscall.c
	src/xnu_syscall/bsd/impl/misc/os_fault_with_payload.c
	src/xnu_syscall/bsd/impl/misc/sandbox_policy.c
	src/xnu_syscall/bsd/impl/misc/proc_info.c
	src/xnu_syscall/bsd/impl/misc/ptrace.c
	src/xnu_syscall/bsd/impl/misc/reboot.c
	src/xnu_syscall/bsd/impl/misc/setlogin.c
	src/xnu_syscall/bsd/impl/misc/setrlimit.c
	src/xnu_syscall/bsd/impl/misc/shared_region_check_np.c
	src/xnu_syscall/bsd/impl/misc/syscall.c
	src/xnu_syscall/bsd/impl/misc/sysctl.c
	src/xnu_syscall/bsd/impl/misc/thread_selfcounts.c
	src/xnu_syscall/bsd/impl/misc/thread_selfid.c
	src/xnu_syscall/bsd/impl/misc/thread_selfusage.c
	src/xnu_syscall/bsd/impl/mman/madvise.c
	src/xnu_syscall/bsd/impl/mman/mman.c
	src/xnu_syscall/bsd/impl/mman/msync.c
	src/xnu_syscall/bsd/impl/mount/unmount.c
	src/xnu_syscall/bsd/impl/network/accept.c
	src/xnu_syscall/bsd/impl/network/bind.c
	src/xnu_syscall/bsd/impl/network/connect.c
	src/xnu_syscall/bsd/impl/network/getpeername.c
	src/xnu_syscall/bsd/impl/network/getsockname.c
	src/xnu_syscall/bsd/impl/network/getsockopt.c
	src/xnu_syscall/bsd/impl/network/listen.c
	src/xnu_syscall/bsd/impl/network/recvfrom.c
	src/xnu_syscall/bsd/impl/network/recvmsg.c
	src/xnu_syscall/bsd/impl/network/sendmsg.c
	src/xnu_syscall/bsd/impl/network/sendfile.c
	src/xnu_syscall/bsd/impl/network/msg_x.c
	src/xnu_syscall/bsd/impl/network/necp.c
	src/xnu_syscall/bsd/impl/network/sendto.c
	src/xnu_syscall/bsd/impl/network/setsockopt.c
	src/xnu_syscall/bsd/impl/network/shutdown.c
	src/xnu_syscall/bsd/impl/network/socket.c
	src/xnu_syscall/bsd/impl/network/socketpair.c
	src/xnu_syscall/bsd/impl/process/execve.c
	src/xnu_syscall/bsd/impl/process/execve_classic.c
	src/xnu_syscall/bsd/impl/process/fork.c
	src/xnu_syscall/bsd/impl/process/getpriority.c
	src/xnu_syscall/bsd/impl/process/posix_spawn.c
	src/xnu_syscall/bsd/impl/process/process_policy.c
	src/xnu_syscall/bsd/impl/process/setpriority.c
	src/xnu_syscall/bsd/impl/process/task_inspect_for_pid.c
	src/xnu_syscall/bsd/impl/process/task_read_for_pid.c
	src/xnu_syscall/bsd/impl/process/vfork.c
	src/xnu_syscall/bsd/impl/process/wait4.c
	src/xnu_syscall/bsd/impl/process/waitid.c
	src/xnu_syscall/bsd/impl/psynch/psynch_cvbroad.c
	src/xnu_syscall/bsd/impl/psynch/psynch_cvclrprepost.c
	src/xnu_syscall/bsd/impl/psynch/psynch_cvsignal.c
	src/xnu_syscall/bsd/impl/psynch/psynch_cvwait.c
	src/xnu_syscall/bsd/impl/psynch/psynch_inproc.c
	src/xnu_syscall/bsd/impl/psynch/ksyn/kern_synch.c
	src/xnu_syscall/bsd/impl/psynch/ksyn/ksyn_kern.c
	src/xnu_syscall/bsd/impl/psynch/ksyn/ksyn_jmp.S
	src/xnu_syscall/bsd/impl/psynch/psynch_mutexdrop.c
	src/xnu_syscall/bsd/impl/psynch/psynch_mutexwait.c
	src/xnu_syscall/bsd/impl/psynch/psynch_rw_rdlock.c
	src/xnu_syscall/bsd/impl/psynch/psynch_rw_unlock.c
	src/xnu_syscall/bsd/impl/psynch/psynch_rw_wrlock.c
	src/xnu_syscall/bsd/impl/psynch/ulock_wait.c
	src/xnu_syscall/bsd/impl/psynch/ulock_wake.c
	src/xnu_syscall/bsd/impl/select/poll.c
	src/xnu_syscall/bsd/impl/select/pselect.c
	src/xnu_syscall/bsd/impl/select/select.c
	src/xnu_syscall/bsd/impl/signal/kill.c
	src/xnu_syscall/bsd/impl/signal/sigaction.c
	src/xnu_syscall/bsd/impl/signal/sigaltstack.c
	src/xnu_syscall/bsd/impl/signal/sigpending.c
	src/xnu_syscall/bsd/impl/signal/sigprocmask.c
	src/xnu_syscall/bsd/impl/signal/sigreturn.c
	src/xnu_syscall/bsd/impl/signal/sigsuspend.c
	src/xnu_syscall/bsd/impl/signal/sigwait.c
	src/xnu_syscall/bsd/impl/stat/fstat.c
	src/xnu_syscall/bsd/impl/stat/fstat64_extended.c
	src/xnu_syscall/bsd/impl/stat/fstatat.c
	src/xnu_syscall/bsd/impl/stat/fstatfs.c
	src/xnu_syscall/bsd/impl/stat/getfsstat.c
	src/xnu_syscall/bsd/impl/stat/lstat.c
	src/xnu_syscall/bsd/impl/stat/lstat64_extended.c
	src/xnu_syscall/bsd/impl/stat/mkdir.c
	src/xnu_syscall/bsd/impl/stat/mkdirat.c
	src/xnu_syscall/bsd/impl/stat/mkfifo.c
	src/xnu_syscall/bsd/impl/stat/mkfifoat.c
	src/xnu_syscall/bsd/impl/stat/mount_table.c
	src/xnu_syscall/bsd/impl/stat/rmdir.c
	src/xnu_syscall/bsd/impl/stat/stat.c
	src/xnu_syscall/bsd/impl/stat/stat64_extended.c
	src/xnu_syscall/bsd/impl/stat/statfs.c
	src/xnu_syscall/bsd/impl/synch/semwait_signal.c
	src/xnu_syscall/bsd/impl/sysv_sem/semctl.c
	src/xnu_syscall/bsd/impl/sysv_sem/semget.c
	src/xnu_syscall/bsd/impl/sysv_sem/semop.c
	src/xnu_syscall/bsd/impl/time/futimes.c
	src/xnu_syscall/bsd/impl/time/getitimer.c
	src/xnu_syscall/bsd/impl/time/gettimeofday.c
	src/xnu_syscall/bsd/impl/time/ntp_adjtime.c
	src/xnu_syscall/bsd/impl/time/ntp_gettime.c
	src/xnu_syscall/bsd/impl/time/setitimer.c
	src/xnu_syscall/bsd/impl/time/utimes.c
	src/xnu_syscall/bsd/impl/unistd/access.c
	src/xnu_syscall/bsd/impl/unistd/chdir.c
	src/xnu_syscall/bsd/impl/unistd/chflags.c
	src/xnu_syscall/bsd/impl/unistd/chmod.c
	src/xnu_syscall/bsd/impl/unistd/chmod_extended.c
	src/xnu_syscall/bsd/impl/unistd/chown.c
	src/xnu_syscall/bsd/impl/unistd/chroot.c
	src/xnu_syscall/bsd/impl/unistd/close.c
	src/xnu_syscall/bsd/impl/unistd/dup.c
	src/xnu_syscall/bsd/impl/unistd/dup2.c
	src/xnu_syscall/bsd/impl/unistd/exit.c
	src/xnu_syscall/bsd/impl/unistd/faccessat.c
	src/xnu_syscall/bsd/impl/unistd/access_extended.c
	src/xnu_syscall/bsd/impl/unistd/fchdir.c
	src/xnu_syscall/bsd/impl/unistd/fchflags.c
	src/xnu_syscall/bsd/impl/unistd/fchmod.c
	src/xnu_syscall/bsd/impl/unistd/fchmodat.c
	src/xnu_syscall/bsd/impl/unistd/fchmod_extended.c
	src/xnu_syscall/bsd/impl/unistd/fchown.c
	src/xnu_syscall/bsd/impl/unistd/fchownat.c
	src/xnu_syscall/bsd/impl/unistd/fdatasync.c
	src/xnu_syscall/bsd/impl/unistd/flock.c
	src/xnu_syscall/bsd/impl/unistd/fsync.c
	src/xnu_syscall/bsd/impl/unistd/ftruncate.c
	src/xnu_syscall/bsd/impl/unistd/getdtablesize.c
	src/xnu_syscall/bsd/impl/unistd/getegid.c
	src/xnu_syscall/bsd/impl/unistd/geteuid.c
	src/xnu_syscall/bsd/impl/unistd/getgid.c
	src/xnu_syscall/bsd/impl/unistd/getgroups.c
	src/xnu_syscall/bsd/impl/unistd/getpgid.c
	src/xnu_syscall/bsd/impl/unistd/getpgrp.c
	src/xnu_syscall/bsd/impl/unistd/getpid.c
	src/xnu_syscall/bsd/impl/unistd/getppid.c
	src/xnu_syscall/bsd/impl/unistd/getsid.c
	src/xnu_syscall/bsd/impl/unistd/gettid.c
	src/xnu_syscall/bsd/impl/unistd/getuid.c
	src/xnu_syscall/bsd/impl/unistd/initgroups.c
	src/xnu_syscall/bsd/impl/unistd/issetugid.c
	src/xnu_syscall/bsd/impl/unistd/lchown.c
	src/xnu_syscall/bsd/impl/unistd/link.c
	src/xnu_syscall/bsd/impl/unistd/linkat.c
	src/xnu_syscall/bsd/impl/unistd/lseek.c
	src/xnu_syscall/bsd/impl/unistd/mknod.c
	src/xnu_syscall/bsd/impl/unistd/mknodat.c
	src/xnu_syscall/bsd/impl/unistd/pipe.c
	src/xnu_syscall/bsd/impl/aio/aio.c
	src/xnu_syscall/bsd/impl/unistd/pread.c
	src/xnu_syscall/bsd/impl/unistd/preadv.c
	src/xnu_syscall/bsd/impl/unistd/pwrite.c
	src/xnu_syscall/bsd/impl/unistd/pwritev.c
	src/xnu_syscall/bsd/impl/mach/mach_eventlink.c
	src/xnu_syscall/bsd/impl/unistd/read.c
	src/xnu_syscall/bsd/impl/unistd/readlink.c
	src/xnu_syscall/bsd/impl/unistd/readlinkat.c
	src/xnu_syscall/bsd/impl/unistd/readv.c
	src/xnu_syscall/bsd/impl/unistd/rename.c
	src/xnu_syscall/bsd/impl/unistd/renameat.c
	src/xnu_syscall/bsd/impl/unistd/renameatx_np.c
	src/xnu_syscall/bsd/impl/unistd/setegid.c
	src/xnu_syscall/bsd/impl/unistd/seteuid.c
	src/xnu_syscall/bsd/impl/unistd/setgid.c
	src/xnu_syscall/bsd/impl/unistd/setgroups.c
	src/xnu_syscall/bsd/impl/unistd/setpgid.c
	src/xnu_syscall/bsd/impl/unistd/setreuid.c
	src/xnu_syscall/bsd/impl/unistd/setregid.c
	src/xnu_syscall/bsd/impl/unistd/setsid.c
	src/xnu_syscall/bsd/impl/unistd/settid.c
	src/xnu_syscall/bsd/impl/unistd/setuid.c
	src/xnu_syscall/bsd/impl/unistd/symlink.c
	src/xnu_syscall/bsd/impl/unistd/symlinkat.c
	src/xnu_syscall/bsd/impl/unistd/sync.c
	src/xnu_syscall/bsd/impl/unistd/truncate.c
	src/xnu_syscall/bsd/impl/unistd/umask.c
	src/xnu_syscall/bsd/impl/unistd/unlink.c
	src/xnu_syscall/bsd/impl/unistd/unlinkat.c
	src/xnu_syscall/bsd/impl/unistd/write.c
	src/xnu_syscall/bsd/impl/unistd/writev.c
	src/xnu_syscall/bsd/impl/wrapped/sem_close.c
	src/xnu_syscall/bsd/impl/wrapped/sem_open.c
	src/xnu_syscall/bsd/impl/wrapped/sem_post.c
	src/xnu_syscall/bsd/impl/wrapped/sem_trywait.c
	src/xnu_syscall/bsd/impl/wrapped/sem_unlink.c
	src/xnu_syscall/bsd/impl/wrapped/sem_wait.c
	src/xnu_syscall/bsd/impl/wrapped/shm_open.c
	src/xnu_syscall/bsd/impl/wrapped/shm_unlink.c
	src/xnu_syscall/bsd/impl/xattr/fgetattrlist.c
	src/xnu_syscall/bsd/impl/xattr/fgetxattr.c
	src/xnu_syscall/bsd/impl/xattr/flistxattr.c
	src/xnu_syscall/bsd/impl/xattr/fremovexattr.c
	src/xnu_syscall/bsd/impl/xattr/fsetattrlist.c
	src/xnu_syscall/bsd/impl/xattr/fsetxattr.c
	src/xnu_syscall/bsd/impl/xattr/getattrlist.c
	src/xnu_syscall/bsd/impl/xattr/getattrlistat.c
	src/xnu_syscall/bsd/impl/xattr/getattrlistbulk.c
	src/xnu_syscall/bsd/impl/xattr/getxattr.c
	src/xnu_syscall/bsd/impl/xattr/listxattr.c
	src/xnu_syscall/bsd/impl/xattr/removexattr.c
	src/xnu_syscall/bsd/impl/xattr/setattrlist.c
	src/xnu_syscall/bsd/impl/xattr/setattrlistat.c
	src/xnu_syscall/bsd/impl/xattr/setxattr.c
)

set(xnu_syscall_mach_sources
	src/xnu_syscall/mach/mach_syscall_table.c
	src/xnu_syscall/mach/mach_syscall.S

	src/xnu_syscall/mach/impl/mach_time.c
	src/xnu_syscall/mach/impl/mach_traps.c
	src/xnu_syscall/mach/impl/mach_msg_order.c
	src/xnu_syscall/mach/impl/mach_sq.c
	${CMAKE_SOURCE_DIR}/src/external/darlingserver/sq/mach-sq.c
)

set(xnu_syscall_machdep_sources
	src/xnu_syscall/machdep/machdep_syscall_table.c
	src/xnu_syscall/machdep/machdep_syscall.S

	src/xnu_syscall/machdep/impl/tls.c
)

set(xnu_syscall_sources
	src/xnu_syscall/xtrace-hooks.S
	${xnu_syscall_bsd_sources}
	${xnu_syscall_mach_sources}
	${xnu_syscall_machdep_sources}
)

set(emulation_sources
	${common_sources}
	${conversion_sources}
	${linux_premigration_sources}
	${other_sources}
	${xnu_syscall_sources}

	${CMAKE_BINARY_DIR}/src/external/darlingserver/src/rpc.c
)

set_source_files_properties(src/legacy_path/signal/duct_signals.c PROPERTIES COMPILE_FLAGS "-nostdinc")
set_source_files_properties(src/legacy_path/signal/sigexc.c PROPERTIES OBJECT_DEPENDS ${CMAKE_CURRENT_BINARY_DIR}/src/legacy_path/signal/exc.h)
set_source_files_properties(${CMAKE_BINARY_DIR}/src/external/darlingserver/src/rpc.c PROPERTIES
	GENERATED TRUE
	COMPILE_FLAGS "-include ${CMAKE_CURRENT_SOURCE_DIR}/include/linux_premigration/resources/dserver-rpc-defs.h"
)

# The arm64 instruction emulation runs in the SIGILL handler, possibly before libsystem_c, which provides the
# stack protector's guard and failure handler, is initialized: keep it independent of them.
set_source_files_properties(
	src/linux_premigration/signal/arm64_insn_emu.c
	src/linux_premigration/signal/arm64_insn_table.c
	src/linux_premigration/signal/arm64_insn_table_crypto.c
	src/linux_premigration/signal/arm64_insn_table_fp.c
	src/linux_premigration/signal/arm64_insn_table_fp16.c
	src/linux_premigration/signal/arm64_insn_table_lse.c
	src/linux_premigration/signal/arm64_insn_table_misc.c
	src/linux_premigration/signal/arm64_insn_table_simd.c
	PROPERTIES COMPILE_OPTIONS "-fno-stack-protector"
)

include_directories(
	${CMAKE_SOURCE_DIR}/src/libsimple/include
)

# Only the isolated signed initial-image test build opts in. Never add the
# probe to emulation_dyld or the default production library.
option(DARLING_TEST_READONLY_STAT_PROBE "Build fixed-path private stat investigation probe" OFF)
option(DARLING_HELD_PATH_METADATA "Report generation metadata on native resolved descriptors" OFF)
option(DARLING_MANAGED_PATH_STAT "Use Server-selected stat/lstat routing without the test probe" OFF)
option(DARLING_MANAGED_READONLY_IO "Use Server-selected read-only file and directory operations without the test probe" OFF)
option(DARLING_TEST_PATH_STAT_DISPATCH "Exercise public stat/lstat with authenticated namespace dispatch" OFF)
option(DARLING_TEST_CWD_DISPATCH "Exercise authenticated cwd and relative stat in the isolated guest profile" OFF)
option(DARLING_TEST_PUBLIC_FILE_OPEN "Compile the dormant public open and descriptor metadata candidate" OFF)
option(DARLING_TEST_STARTUP_PIPE_STREAMS "Exercise admitted initial pipe streams in the isolated guest profile" OFF)
option(DARLING_TEST_PUBLIC_FILE_READ "Exercise counted regular-file reads with admitted initial pipe streams" OFF)
option(DARLING_TEST_PUBLIC_DIRECTORY "Exercise selected directory descriptions and descriptor-relative paths" OFF)
option(DARLING_TEST_PUBLIC_ENUMERATION "Exercise selected filesystem metadata and directory enumeration" OFF)
option(DARLING_TEST_PUBLIC_PATH_QUERIES "Exercise selected symlink text and explicit-credential access queries" OFF)
option(DARLING_TEST_ORDINARY_FORK_OPERATIONS "Match ordinary fork completion to its child and issuing thread" OFF)
option(DARLING_TEST_FORK_BIRTH "Exercise native fork parent readiness on the ordinary route in an isolated profile" OFF)
option(DARLING_TEST_SELECTED_FORK_CHANNELS "Exercise supervisor-provided selected fork channels" OFF)
option(DARLING_SUPERVISED_FORK "Use supervisor-owned child channels for selected fork" OFF)
if(DARLING_SUPERVISED_FORK)
	if(NOT (DARLING_TEST_PUBLIC_PATH_QUERIES OR DARLING_MANAGED_READONLY_IO) OR NOT DARLING_SELECTED_FORK_BINDING_READY)
		message(FATAL_ERROR "Supervised fork requires composed public path queries and completed Server child binding")
	endif()
	if(DARLING_TEST_SELECTED_FORK_CHANNELS)
		message(FATAL_ERROR "Select only one managed fork authority")
	endif()
endif()
# The existing wrappers share descriptor ownership and routing. Select them
# together, including the path-query guard that refuses unbound managed fork.
set(readonly_dispatch_features
	CWD_DISPATCH PUBLIC_FILE_OPEN STARTUP_PIPE_STREAMS PUBLIC_FILE_READ
	PUBLIC_DIRECTORY PUBLIC_ENUMERATION PUBLIC_PATH_QUERIES)
if(DARLING_MANAGED_READONLY_IO)
	if(NOT DARLING_MANAGED_PATH_STAT)
		message(FATAL_ERROR "Managed read-only I/O requires DARLING_MANAGED_PATH_STAT=ON")
	endif()
	if(DSERVER_TEST_CREDENTIAL_TOKEN_ACTIVATION)
		message(FATAL_ERROR "Managed read-only I/O does not qualify credential activation")
	endif()
	foreach(feature IN ITEMS READONLY_STAT_PROBE PATH_STAT_DISPATCH ORDINARY_FORK_OPERATIONS
			FORK_BIRTH SELECTED_FORK_CHANNELS ${readonly_dispatch_features})
		if(DARLING_TEST_${feature})
			message(FATAL_ERROR "Managed read-only I/O cannot be mixed with DARLING_TEST_${feature}")
		endif()
	endforeach()
endif()
if(DARLING_TEST_SELECTED_FORK_CHANNELS AND NOT DARLING_TEST_FORK_BIRTH)
	message(FATAL_ERROR "Selected fork channels require fork birth observation")
endif()
if(DARLING_TEST_SELECTED_FORK_CHANNELS AND NOT DARLING_SELECTED_FORK_BINDING_READY)
	message(FATAL_ERROR "Selected fork channels require completed Server child binding")
endif()
if(DARLING_TEST_FORK_BIRTH AND NOT DARLING_TEST_ORDINARY_FORK_OPERATIONS)
	message(FATAL_ERROR "Selected fork birth requires ordinary fork operations")
endif()
if(DARLING_TEST_PUBLIC_PATH_QUERIES AND NOT DARLING_TEST_PUBLIC_ENUMERATION)
	message(FATAL_ERROR "DARLING_TEST_PUBLIC_PATH_QUERIES requires the composed public enumeration profile")
endif()
if(DARLING_TEST_PUBLIC_ENUMERATION AND NOT DARLING_TEST_PUBLIC_DIRECTORY)
	message(FATAL_ERROR "DARLING_TEST_PUBLIC_ENUMERATION requires the composed public directory profile")
endif()
if(DARLING_TEST_PUBLIC_DIRECTORY AND (NOT DARLING_TEST_PUBLIC_FILE_READ OR NOT DARLING_TEST_PUBLIC_FILE_OPEN OR NOT DARLING_TEST_STARTUP_PIPE_STREAMS OR NOT DARLING_TEST_CWD_DISPATCH))
	message(FATAL_ERROR "DARLING_TEST_PUBLIC_DIRECTORY requires the composed public file-read, open, startup-pipe and cwd profile")
endif()
if(DARLING_TEST_PUBLIC_FILE_READ AND (NOT DARLING_TEST_PUBLIC_FILE_OPEN OR NOT DARLING_TEST_STARTUP_PIPE_STREAMS OR NOT DARLING_TEST_CWD_DISPATCH))
	message(FATAL_ERROR "Public file reads require the isolated public-open, startup-pipe and cwd profiles")
endif()
if(DARLING_TEST_STARTUP_PIPE_STREAMS AND (NOT DARLING_TEST_CWD_DISPATCH OR (DARLING_TEST_PUBLIC_FILE_OPEN AND NOT DARLING_TEST_PUBLIC_FILE_READ)))
	message(FATAL_ERROR "Startup pipe streams require the isolated cwd profile with public open disabled")
endif()
if(DARLING_TEST_PUBLIC_FILE_OPEN AND NOT DARLING_TEST_CWD_DISPATCH)
	message(FATAL_ERROR "Public open candidate requires the isolated authenticated cwd profile")
endif()
if(DARLING_TEST_CWD_DISPATCH AND NOT DARLING_TEST_PATH_STAT_DISPATCH)
	message(FATAL_ERROR "Cwd dispatch requires the isolated authenticated path stat profile")
endif()
if(DARLING_TEST_PATH_STAT_DISPATCH AND NOT DARLING_TEST_READONLY_STAT_PROBE)
	message(FATAL_ERROR "Path stat dispatch is confined to the isolated stat qualification profile")
endif()
set(readonly_stat_probe_sources)
if(DARLING_TEST_READONLY_STAT_PROBE)
	list(APPEND readonly_stat_probe_sources ../../../tests/recorded-stat/macho-probe.c)
endif()
add_darling_object_library(emulation ${emulation_sources} ${readonly_stat_probe_sources})
add_darling_object_library(emulation_dyld ${emulation_sources})
if(DARLING_HELD_PATH_METADATA OR DARLING_MANAGED_PATH_STAT)
	target_compile_definitions(emulation PRIVATE DARLING_HELD_PATH_METADATA=1)
endif()
if(DARLING_MANAGED_PATH_STAT)
	target_compile_definitions(emulation PRIVATE DARLING_MANAGED_PATH_STAT=1)
endif()
if(DARLING_TEST_PATH_STAT_DISPATCH)
	target_compile_definitions(emulation PRIVATE DARLING_TEST_PATH_STAT_DISPATCH=1)
endif()
# Reuse the individual wrapper guards without enabling the fixture options,
# its fixed-path Mach-O probe, or any of these routes in emulation_dyld.
foreach(feature IN LISTS readonly_dispatch_features)
	if(DARLING_MANAGED_READONLY_IO OR DARLING_TEST_${feature})
		target_compile_definitions(emulation PRIVATE DARLING_TEST_${feature}=1)
	endif()
endforeach()
if(DARLING_TEST_ORDINARY_FORK_OPERATIONS)
	target_compile_definitions(emulation PRIVATE DARLING_TEST_ORDINARY_FORK_OPERATIONS=1)
endif()
if(DARLING_SUPERVISED_FORK)
	# Reuse the existing loader's native child-handle operations. The ordinary
	# and selected fixture observers remain separate from supervisor ownership.
	target_compile_definitions(emulation PRIVATE DARLING_SUPERVISED_FORK=1
		DARLING_TEST_ORDINARY_FORK_OPERATIONS=1 DARLING_TEST_SELECTED_FORK_BINDING_READY=1)
endif()
if(DARLING_TEST_FORK_BIRTH)
	target_compile_definitions(emulation PRIVATE DARLING_TEST_FORK_BIRTH=1)
endif()
if(DARLING_TEST_SELECTED_FORK_CHANNELS)
	target_compile_definitions(emulation PRIVATE DARLING_TEST_SELECTED_FORK_CHANNELS=1 DARLING_TEST_SELECTED_FORK_BINDING_READY=1)
endif()
set_target_properties(emulation_dyld PROPERTIES COMPILE_FLAGS "-ffunction-sections -DVARIANT_DYLD")
add_dependencies(emulation rtsig_h generate_dserver_rpc_wrappers)
add_dependencies(emulation_dyld rtsig_h generate_dserver_rpc_wrappers)

# Exercise the actual path resolver, including relative directory descriptors.
add_test(NAME xnu_vchroot_paths
	COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/../../../tests/vchroot/run-host.sh" "${HOST_CC}")
set_tests_properties(xnu_vchroot_paths PROPERTIES TIMEOUT 60)

# Validate ownership-call inputs and necessary denial through the actual
# resolver, native stat and a matching credential transport fixture.
if(CMAKE_HOST_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_HOST_SYSTEM_PROCESSOR STREQUAL "x86_64")
	# Complete metadata adapters retain the resolver's opened object through
	# native stat and BSD-file-flag collection, with unchanged owner conversion.
	# Omit an unavailable override so the driver keeps its CC_FOR_BUILD/cc default.
	if("${HOST_CC}" STREQUAL "")
		add_test(NAME xnu_vchroot_object_metadata
			COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/../../../tests/vchroot-object/run-host.py")
		add_test(NAME xnu_vchroot_ancestor_resolution
			COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/../../../tests/vchroot-ancestors/run-host.py")
	else()
		add_test(NAME xnu_vchroot_object_metadata
			COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/../../../tests/vchroot-object/run-host.py"
				--cc "${HOST_CC}")
		add_test(NAME xnu_vchroot_ancestor_resolution
			COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/../../../tests/vchroot-ancestors/run-host.py"
				--cc "${HOST_CC}")
	endif()
	set_tests_properties(xnu_vchroot_object_metadata PROPERTIES TIMEOUT 60 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")
	set_tests_properties(xnu_vchroot_ancestor_resolution PROPERTIES TIMEOUT 60 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")
	add_test(NAME xnu_ownership_inputs
		COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/../../../tests/ownership-inputs/run-host.sh"
			"${CMAKE_SOURCE_DIR}/src/external/darlingserver" "${HOST_CC}")
	set_tests_properties(xnu_ownership_inputs PROPERTIES TIMEOUT 60)
	# Compile the production attribute adapters against native file metadata.
	add_test(NAME xnu_getattrlist_basic_metadata
		COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/../../../tests/getattrlist-basic-metadata/run-host.sh" "${HOST_CC}")
	set_tests_properties(xnu_getattrlist_basic_metadata PROPERTIES TIMEOUT 60)
	add_test(NAME xnu_shared_path_operations
		COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/../../../tests/shared-path-operations/run-host.sh"
			"${CMAKE_SOURCE_DIR}/src/external/darlingserver" "${HOST_CC}")
	set_tests_properties(xnu_shared_path_operations PROPERTIES TIMEOUT 60 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")
	add_test(NAME xnu_metadata_mutations
		COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/../../../tests/metadata-mutations/run-host.py"
			--server "${CMAKE_SOURCE_DIR}/src/external/darlingserver" --cc "${HOST_CC}")
	set_tests_properties(xnu_metadata_mutations PROPERTIES TIMEOUT 60 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")
	add_test(NAME xnu_readonly_descriptor_adapter
		COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/../../../tests/readonly-descriptor/run-host.sh"
			"${CMAKE_SOURCE_DIR}/src/external/darlingserver" "${HOST_CC}")
	set_tests_properties(xnu_readonly_descriptor_adapter PROPERTIES TIMEOUT 60 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")
	add_test(NAME xnu_readonly_enumeration_adapter
		COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/../../../tests/readonly-descriptor/run-host.sh"
			"${CMAKE_SOURCE_DIR}/src/external/darlingserver" "${HOST_CC}" enumeration)
	set_tests_properties(xnu_readonly_enumeration_adapter PROPERTIES TIMEOUT 60 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")
	add_test(NAME xnu_readonly_cwd_dispatch
		COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/../../../tests/readonly-cwd/run-host.py"
			"${CMAKE_SOURCE_DIR}/src/external/darlingserver" "${HOST_CC}")
	set_tests_properties(xnu_readonly_cwd_dispatch PROPERTIES TIMEOUT 60 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")
	add_test(NAME xnu_readonly_open_wrappers
		COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/../../../tests/readonly-open/run-host.py"
			"${CMAKE_SOURCE_DIR}/src/external/darlingserver" "${HOST_CC}")
	set_tests_properties(xnu_readonly_open_wrappers PROPERTIES TIMEOUT 60 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")
	add_test(NAME xnu_recorded_stat_projection
		COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/../../../tests/recorded-stat/run-host.py" "${HOST_CC}"
			"${CMAKE_SOURCE_DIR}/src/external/darlingserver")
	set_tests_properties(xnu_recorded_stat_projection PROPERTIES TIMEOUT 60 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")
	add_test(NAME xnu_s2c_receive
		COMMAND ${CMAKE_COMMAND} -E env "CC=${HOST_CC}"
			sh "${CMAKE_CURRENT_SOURCE_DIR}/../../../tests/rpc-receive-s2c/run-host.sh"
			"${CMAKE_SOURCE_DIR}/src/external/darlingserver")
	set_tests_properties(xnu_s2c_receive PROPERTIES TIMEOUT 30 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")
	add_test(NAME xnu_counted_user_memory
		COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/../../../tests/user-memory/run-host.sh" "${HOST_CC}")
	set_tests_properties(xnu_counted_user_memory PROPERTIES TIMEOUT 60 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")
	add_test(NAME xnu_read_count_width
		COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/../../../tests/read-count/run-host.sh" "${HOST_CC}")
	set_tests_properties(xnu_read_count_width PROPERTIES TIMEOUT 60 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")
else()
	message(STATUS "xnu_vchroot_object_metadata not registered: its host fixture requires Linux x86_64")
	message(STATUS "xnu_vchroot_ancestor_resolution not registered: its host fixture requires Linux x86_64")
	message(STATUS "xnu_ownership_inputs not registered: its host fixture requires Linux x86_64")
	message(STATUS "xnu_getattrlist_basic_metadata not registered: its host fixture requires Linux x86_64")
	message(STATUS "xnu_shared_path_operations not registered: its host fixture requires Linux x86_64")
	message(STATUS "xnu_metadata_mutations not registered: its host fixture requires Linux x86_64")
	message(STATUS "xnu_readonly_descriptor_adapter not registered: its host fixture requires Linux x86_64")
	message(STATUS "xnu_readonly_cwd_dispatch not registered: its host fixture requires Linux x86_64")
	message(STATUS "xnu_readonly_open_wrappers not registered: its host fixture requires Linux x86_64")
	message(STATUS "xnu_s2c_receive not registered: its host fixture requires Linux x86_64")
	message(STATUS "xnu_counted_user_memory not registered: its host fixture requires Linux x86_64")
	message(STATUS "xnu_read_count_width not registered: its host fixture requires Linux x86_64")
endif()

# Compile the actual syscall adapters with a generated matching RPC interface
# and a host transport fixture, including during guest cross builds.
add_test(NAME xnu_credential_client
	COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/../../../tests/credential-client/run-host.sh"
		"${CMAKE_SOURCE_DIR}/src/external/darlingserver" "${HOST_CC}")
add_test(NAME xnu_supplementary_groups_client
	COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/../../../tests/credential-client/run-host.sh"
		"${CMAKE_SOURCE_DIR}/src/external/darlingserver" "${HOST_CC}" groups)
add_test(NAME xnu_credential_pairs_client
	COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/../../../tests/credential-client/run-host.sh"
		"${CMAKE_SOURCE_DIR}/src/external/darlingserver" "${HOST_CC}" pairs)
set_tests_properties(xnu_credential_client xnu_supplementary_groups_client xnu_credential_pairs_client PROPERTIES TIMEOUT 60)

# Public process identity adapters use the matching server's current Process.
add_test(NAME xnu_process_info_credentials
	COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/../../../tests/process-info/run-host.sh"
		"${CMAKE_SOURCE_DIR}/src/external/darlingserver"
		"${CMAKE_CURRENT_SOURCE_DIR}/src/xnu_syscall/bsd" "${HOST_CC}")
set_tests_properties(xnu_process_info_credentials PROPERTIES TIMEOUT 60)

make_fat(emulation)
make_fat(emulation_dyld)

# The ppc slice (opt-in, see cmake/darling_ppc.cmake) runs under mldr's ppc backend and speaks the i386 Linux ABI in
# little-endian to it (include/common/linux_abi.h).
if (DARLING_PPC)
	set(MIG_MULTIARCH ppc)
	mig(src/other/signal/mach_exc.defs)
	unset(MIG_MULTIARCH)

	set(PPC_OBJECT_SOURCES_emulation ${emulation_sources})
	list(REMOVE_ITEM PPC_OBJECT_SOURCES_emulation ${CMAKE_CURRENT_BINARY_DIR}/src/other/signal/mach_excUser.c)
	list(APPEND PPC_OBJECT_SOURCES_emulation
		${CMAKE_CURRENT_BINARY_DIR}/src/other/signal/mach_exc-ppc-User.c
		# libsimple_darling, whose locks the layer uses
		${CMAKE_SOURCE_DIR}/src/libsimple/src/lock.c)
	set(PPC_OBJECT_OPTIONS_emulation -fvisibility=hidden -fno-builtin -std=gnu99 -DLIBSIMPLE_DARLING=1
		-I${CMAKE_SOURCE_DIR}/src/libsimple/include)
	darling_ppc_object_library(emulation)
	# The variant dyld links (system_kernel_static): the same sources, with the -DVARIANT_DYLD of emulation_dyld
	set(PPC_OBJECT_SOURCES_emulation_dyld ${PPC_OBJECT_SOURCES_emulation})
	set(PPC_OBJECT_OPTIONS_emulation_dyld ${PPC_OBJECT_OPTIONS_emulation} -ffunction-sections -DVARIANT_DYLD)
	darling_ppc_object_library(emulation_dyld)
endif ()
