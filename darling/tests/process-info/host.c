// Host controls compile the actual two public adapter bodies. The small
// structure adapters below contain only public fields those bodies consume;
// they are not a guest ABI or runtime qualification.
#define _POSIX_C_SOURCE 200809L
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
#include <stddef.h>
#include <darlingserver/rpc-supplement.h>
#include "../../src/libsystem_kernel/emulation/include/conversion/stat/dev.h"

enum { SRUN = 2, SSLEEP = 3, SSTOP = 4, SZOMB = 5, P_LP64 = 0x4, P_CONTROLT = 0x2 };
enum { PROC_FLAG_INEXIT = 0x4, PROC_FLAG_LP64 = 0x10, PROC_FLAG_CTTY = 0x40, PROC_FLAG_CONTROLT = 0x80 };
enum { KERN_PROC_ALL, KERN_PROC_PID, KERN_PROC_PGRP, KERN_PROC_SESSION,
	KERN_PROC_TTY, KERN_PROC_UID, KERN_PROC_RUID, KERN_PROC_LCID };
struct proc_bsdshortinfo {
	uint32_t pbsi_pid, pbsi_ppid, pbsi_pgid, pbsi_status;
	char pbsi_comm[16];
	uint32_t pbsi_flags, pbsi_uid, pbsi_gid, pbsi_ruid, pbsi_rgid, pbsi_svuid, pbsi_svgid, pbsi_rfu;
};
struct proc_bsdinfo {
	uint32_t pbi_flags, pbi_status, pbi_pid, pbi_ppid, pbi_nfiles;
	uint32_t pbi_uid, pbi_gid, pbi_ruid, pbi_rgid, pbi_svuid, pbi_svgid, pbi_pgid;
	uint32_t e_tdev, e_tpgid;
	int32_t pbi_nice;
	uint64_t pbi_start_tvsec, pbi_start_tvusec;
	char pbi_comm[16], pbi_name[32];
};
struct proc_taskinfo { uint32_t marker; };
struct proc_taskallinfo { struct proc_bsdinfo pbsd; struct proc_taskinfo ptinfo; };
struct proc_fdinfo { int descriptor; uint32_t type; };
struct kinfo_proc {
	struct { char p_comm[17]; int p_pid, p_stat, p_flag, p_priority, p_nice;
		struct { uint64_t tv_sec, tv_usec; } p_starttime; } kp_proc;
	struct { int e_ppid, e_pgid, e_tdev, e_tpgid;
		struct { uint32_t p_ruid, p_svuid, p_rgid, p_svgid; } e_pcred;
		struct { uint32_t cr_uid; short cr_ngroups; uint32_t cr_groups[16]; } e_ucred;
	} kp_eproc;
};
struct kinfo_proc_chain { struct kinfo_proc_chain* next; struct kinfo_proc kinfo; };

static dserver_process_info_t target;
static int rpc_error, rpc_calls, queried_pid;
static bool proc_readable = true, reuse_on_read, change_on_read;
static unsigned native_reads, replace_after_read;
static int tty_number, foreground;
static unsigned detach_on_read;
static bool replace_in_task, exit_in_task;
static unsigned failures, checks;
#define CHECK(condition, message) do { \
	bool ok = !!(condition); ++checks; if (!ok) ++failures; \
	printf("%s: %s\n", ok ? "PASS" : "FAIL", message); \
} while (0)

static int dserver_rpc_process_info(int pid, uint64_t expected, void* output, uint64_t size) {
	++rpc_calls; queried_pid = pid;
	if (rpc_error) return rpc_error;
	if (pid != 42 || (expected != DSERVER_PROCESS_INFO_ANY_ID && expected != target.eternal_id))
		return -ESRCH;
	if (size != sizeof(target)) abort();
	memcpy(output, &target, sizeof(target));
	return 0;
}
static int errno_linux_to_bsd(int error) { return error; }
// The baseline uses these helpers, whose deliberately unrelated caller state
// must never populate a query for target 42.
static unsigned sys_getuid(void) { return 900; }
static unsigned sys_getgid(void) { return 901; }
static int dserver_rpc_task_is_64_bit(int pid, bool* value) {
	if (pid != 42) return -ESRCH;
	*value = true; return 0;
}
static long __simple_atoi(const char* value, const char** end) {
	char* finish; long result = strtol(value, &finish, 10);
	if (end) *end = finish;
	return result;
}
#define __simple_sprintf sprintf
static bool darling_process_name(int pid, char* output, unsigned long size) {
	(void)pid; snprintf(output, size, "%s", "fixture"); return true;
}
static bool start_time_failure;
static bool proc_start_time(uint64_t ticks, uint64_t* sec, uint64_t* usec) {
	if (start_time_failure) return false;
	*sec = ticks; *usec = 0; return true;
}
static bool read_string(const char* path, char* output, int capacity) {
	if (strcmp(path, "/proc/42/stat") || !proc_readable) return false;
	++native_reads;
	if (native_reads == detach_on_read) {
		tty_number = 0;
		foreground = -1;
	}
	if (reuse_on_read || native_reads == replace_after_read) ++target.eternal_id;
	if (change_on_read) { target.real_uid = 601; target.effective_uid = 602; target.saved_uid = 603; }
	snprintf(output, capacity,
		"42 (fixture) R 7 9 9 %d %d 0 0 0 0 0 0 0 0 0 17 -3 1 0 12345 0 0 0", tty_number, foreground);
	return true;
}
static long _proc_pidinfo_listfds(int pid, void* buffer, int32_t size) {
	(void)pid; (void)buffer; (void)size;
	return 3 * sizeof(struct proc_fdinfo);
}
static long _proc_pidinfo_taskinfo(int32_t pid, void* buffer, int32_t size) {
	if (pid != 42 || size != sizeof(struct proc_taskinfo)) abort();
	if (replace_in_task) ++target.eternal_id;
	if (exit_in_task) rpc_error = -ESRCH;
	((struct proc_taskinfo*)buffer)->marker = 73;
	return sizeof(struct proc_taskinfo);
}

// Exercise the fixed self stat reader with the real Linux procfs. The
// fixture's PID, parent and group deliberately differ from the host.
#include <fcntl.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>
#define LINUX_TIOCGDEV TIOCGDEV
#define LINUX_TIOCGPGRP TIOCGPGRP
#define BSD_O_RDONLY O_RDONLY
#define BSD_O_NOCTTY O_NOCTTY
#define BSD_O_NONBLOCK O_NONBLOCK
#define BSD_O_NOFOLLOW O_NOFOLLOW
#define BSD_O_CLOEXEC O_CLOEXEC
#define sys_open_nocancel open
#define sys_close_nocancel close
static bool wrong_terminal;
static int __real_ioctl(int fd, unsigned long request, void* value) {
	int rc = ioctl(fd, request, value);
	if (!rc && request == TIOCGDEV && wrong_terminal)
		*(unsigned int*)value ^= 1;
	return rc;
}
#define LINUX_AT_FDCWD AT_FDCWD
#define LINUX_O_RDONLY O_RDONLY
#define LINUX_O_CLOEXEC O_CLOEXEC
#define LINUX_O_NOFOLLOW O_NOFOLLOW
#define LINUX_EINTR EINTR
#define LINUX_SYSCALL(number, ...) test_##number(__VA_ARGS__)
#define test___NR_openat openat
#define test___NR_read read
#define test___NR_close close
static int self_pid;
static long sys_getpid(void) { return self_pid; }
static long sys_getppid(void) { return 17; }
static long sys_getpgid(int pid) { return pid == 0 ? 23 : -EINVAL; }

#include PARSER_INC
#include SHORT_INFO_INC
#undef READELEM
#include BSD_CREDENTIALS_INC
#include BSD_INFO_INC
#undef READELEM
#include TASKALL_INFO_INC
#include SYSCTL_INFO_INC

static struct kinfo_proc_chain* load(int what, int flag, int* error) {
	*error = 0;
#ifdef PROCESS_INFO_BASELINE
	return load_proc("42", what, flag);
#else
	return load_proc("42", what, flag, error);
#endif
}

static void reset(void) {
	target = (dserver_process_info_t){.eternal_id = 17, .real_uid = 501, .effective_uid = 502,
		.saved_uid = 503, .real_gid = 20, .effective_gid = 21, .saved_gid = 22,
		.group_count = 3, .is_64_bit = 1, .groups = {21, 31, 41}};
	rpc_error = rpc_calls = queried_pid = 0;
	proc_readable = true; reuse_on_read = change_on_read = false;
	native_reads = replace_after_read = 0;
	tty_number = 0;
	foreground = -1;
	detach_on_read = 0;
	replace_in_task = exit_in_task = false;
}

static void shortInfo(void) {
	struct proc_bsdshortinfo info;
	reset();
	long code = _proc_pidinfo_shortbsdinfo(42, &info, sizeof(info));
	CHECK(code == sizeof(info) && info.pbsi_uid == 502 && info.pbsi_ruid == 501 &&
		info.pbsi_svuid == 503 && info.pbsi_gid == 21 && info.pbsi_rgid == 20 && info.pbsi_svgid == 22,
		"short process info reports six distinct target IDs");
	CHECK(rpc_calls == 2 && queried_pid == 42, "target identity is checked before and after native metadata reads");
	CHECK((info.pbsi_flags & PROC_FLAG_LP64) && !(info.pbsi_flags & PROC_FLAG_INEXIT),
		"64-bit short process info uses the public LP64 flag without marking the process exiting");
	target.is_64_bit = 0;
	CHECK(_proc_pidinfo_shortbsdinfo(42, &info, sizeof(info)) == sizeof(info) &&
		!(info.pbsi_flags & (PROC_FLAG_LP64 | PROC_FLAG_INEXIT)),
		"32-bit short process info clears both public LP64 and exit flags");
	target.is_64_bit = 1;
	change_on_read = true;
	CHECK(_proc_pidinfo_shortbsdinfo(42, &info, sizeof(info)) == sizeof(info) &&
		info.pbsi_uid == 602 && info.pbsi_ruid == 601 && info.pbsi_svuid == 603,
		"later queries observe committed changes instead of caller-cached IDs");
	change_on_read = false;
	reuse_on_read = true;
	CHECK(_proc_pidinfo_shortbsdinfo(42, &info, sizeof(info)) == -ESRCH,
		"registered PID replacement during a native read cannot combine targets");
	reuse_on_read = false;
	rpc_error = -EPERM;
	CHECK(_proc_pidinfo_shortbsdinfo(42, &info, sizeof(info)) == -EPERM,
		"observer permission errors propagate without substituting caller IDs");
	rpc_error = -ESRCH;
	CHECK(_proc_pidinfo_shortbsdinfo(42, &info, sizeof(info)) == -ESRCH,
		"an unavailable target is not presented with plausible cached IDs");
	rpc_error = 0; proc_readable = false;
	CHECK(_proc_pidinfo_shortbsdinfo(42, &info, sizeof(info)) == -ESRCH,
		"server identity does not bypass native metadata availability");
	CHECK(_proc_pidinfo_shortbsdinfo(42, &info, sizeof(info) - 1) == -ENOMEM,
		"the short public record still requires sufficient buffer space");
#ifndef PROCESS_INFO_BASELINE
	CHECK(_proc_pidinfo_shortbsdinfo(42, NULL, sizeof(info)) == -EFAULT,
		"a null public output pointer fails before projection");
#endif
}

static bool bsdCredentials(const struct proc_bsdinfo* info) {
	return info->pbi_uid == 502 && info->pbi_ruid == 501 && info->pbi_svuid == 503 &&
		info->pbi_gid == 21 && info->pbi_rgid == 20 && info->pbi_svgid == 22;
}

static void combinedInfo(void) {
	struct proc_bsdinfo bsd;
	reset();
	CHECK(_proc_pidinfo_tbsdinfo(42, &bsd, sizeof(bsd)) == sizeof(bsd) &&
		bsdCredentials(&bsd) && bsd.pbi_nfiles == 3,
		"full BSD info reports the target credentials through its existing short-info route");
	CHECK((bsd.pbi_flags & PROC_FLAG_LP64) && !(bsd.pbi_flags & PROC_FLAG_INEXIT),
		"64-bit full BSD info uses the public LP64 flag without marking the process exiting");
	target.is_64_bit = 0;
	CHECK(_proc_pidinfo_tbsdinfo(42, &bsd, sizeof(bsd)) == sizeof(bsd) &&
		!(bsd.pbi_flags & (PROC_FLAG_LP64 | PROC_FLAG_INEXIT)),
		"32-bit full BSD info clears both public LP64 and exit flags");
	reset(); replace_after_read = 2;
	CHECK(_proc_pidinfo_tbsdinfo(42, &bsd, sizeof(bsd)) == -ESRCH,
		"full BSD info rejects registered replacement during its additional stat read");
	reset();
	struct proc_taskallinfo all;
	CHECK(_proc_pidinfo_taskallinfo(42, &all, sizeof(all)) == sizeof(all) &&
		bsdCredentials(&all.pbsd) && all.ptinfo.marker == 73,
		"combined task/BSD info projects all six target IDs");
	CHECK((all.pbsd.pbi_flags & PROC_FLAG_LP64) && !(all.pbsd.pbi_flags & PROC_FLAG_INEXIT),
		"64-bit combined task/BSD info preserves the public LP64 flag without an exit flag");
	target.is_64_bit = 0;
	CHECK(_proc_pidinfo_taskallinfo(42, &all, sizeof(all)) == sizeof(all) &&
		!(all.pbsd.pbi_flags & (PROC_FLAG_LP64 | PROC_FLAG_INEXIT)),
		"32-bit combined task/BSD info clears both public LP64 and exit flags");
	reset(); replace_in_task = true;
	CHECK(_proc_pidinfo_taskallinfo(42, &all, sizeof(all)) == -ESRCH,
		"combined task/BSD info requires the same registered identity through the final helper");
	reset(); exit_in_task = true;
	CHECK(_proc_pidinfo_taskallinfo(42, &all, sizeof(all)) == -ESRCH,
		"combined task/BSD info rejects a terminal lifetime reported at its final observation");
}

static void sysctlInfo(void) {
	int error = 0;
	reset();
	struct kinfo_proc_chain* record = load(KERN_PROC_ALL, 0, &error);
	CHECK(record && !error && record->kinfo.kp_eproc.e_pcred.p_ruid == 501 &&
		record->kinfo.kp_eproc.e_pcred.p_svuid == 503 && record->kinfo.kp_eproc.e_pcred.p_rgid == 20 &&
		record->kinfo.kp_eproc.e_pcred.p_svgid == 22 && record->kinfo.kp_eproc.e_ucred.cr_uid == 502,
		"sysctl credentials describe the requested target");
	CHECK(record && record->kinfo.kp_eproc.e_ucred.cr_ngroups == 3 &&
		record->kinfo.kp_eproc.e_ucred.cr_groups[0] == 21 &&
		record->kinfo.kp_eproc.e_ucred.cr_groups[1] == 31 &&
		record->kinfo.kp_eproc.e_ucred.cr_groups[2] == 41,
		"sysctl publishes effective GID plus complete installed membership");
	free(record);
	record = load(KERN_PROC_UID, 502, &error);
	CHECK(record && !error, "effective-UID selection uses target effective UID"); free(record);
	record = load(KERN_PROC_RUID, 501, &error);
	CHECK(record && !error, "real-UID selection uses target real UID"); free(record);
	record = load(KERN_PROC_UID, 900, &error);
	CHECK(!record && !error, "caller UID does not select an unrelated target"); free(record);
	target.group_count = 0;
	record = load(KERN_PROC_ALL, 0, &error);
	CHECK(record && record->kinfo.kp_eproc.e_ucred.cr_ngroups == 1 &&
		record->kinfo.kp_eproc.e_ucred.cr_groups[0] == 21,
		"sysctl retains effective GID when supplementary groups are empty"); free(record);
	target.group_count = DSERVER_GROUPS_MAX;
	for (unsigned i = 0; i < DSERVER_GROUPS_MAX; ++i) target.groups[i] = i == 0 ? 21 : 100 + i;
	record = load(KERN_PROC_ALL, 0, &error);
	CHECK(record && !error && record->kinfo.kp_eproc.e_ucred.cr_ngroups == 16 &&
		record->kinfo.kp_eproc.e_ucred.cr_groups[15] == 115,
		"maximum public group capacity is fully represented"); free(record);
	target.groups[0] = 100;
	record = load(KERN_PROC_ALL, 0, &error);
	CHECK(!record && error == -EOVERFLOW,
		"a group view that cannot fit fails explicitly instead of reporting truncation as complete"); free(record);
	reset(); reuse_on_read = true;
	record = load(KERN_PROC_ALL, 0, &error);
	CHECK(!record && error == -ESRCH, "sysctl discards metadata across registered PID replacement"); free(record);
	reset(); rpc_error = -EACCES;
	record = load(KERN_PROC_ALL, 0, &error);
	CHECK(!record && error == -EACCES, "sysctl retains target observation errors"); free(record);
}

static void controllingTerminal(void) {
	int error;
	struct proc_bsdinfo bsd;
	struct proc_bsdshortinfo brief;
	const unsigned flags = PROC_FLAG_CTTY | PROC_FLAG_CONTROLT;
	reset();
	CHECK(_proc_pidinfo_tbsdinfo(42, &bsd, sizeof(bsd)) == sizeof(bsd) &&
		bsd.e_tdev == UINT32_MAX && !(bsd.pbi_flags & flags),
		"detached BSD process has NODEV and no terminal flags");
	struct kinfo_proc_chain* record = load(KERN_PROC_PID, 42, &error);
	CHECK(record && !error && record->kinfo.kp_eproc.e_tdev == -1 &&
		!(record->kinfo.kp_proc.p_flag & P_CONTROLT), "no controlling terminal reports NODEV");
	free(record);

	// Linux tty_nr is printed as a signed 32-bit number. Darwin's public
	// makedev puts the major in the top byte, including for PTY major 136.
	const struct { int native, guest; } cases[] = {
		{ 0x8805, (int)0x88000005u },
		{ (int)0x80108823u, (int)0x88080123u },
	};
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
		tty_number = cases[i].native;
		foreground = i ? 9 : 55;
		CHECK(_proc_pidinfo_shortbsdinfo(42, &brief, sizeof(brief)) == sizeof(brief) &&
			(brief.pbsi_flags & flags) == flags, "short BSD info reports a controlling tty");
		CHECK(_proc_pidinfo_tbsdinfo(42, &bsd, sizeof(bsd)) == sizeof(bsd) &&
			bsd.e_tdev == (uint32_t)cases[i].guest && bsd.e_tpgid == (uint32_t)foreground &&
			bsd.pbi_pgid == 9 && (bsd.pbi_flags & flags) == flags,
			"BSD info distinguishes process group from terminal foreground group");
		CHECK(bsd.pbi_nice == -3 && bsd.pbi_start_tvsec == 12345, "BSD stat fields remain aligned");
		record = load(KERN_PROC_PID, 42, &error);
		CHECK(record && !error && record->kinfo.kp_eproc.e_tpgid == foreground &&
			record->kinfo.kp_eproc.e_pgid == 9, "sysctl reports terminal foreground group separately");
		CHECK(record && record->kinfo.kp_proc.p_priority == 17 && record->kinfo.kp_proc.p_nice == -3 &&
			record->kinfo.kp_proc.p_starttime.tv_sec == 12345, "sysctl stat fields remain aligned");
		CHECK(record && !error && record->kinfo.kp_eproc.e_tdev == cases[i].guest &&
			(record->kinfo.kp_proc.p_flag & P_CONTROLT), "process tty matches Darwin device encoding");
		free(record);
		record = load(KERN_PROC_TTY, cases[i].guest, &error);
		CHECK(record && !error, "guest terminal device selects the process");
		free(record);
		record = load(KERN_PROC_TTY, tty_number, &error);
		CHECK(!record && !error, "raw Linux terminal number does not match the guest selector");
		free(record);
	}
	reset();
	tty_number = cases[0].native;
	foreground = 9;
	detach_on_read = 2;
	CHECK(_proc_pidinfo_tbsdinfo(42, &bsd, sizeof(bsd)) == sizeof(bsd) &&
		bsd.e_tdev == UINT32_MAX && !(bsd.pbi_flags & flags) && bsd.e_tpgid != 9,
		"full record drops stale terminal flags after detaching during the query");
}

static void selfInfo(void) {
#ifdef PROCESS_INFO_SELF
	struct proc_bsdshortinfo info;
	reset();
	self_pid = 42;
	proc_readable = false;
	CHECK(_proc_pidinfo_shortbsdinfo(42, &info, sizeof(info)) == sizeof(info) &&
		info.pbsi_pid == 42 && info.pbsi_ppid == 17 && info.pbsi_pgid == 23 &&
		info.pbsi_ruid == 501 && info.pbsi_uid == 502 && info.pbsi_svuid == 503 &&
		info.pbsi_rgid == 20 && info.pbsi_gid == 21 && info.pbsi_svgid == 22 &&
		rpc_calls == 2, "self metadata uses namespace IDs and registered credentials without guest procfs");
#if PROCESS_INFO_SELF == 2
	int error;
	struct kinfo_proc_chain* record = load(KERN_PROC_PID, 42, &error);
	CHECK(record && !error && record->kinfo.kp_proc.p_pid == 42 &&
		record->kinfo.kp_eproc.e_ppid == 17 && record->kinfo.kp_eproc.e_pgid == 23 &&
		record->kinfo.kp_eproc.e_pcred.p_svuid == 503 &&
		record->kinfo.kp_eproc.e_pcred.p_svgid == 22 && rpc_calls == 4,
		"sysctl self preserves registered IDs without guest procfs");
	free(record);
	int group = tcgetpgrp(STDIN_FILENO);
	if (group > 0 && getpid() != self_pid) {
		record = load(KERN_PROC_PID, 42, &error);
		CHECK(record && !error && record->kinfo.kp_eproc.e_tpgid == group,
			"self query gets the controlling terminal foreground group");
		free(record);
		wrong_terminal = true;
		record = load(KERN_PROC_PID, 42, &error);
		CHECK(!record && error == -ENOTSUP, "self query rejects a mismatched terminal");
		free(record);
		wrong_terminal = false;
	}
	start_time_failure = true;
	record = load(KERN_PROC_PID, 42, &error);
	CHECK(!record && error == -EIO, "self query cannot report an unavailable start time as zero");
	free(record);
	start_time_failure = false;
	char byte = 0;
	CHECK(proc_read_self_stat(&byte, 1) == -EINVAL && !byte, "self stat rejects an undersized destination");
#endif
	rpc_error = -EPERM;
	CHECK(_proc_pidinfo_shortbsdinfo(42, &info, sizeof(info)) == -EPERM,
		"self lookup still requires the server process record");
	self_pid = 0;
#endif
}

int main(void) {
	selfInfo();
	shortInfo(); combinedInfo(); sysctlInfo();
	controllingTerminal();
	printf("%u process adapter checks, %u failures\n", checks, failures);
	return failures ? 1 : 0;
}
