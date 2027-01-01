#include <darling/emulation/xnu_syscall/bsd/helper/misc/sysctl_proc.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/boottime.h>

#include <sys/sysctl.h>
#include <darling/emulation/conversion/ioctl/termios.h>
#include <darling/emulation/linux_premigration/misc/ioctl.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getpid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getppid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getpgid.h>
#include <sys/errno.h>
#include <stdbool.h>

#include <darling/emulation/xnu_syscall/bsd/impl/dirent/getdirentries.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/read.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getuid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getgid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/open.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/conversion/dirent/getdirentries.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/conversion/stat/dev.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readline.h>
#include <darling/emulation/linux_premigration/elfcalls_wrapper.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/host_platform.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/conversion/duct_errno.h>

#include <darlingserver/rpc.h>
#include <darlingserver/rpc-supplement.h>

#ifndef isdigit
#	define isdigit(c) (c >= '0' && c <= '9')
#endif
#ifndef DT_DIR
#	define DT_DIR	4
#endif

struct kinfo_proc_chain
{
	struct kinfo_proc_chain* next;
	struct kinfo_proc kinfo;
};

static struct kinfo_proc_chain* load_proc(const char* name, int what, int flag, int* error);
static void free_chain(struct kinfo_proc_chain* chain);

extern void free(void* ptr);
extern void* malloc(__SIZE_TYPE__ len);
extern __SIZE_TYPE__ strlen(const char* ptr);
extern char* strcpy(char* dst, const char* src);
extern void* memset(void*, int, __SIZE_TYPE__);
extern void* memcpy(void* dest, const void*, __SIZE_TYPE__);
extern int strncmp(const char* str1, const char* str2, __SIZE_TYPE__ num);

// glibc bits/confname.h
#define _SC_CLK_TCK 2
extern char *strncpy(char *dest, const char *src, __SIZE_TYPE__ n);
extern char *strrchr(const char *str, int ch);

// Like on macOS, the kernel (kernel_task, pid 0) is among the processes the kern.proc sysctls list.
// It is owned by root and is its own parent and process group. The server that stands for it
// is not a process of the guest, so there is nothing in /proc to read it from.
static bool kernel_proc_matches(int what, int flag)
{
	switch (what)
	{
		case KERN_PROC_ALL:
		case KERN_PROC_LCID:
			return true;
		case KERN_PROC_PID:
		case KERN_PROC_PGRP:
		case KERN_PROC_UID:
		case KERN_PROC_RUID:
			return flag == 0;
		default:
			return false;
	}
}

static struct kinfo_proc_chain* load_kernel_proc(void)
{
	struct kinfo_proc_chain* kinfo = (struct kinfo_proc_chain*) malloc(sizeof(*kinfo));
	if (kinfo == NULL)
		return NULL;
	memset(kinfo, 0, sizeof(*kinfo));

	strcpy(kinfo->kinfo.kp_proc.p_comm, "kernel_task");
	kinfo->kinfo.kp_proc.p_pid = 0;
	kinfo->kinfo.kp_proc.p_stat = SRUN;
#if defined(__LP64__)
	kinfo->kinfo.kp_proc.p_flag |= P_LP64;
#endif
	return kinfo;
}

int _sysctl_proc(int what, int flag, struct kinfo_proc* out, unsigned long* buflen)
{
	int fd, ret = 0;
	// Must be at least as large as the longest directory record, so that
	// sys_getdirentries never has to drop an entry that does not fit.
	char dents[1024];
	long basep = 0;
	int nproc = 0;
	struct kinfo_proc_chain *first = NULL, *last = NULL;

	if (buflen == NULL)
		return -EFAULT;

	if (kernel_proc_matches(what, flag))
	{
		// Avoid loading process info unless really needed
		if (what != KERN_PROC_ALL || *buflen > 0)
		{
			first = last = load_kernel_proc();
			if (first != NULL)
				nproc++;
		}
		else
			nproc++;
	}

	// KERN_PROC_PID names one process, so only its /proc entry is read. Listing every process and keeping the one
	// asked for cost darlingserver calls and file reads for every process (milliseconds per query), and debugger
	// checks (P_TRACED of the caller itself) make this query often.
	if (what == KERN_PROC_PID)
	{
		if (flag > 0)
		{
			char name[16];
			__simple_sprintf(name, "%d", flag);
			int error = 0;
			struct kinfo_proc_chain* cur = load_proc(name, what, flag, &error);
			if (error) {
				free_chain(first);
				return error;
			}
			if (cur != NULL)
			{
				nproc++;
				cur->next = NULL;
				if (last != NULL)
					last->next = cur;
				else
					first = cur;
				last = cur;
			}
		}
		fd = -1;
		goto done;
	}

	fd = sys_open_nocancel("/proc", BSD_O_RDONLY | BSD_O_DIRECTORY, 0);
	if (fd >= 0)
	{
		ret = sys_getdirentries(fd, (char*) dents, sizeof(dents), &basep);
		if (ret <= 0 && host_platform_is_android())
		{
			// QUIRK: on Android the guest's /proc can be empty or unreadable
			// while the host's procfs, mounted at /Volumes/SystemRoot/proc,
			// lists the processes, so the process list is read from there.
			// Evidence: contributor observation on Android (tier 2, not
			// reproduced by us). Not active on other hosts, where an empty
			// /proc is a legitimate answer and the host's processes must not
			// leak into the guest's list. Test: none off Android.
			close_internal(fd);
			fd = -1;
		}
	}

	if (fd < 0 && host_platform_is_android())
	{
		fd = sys_open_nocancel("/Volumes/SystemRoot/proc", BSD_O_RDONLY | BSD_O_DIRECTORY, 0);
		if (fd >= 0)
		{
			basep = 0;
			ret = sys_getdirentries(fd, (char*) dents, sizeof(dents), &basep);
		}
	}
	if (fd < 0)
	{
		free_chain(first);
		return fd;
	}

	while (ret > 0)
	{
		int pos = 0;
		
		while (pos < ret)
		{
			struct bsd_dirent* dent = (struct bsd_dirent*) &dents[pos];
			struct kinfo_proc_chain* cur;
			// __simple_printf("Looking at %s\n", dent->d_name);

			if (dent->d_type != DT_DIR || !isdigit(dent->d_name[0]))
			{
				pos += dent->d_reclen;
				continue;
			}

			int pid = __simple_atoi(dent->d_name, NULL);
			if (what == KERN_PROC_PID && flag != pid)
			{
				pos += dent->d_reclen;
				continue;
			}

			// Avoid loading process info unless really needed
			if (what != KERN_PROC_ALL || *buflen > 0)
			{
				int error = 0;
				cur = load_proc(dent->d_name, what, flag, &error);
				bool unavailable = error == -ESRCH || error == -EACCES || error == -EPERM;
				if (error && (!unavailable || what == KERN_PROC_PID)) {
					free_chain(first);
					close_internal(fd);
					return error;
				}

				if (cur != NULL)
				{
					nproc++;

					if (first == NULL)
						first = cur;
					if (last != NULL)
						last->next = cur;
					cur->next = NULL;
					last = cur;
				}
			}
			else {
				bool is_64_bit;
				if (dserver_rpc_task_is_64_bit(pid, &is_64_bit) == 0)
					nproc++;
			}

			pos += dent->d_reclen;
		}
		ret = sys_getdirentries(fd, (char*) dents, sizeof(dents), &basep);
	}

done:
	if (out == NULL)
	{
		// XNU's size probe has KERN_PROCSLOP (5 * sizeof(struct kinfo_proc)) of headroom for every KERN_PROC query,
		// so a process created between a caller's size probe and its fetch does not make the fetch fail.
		// Evidence: black-box observation on macOS 26.7.3 and 10.14.4 (a probe for one process is 6 structures).
		// Test: darling/tests/sysctl-kern-proc-slop.c
		const unsigned long slop = 5;
		*buflen = (unsigned long)(nproc + slop) * sizeof(struct kinfo_proc);
		ret = 0;
	}
	else if (*buflen < nproc*sizeof(struct kinfo_proc))
	{
		*buflen = nproc*sizeof(struct kinfo_proc);
		ret = -ENOMEM;
	}
	else
	{
		struct kinfo_proc_chain *next;
		int i;

		*buflen = nproc*sizeof(struct kinfo_proc);

		next = first;
		for (i = 0; next != NULL && out != NULL; i++)
		{
			memcpy(&out[i], &next->kinfo, sizeof(struct kinfo_proc));
			next = next->next;
		}
	}

	free_chain(first);
	if (fd >= 0)
		close_internal(fd);

	// __simple_printf("sysctl_proc returning %d, len %d\n", ret, *buflen);
	return ret;
}

static const char* path_basename(const char* path)
{
	const char* base = path;
	for (const char* p = path; *p != '\0'; ++p) {
		if (*p == '/')
			base = p + 1;
	}
	return base;
}

bool darling_process_name(int pid, char* out, unsigned long size)
{
	char path[1024];
	uint64_t fullLength = 0;
	const char* base = "";

	if (size == 0)
		return false;
	// The Mach-O executable darlingserver recorded for the process (inherited by forked children)...
	if (dserver_rpc_get_executable_path(pid, path, sizeof(path), &fullLength) != 0)
		return false; // darlingserver does not know it: host process or already gone
	path[sizeof(path) - 1] = '\0';
	base = path_basename(path);
	// ...or, when a registered guest has none yet, argv[0] from its command line.
	if (*base == '\0') {
		char cmdpath[48];
		__simple_sprintf(cmdpath, "/proc/%d/cmdline", pid);
		if (!read_string(cmdpath, path, sizeof(path)))
			return false;
		path[sizeof(path) - 1] = '\0';
		base = path_basename(path);
	}
	// The loader's own name is not a Mach-O process name: keep the caller's fallback.
	if (*base == '\0' || (base[0] == 'm' && base[1] == 'l' && base[2] == 'd' && base[3] == 'r' && base[4] == '\0'))
		return false;

	unsigned long i = 0;
	for (; i + 1 < size && base[i] != '\0'; ++i)
		out[i] = base[i];
	out[i] = '\0';
	return true;
}

bool read_string(const char* path, char* dst, int maxlen)
{
	int fd, rd;

	fd = sys_open_nocancel(path, BSD_O_RDONLY, 0);
	if (fd < 0)
		return false;

	rd = sys_read_nocancel(fd, dst, maxlen-1);
	if (rd >= 0)
		dst[rd] = '\0';

	close_internal(fd);
	return rd >= 0;
}

const char* next_stat_elem(char** buf)
{
	char* start;

	if (!buf || !*buf)
		return NULL;

	start = *buf;

	if (!*start)
		return NULL;
	else if (*start == '(')
	{
		char* end;

		start++;
		end = strrchr(start, ')');
		if (!end)
		{
			*buf = start + strlen(start);
			return NULL;
		}

		*end = '\0';
		end++;
		if (*end != '\0' && *end == ' ')
			end++;
		*buf = end;
		return start;
	}
	else
	{
		char* end;

		end = start;
		while (*end != ' ' && *end != '\0')
			end++;

		if (*end == ' ')
		{
			*end = '\0';
			*buf = end + 1;
		}
		else
		{
			*buf = end;
		}
		return start;
	}
}

void skip_stat_elems(char** buf, int count)
{
	int i;
	for (i = 0; i < count; i++)
		next_stat_elem(buf);
}

// Consume tty_nr and tpgid together. The terminal's foreground group can
// differ from the queried process group, e.g. while a shell waits for a job.
bool proc_stat_tty(char** buf, uint32_t* device, uint32_t* foreground)
{
	const char* tty = next_stat_elem(buf);
	const char* group = next_stat_elem(buf);
	if (!tty || !group)
		return false;

	// Linux prints tty_nr as a signed 32-bit device number. Match stat's
	// Darwin st_rdev encoding and use NODEV when there is no controlling tty.
	uint32_t number = tty[0] == '-' ? 0u - (uint32_t)__simple_atoi(tty + 1, NULL) :
		(uint32_t)__simple_atoi(tty, NULL);
	*device = number ? dev_linux_to_bsd(number) : (uint32_t)-1;
	*foreground = number && group[0] != '-' ? __simple_atoi(group, NULL) : 0;
	return true;
}

// A device number alone cannot identify a terminal across devpts mounts.
// On a replica Linux checks controlling-terminal membership for TIOCGPGRP.
bool proc_tty_foreground(int fd, uint32_t device, uint32_t* foreground)
{
	unsigned int number;
	int group;
	if (fd < 0 || __real_ioctl(fd, LINUX_TIOCGDEV, &number) ||
			dev_linux_to_bsd(number) != device ||
			__real_ioctl(fd, LINUX_TIOCGPGRP, &group) || group <= 0)
		return false;
	*foreground = group;
	return true;
}

// A managed guest need not expose procfs. For the calling process only,
// sample Linux's own fixed metadata file into private storage. Its numeric
// IDs may use the procfs mount's namespace and must not become guest IDs.
long proc_read_self_stat(char* output, unsigned long capacity)
{
	if (!output || capacity < 2)
		return -EINVAL;
	long fd;
	do {
		fd = LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, "/proc/self/stat",
			LINUX_O_RDONLY | LINUX_O_CLOEXEC | LINUX_O_NOFOLLOW, 0);
	} while (fd == -LINUX_EINTR);
	if (fd < 0)
		return errno_linux_to_bsd(fd);

	long size;
	do {
		size = LINUX_SYSCALL(__NR_read, fd, output, capacity - 1);
	} while (size == -LINUX_EINTR);
	LINUX_SYSCALL(__NR_close, fd);
	if (size < 0)
		return errno_linux_to_bsd(size);
	if (!size || output[size - 1] != '\n')
		return -EIO;
	output[size] = 0;
	return 0;
}

bool proc_start_time(uint64_t starttime, uint64_t* sec, uint64_t* usec)
{
	unsigned long btime;
	long ticks = native_sysconf(_SC_CLK_TCK);
	if (ticks <= 0 || boottime_seconds(&btime) < 0)
		return false;
	uint64_t ticks_per_sec = ticks;
	*sec = btime + starttime / ticks_per_sec;
	*usec = (starttime % ticks_per_sec) * 1000000 / ticks_per_sec;
	return true;
}

static struct kinfo_proc_chain* load_proc(const char* name, int what, int flag, int* error)
{
	char path[56];
	char stat[1024];
	char *statptr;
	const char* elem;
	struct kinfo_proc_chain* kinfo;
	dserver_process_info_t credentials;
	*error = 0;

	__simple_sprintf(path, "/proc/%s/stat", name);

	kinfo = (struct kinfo_proc_chain*) malloc(sizeof(*kinfo));
	if (!kinfo) {
		*error = -ENOMEM;
		return NULL;
	}
	memset(kinfo, 0, sizeof(*kinfo));

	kinfo->kinfo.kp_proc.p_pid = __simple_atoi(name, NULL);

	int result = dserver_rpc_process_info(kinfo->kinfo.kp_proc.p_pid,
		DSERVER_PROCESS_INFO_ANY_ID, &credentials, sizeof(credentials));
	if (result < 0) {
		*error = errno_linux_to_bsd(result);
		goto retnull;
	}

	bool self = what == KERN_PROC_PID && flag == sys_getpid();
	if (self) {
		*error = proc_read_self_stat(stat, sizeof(stat));
		if (*error < 0)
			goto retnull;
	} else if (!read_string(path, stat, sizeof(stat))) {
		goto retnull;
	}

	statptr = stat;
	skip_stat_elems(&statptr, 1); // skip pid

#define READELEM() elem = next_stat_elem(&statptr); if (!elem) goto retnull

	// comm
	READELEM();
	if (!darling_process_name(kinfo->kinfo.kp_proc.p_pid, kinfo->kinfo.kp_proc.p_comm, sizeof(kinfo->kinfo.kp_proc.p_comm)))
	{
		strncpy(kinfo->kinfo.kp_proc.p_comm, elem, sizeof(kinfo->kinfo.kp_proc.p_comm) - 1);
		kinfo->kinfo.kp_proc.p_comm[sizeof(kinfo->kinfo.kp_proc.p_comm) - 1] = '\0';
	}

	// process state
	READELEM();
	switch (*elem)
	{
		case 'R':
			kinfo->kinfo.kp_proc.p_stat = SRUN;
			break;
		case 'S':
		case 'D':
			kinfo->kinfo.kp_proc.p_stat = SSLEEP;
			break;
		case 'T':
			kinfo->kinfo.kp_proc.p_stat = SSTOP;
			break;
		case 'Z':
			kinfo->kinfo.kp_proc.p_stat = SZOMB;
			break;
		default:
			kinfo->kinfo.kp_proc.p_stat = SSLEEP;
	}

	// ppid
	READELEM();
	kinfo->kinfo.kp_eproc.e_ppid = self ? sys_getppid() : __simple_atoi(elem, NULL);

	// pgid
	READELEM();
	if (self) {
		long group = sys_getpgid(0);
		if (group < 0) {
			*error = group;
			goto retnull;
		}
		kinfo->kinfo.kp_eproc.e_pgid = group;
	} else {
		kinfo->kinfo.kp_eproc.e_pgid = __simple_atoi(elem, NULL);
	}

	// sid
	READELEM();
	if (what == KERN_PROC_SESSION)
	{
		int sid = __simple_atoi(elem, NULL);
		if (sid != flag)
			goto retnull;
	}

	uint32_t device, foreground;
	if (!proc_stat_tty(&statptr, &device, &foreground))
		goto retnull;
	kinfo->kinfo.kp_eproc.e_tdev = device;
	// procfs can describe an outer PID namespace. Ask the controlling tty
	// for the group in our namespace, even when all standard streams are
	// redirected. Never substitute a different terminal or an outer ID.
	if (self && foreground && __simple_atoi(stat, NULL) != flag) {
		int fd = sys_open_nocancel("/dev/tty", BSD_O_RDONLY | BSD_O_NOCTTY |
			BSD_O_NONBLOCK | BSD_O_NOFOLLOW | BSD_O_CLOEXEC, 0);
		bool valid = proc_tty_foreground(fd, device, &foreground);
		if (fd >= 0)
			sys_close_nocancel(fd);
		if (!valid) {
			*error = -ENOTSUP;
			goto retnull;
		}
	}
	kinfo->kinfo.kp_eproc.e_tpgid = foreground;
	if (device != (uint32_t)-1)
		kinfo->kinfo.kp_proc.p_flag |= P_CONTROLT;

	skip_stat_elems(&statptr, 9); // up to priority

	READELEM();
	kinfo->kinfo.kp_proc.p_priority = __simple_atoi(elem, NULL);

	READELEM();
	kinfo->kinfo.kp_proc.p_nice = elem[0] == '-' ? -__simple_atoi(elem + 1, NULL) : __simple_atoi(elem, NULL);

	skip_stat_elems(&statptr, 2);

	READELEM();
	uint64_t start_sec, start_usec;
	if (proc_start_time(__simple_atoi(elem, NULL), &start_sec, &start_usec))
	{
		kinfo->kinfo.kp_proc.p_starttime.tv_sec = start_sec;
		kinfo->kinfo.kp_proc.p_starttime.tv_usec = start_usec;
	} else if (self) {
		*error = -EIO;
		goto retnull;
	}

	result = dserver_rpc_process_info(kinfo->kinfo.kp_proc.p_pid,
		credentials.eternal_id, &credentials, sizeof(credentials));
	if (result < 0) {
		*error = errno_linux_to_bsd(result);
		goto retnull;
	}
	if (credentials.is_64_bit)
		kinfo->kinfo.kp_proc.p_flag |= P_LP64;
	kinfo->kinfo.kp_eproc.e_pcred.p_ruid = credentials.real_uid;
	kinfo->kinfo.kp_eproc.e_pcred.p_svuid = credentials.saved_uid;
	kinfo->kinfo.kp_eproc.e_pcred.p_rgid = credentials.real_gid;
	kinfo->kinfo.kp_eproc.e_pcred.p_svgid = credentials.saved_gid;
	kinfo->kinfo.kp_eproc.e_ucred.cr_uid = credentials.effective_uid;

	switch (what)
	{
		case KERN_PROC_ALL:
			break;
		case KERN_PROC_PID:
			if (flag != kinfo->kinfo.kp_proc.p_pid)
				goto retnull;
			break;
		case KERN_PROC_TTY:
			if (flag != kinfo->kinfo.kp_eproc.e_tdev)
				goto retnull;
			break;
		case KERN_PROC_UID:
			if (flag != kinfo->kinfo.kp_eproc.e_ucred.cr_uid)
				goto retnull;
			break;
		case KERN_PROC_PGRP:
			if (flag != kinfo->kinfo.kp_eproc.e_pgid)
				goto retnull;
			break;
		case KERN_PROC_SESSION:
			// Not present in the struct
			// Apple plans to introduce ki_sid?
			// -> Evaluated above
			break;
		case KERN_PROC_RUID:
			if (flag != kinfo->kinfo.kp_eproc.e_pcred.p_ruid)
				goto retnull;
			break;
		case KERN_PROC_LCID:
			break;
		default:
			goto retnull;
	}

	// The public ucred representation places the effective GID first. Keep
	// every other installed group; fail if that full view will not fit.
	const unsigned capacity = sizeof(kinfo->kinfo.kp_eproc.e_ucred.cr_groups) /
		sizeof(kinfo->kinfo.kp_eproc.e_ucred.cr_groups[0]);
	unsigned count = 1;
	kinfo->kinfo.kp_eproc.e_ucred.cr_groups[0] = credentials.effective_gid;
	if (credentials.group_count > DSERVER_GROUPS_MAX) {
		*error = -EOVERFLOW;
		goto retnull;
	}
	for (unsigned i = 0; i < credentials.group_count; ++i) {
		if (credentials.groups[i] == credentials.effective_gid)
			continue;
		if (count == capacity) {
			*error = -EOVERFLOW;
			goto retnull;
		}
		kinfo->kinfo.kp_eproc.e_ucred.cr_groups[count++] = credentials.groups[i];
	}
	kinfo->kinfo.kp_eproc.e_ucred.cr_ngroups = count;

	return kinfo;
retnull:
	free(kinfo);
	return NULL;
}

static void free_chain(struct kinfo_proc_chain* chain)
{
	struct kinfo_proc_chain* next = chain;

	while (chain != NULL)
	{
		next = chain->next;
		free(chain);
		chain = next;
	}
}

int _sysctl_procargs(int pid, char* buf, unsigned long* buflen)
{
	bool is_64_bit;
	if (dserver_rpc_task_is_64_bit(pid, &is_64_bit) < 0)
		return -ESRCH;

	char path[56];
	char cmdline[2048];
	int argc = 0, i, arg0len = 0, argslen = 0;
	int totallen, ret = 0;

	__simple_sprintf(path, "/proc/%d/cmdline", pid);

	if (!read_string(path, cmdline, sizeof(cmdline)))
		return -ENOTDIR;

	if (!cmdline[0])
	{
		int len;

		// Provide comm instead
		__simple_sprintf(path, "/proc/%d/comm", pid);
		
		if (!read_string(path, cmdline, sizeof(cmdline)))
			return -ENOTDIR;

		len = strlen(cmdline);
		cmdline[len-1] = '\0'; // comm ends with \r
	}

	for (i = 0; i < sizeof(cmdline)-1; i++)
	{
		if (!cmdline[i])
		{
			argc++;
			if (argc == 1)
				arg0len = i;
		}
		if (i > 0 && !cmdline[i-1] && !cmdline[i])
		{
			argslen = i;
			break;
		}
	}
	totallen = sizeof(int) + arg0len + 2 + argslen + 1;

	if (*buflen < totallen)
	{
		*buflen = totallen;
		ret = (buf) ? -ENOSPC : 0;
	}
	else
	{
		*buflen = totallen;
		memcpy(buf, &argc, sizeof(argc));
		strcpy(buf+sizeof(argc), cmdline); // copy arg0 as executable_path (TODO: not 100% correct)
		buf[sizeof(argc)+arg0len+1] = 0;
		buf[sizeof(argc)+arg0len+2] = 0;
		memcpy(buf+sizeof(argc)+arg0len+2, cmdline, argslen+1);
	}

	return ret;
}
