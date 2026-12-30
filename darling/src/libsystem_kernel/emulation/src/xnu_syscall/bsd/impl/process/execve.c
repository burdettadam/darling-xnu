#include <darling/emulation/xnu_syscall/bsd/impl/process/execve.h>
#include <darling/emulation/xnu_syscall/bsd/impl/process/execve_classic.h>

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <errno.h>
#include <string.h>

#include <mach-o/loader.h>
#include <mach-o/fat.h>

// Older Mach-O headers do not define the 64-bit universal file magics.
#ifndef FAT_MAGIC_64
#define FAT_MAGIC_64 0xcafebabfu
#endif
#ifndef FAT_CIGAM_64
#define FAT_CIGAM_64 0xbfbafecau
#endif

#include <darling/emulation/common/base.h>
#include <darling/emulation/common/linux_abi.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/duct_errno.h>

#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/conversion/fcntl/fcntl.h>
#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/open.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/read.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/readlink.h>
#include <darling/emulation/linux_premigration/signal/sigexc.h>
#include <darling/emulation/other/mach/lkm.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/common/bsdthread/per_thread_wd.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/linux_premigration/elfcalls_wrapper.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/nofile_limit.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/host_platform.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/exec_environment.h>

#ifndef VARIANT_DYLD
#include <darling/emulation/common/user_memory.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_descriptor.h>
#define LINUX_SC_PAGESIZE 30
#endif
#include <darling/emulation/xnu_syscall/bsd/helper/misc/binpref.h>

#include <darlingserver/rpc.h>
#include <darlingserver/exec-transition.h>
#include <darlingserver/exec-startup.h>


#undef memcpy
#include <darling/emulation/linux_premigration/resources/dserver-rpc-defs.h>
extern bool isspace(char c);

extern void _xtrace_execve_inject(const char*** envp_ptr);

static inline bool istext(char c)
{
	return c >= 0x20 && c < 0x7F;
}

static bool env_has_name(const char* entry, const char* name)
{
	size_t i = 0;
	for (; name[i]; i++)
		if (entry[i] != name[i])
			return false;
	return entry[i] == '=';
}

static const char* env_value(const char** envp, const char* name)
{
	if (!envp)
		return NULL;
	for (int i = 0; envp[i]; i++)
	{
		if (env_has_name(envp[i], name))
			return envp[i] + strlen(name) + 1;
	}
	return NULL;
}

static bool env_append(char* out, size_t size, size_t* pos, const char* text, size_t length)
{
	if (length >= size - *pos)
		return false;
	memcpy(out + *pos, text, length);
	*pos += length;
	out[*pos] = '\0';
	return true;
}

// Android only (host_platform_is_android()); on any other host this does
// nothing and the environment is passed on unchanged.
//
// A Darwin program started on Android has to be able to load the host
// libraries mldr opens. They sit in the directory of mldr (an application's
// native library directory) and in the library directory of the Termux-style
// prefix, which the environment names with TERMUX_PREFIX or PREFIX (or which
// lies next to HOME). mldr keeps the LD_LIBRARY_PATH of Darwin programs, so
// it is set in the environment of the program that is being started. The
// value the program was given is kept after ours.
//
// Fills out with "LD_LIBRARY_PATH=..." and returns 1, or returns 0 when there
// is nothing to add.
static int android_ld_library_path(char* out, size_t size, const char* mldr_path, const char** envp)
{
	static const char variable[] = "LD_LIBRARY_PATH=";
	size_t pos = 0;
	size_t mldr_dir_length = 0;
	bool have_entry = false;

	if (!host_platform_is_android())
		return 0;

	for (size_t i = 0; mldr_path[i]; i++)
		if (mldr_path[i] == '/')
			mldr_dir_length = i;

	out[0] = '\0';
	if (!env_append(out, size, &pos, variable, sizeof(variable) - 1))
		return 0;

	if (mldr_dir_length > 0)
	{
		if (!env_append(out, size, &pos, mldr_path, mldr_dir_length))
			return 0;
		have_entry = true;
	}

	const char* prefix = env_value(envp, "TERMUX_PREFIX");
	if (!prefix || !prefix[0])
		prefix = env_value(envp, "PREFIX");

	char lib[4096];
	size_t lib_length = 0;
	lib[0] = '\0';
	if (prefix && prefix[0])
	{
		if (!env_append(lib, sizeof(lib), &lib_length, prefix, strlen(prefix)) ||
				!env_append(lib, sizeof(lib), &lib_length, "/lib", 4))
			lib[0] = '\0';
	}
	else
	{
		const char* home = env_value(envp, "HOME");
		if (home && home[0])
		{
			if (!env_append(lib, sizeof(lib), &lib_length, home, strlen(home)) ||
					!env_append(lib, sizeof(lib), &lib_length, "/../usr/lib", 11))
				lib[0] = '\0';
		}
	}

	if (lib[0] && LINUX_SYSCALL(__NR_faccessat, LINUX_AT_FDCWD, lib, 0, 0) == 0)
	{
		if ((have_entry && !env_append(out, size, &pos, ":", 1)) ||
				!env_append(out, size, &pos, lib, lib_length))
			return 0;
		have_entry = true;
	}

	if (!have_entry)
		return 0;

	const char* existing = env_value(envp, "LD_LIBRARY_PATH");
	if (existing && existing[0])
	{
		if (!env_append(out, size, &pos, ":", 1) || !env_append(out, size, &pos, existing, strlen(existing)))
			return 0;
	}
	return 1;
}

// EOF alone signals replacement. Retry an interrupted native write so a
// returning exec cannot be mistaken for success. Keep the original error.
static void notify_exec_failure(int writer) {
	long result;
	do {
		result = LINUX_SYSCALL(__NR_write, writer, "\x01", 1);
	} while (result == -LINUX_EINTR);
}

static void retire_exec_checkout(const dserver_exec_transition_t* transition)
{
	if (!transition->process_identity || !transition->attempt)
		return;
	// The matching server retires this issued attempt before acknowledging.
	// A failed transport cannot replace the original exec error; the listener
	// has already been notified and remains the asynchronous fallback.
	(void)dserver_rpc_exec_cancel(transition->process_identity, transition->attempt);
}

// Private exec carriers must not become the caller's standard descriptors when
// open/pipe/SCM_RIGHTS allocates a previously closed slot. This consumes only an
// owned descriptor; a failed duplication leaves it available for caller cleanup.
static int relocate_exec_descriptor(int* descriptor) {
	if (*descriptor >= 3)
		return 0;

	int replacement;
	do {
		replacement = LINUX_SYSCALL(__NR_fcntl, *descriptor, LINUX_F_DUPFD_CLOEXEC, 3);
	} while (replacement == -LINUX_EINTR);
	if (replacement < 0)
		return replacement;

	close_internal(*descriptor);
	*descriptor = replacement;
	return 0;
}

static int capture_standard_descriptors(int descriptors[3], uint32_t flags[3]) {
	int selected[3];
	uint32_t selected_flags[3];
	for (int slot = 0; slot < 3; ++slot) {
		int native_flags;
		do { native_flags = LINUX_SYSCALL(__NR_fcntl, slot, LINUX_F_GETFD, 0); }
		while (native_flags == -LINUX_EINTR);
		if (native_flags < 0 && native_flags != -LINUX_EBADF) return native_flags;
		selected[slot] = native_flags < 0 ? -1 : slot;
		selected_flags[slot] = native_flags >= 0 && (native_flags & FD_CLOEXEC) ?
			DSERVER_EXEC_STANDARD_CLOEXEC : 0;
	}
	memcpy(descriptors, selected, sizeof(selected));
	memcpy(flags, selected_flags, sizeof(selected_flags));
	return 0;
}

static long execve_impl(const char* fname, const char** argvp, const char** envp,
		const bool* materialize, uint64_t ports_ticket, const void* requirement, size_t requirement_size, bool disclaim, bool spawn)
{
	int ret;
	static const char* empty_envp[] = { NULL };

	// a null environment pointer means an empty environment (Linux accepts it
	// too), and the code below walks the array
	if (envp == NULL)
		envp = empty_envp;
	const char* const* guest_environment = envp;

	struct vchroot_expand_args vc;
	char mldr_path[4096];
	uint64_t mldr_path_length;
	uint32_t exec_protocol_version = 0;
	dserver_exec_transition_t exec_transition = {0, 0};
	const char* path_to_exec = vc.path;
	int fd = -1;
	int environment_fd = -1;

	bool is_script = false;
	bool is_macho = false;
	bool selected_exec = false;
	bool is_classic = false;
	const char* classic_argvp[3];
	char shebang[256];
	// referenced from the new environment until the execve below, so they
	// must not be scoped to the block that fills them in
	char mldr_lifetime_pipe_env[sizeof("__mldr_lifetime_pipe=") + DSERVER_EXEC_IMAGE_TEXT_SIZE] = { '\0' };
	char mldr_nofile_env[48] = { '\0' };
	char mldr_exec_env[sizeof(DSERVER_EXEC_ENV_PREFIX) + DSERVER_EXEC_TRANSITION_TEXT_SIZE] = DSERVER_EXEC_ENV_PREFIX;
	char mldr_image_env[sizeof(DSERVER_EXEC_IMAGE_ENV_PREFIX) + DSERVER_EXEC_IMAGE_TEXT_SIZE] = DSERVER_EXEC_IMAGE_ENV_PREFIX;
	char mldr_environment_env[sizeof(DSERVER_EXEC_ENVIRONMENT_ENV_PREFIX) + DSERVER_EXEC_ENVIRONMENT_TEXT_SIZE] = DSERVER_EXEC_ENVIRONMENT_ENV_PREFIX;
	char android_ld_env[3 * 4096] = { '\0' };
	char mldr_bprefs_env[64] = { '\0' };
	char classic_process_path_env[4096 + 16] = { '\0' };
	size_t selected_root_length = 0;

#ifndef VARIANT_DYLD
	// Select on every exec. Only an explicit native response may enter
	// vchroot lookup. A managed refusal must never retry by pathname.
	uint32_t route = UINT32_MAX;
	ret = darling_readonly_file_route(&route);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	if (ret != 0 || (route != DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE &&
		route != DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED))
		return -EPROTO;
	if (route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED) {
		long path_length = darling_copyinstr(vc.path, fname, sizeof(vc.path),
			(size_t)native_sysconf(LINUX_SC_PAGESIZE));
		if (path_length < 0)
			return errno_linux_to_bsd(path_length);
		if (!path_length)
			return -ENOENT;
		ret = darling_readonly_exec_probe();
#if defined(DARLING_TEST_SELECTED_FORK_CHANNELS) && !defined(VARIANT_DYLD)
		// Stdout carries the actor's JSON protocol. Successful calls must
		// also leave the fixture's expected stderr transcript untouched.
		if (ret < 0)
			__simple_fprintf(2, "Selected managed exec stage=capability result=%d\n", ret);
#endif
		if (ret < 0)
			return errno_linux_to_bsd(ret);
		uint64_t image_size = 0;
		ret = darling_readonly_prepare_exec(vc.path, (size_t)path_length, &fd, &image_size);
#if defined(DARLING_TEST_SELECTED_FORK_CHANNELS) && !defined(VARIANT_DYLD)
		if (ret < 0)
			__simple_fprintf(2, "Selected managed exec stage=prepare result=%d\n", ret);
#endif
		if (ret < 0)
			return errno_linux_to_bsd(ret);
		ret = relocate_exec_descriptor(&fd);
		if (ret < 0) {
			close_internal(fd);
			return errno_linux_to_bsd(ret);
		}
		// Preparation selects a direct thin x86_64 image. Checkout determines admission.
		// Carry its sealed source through the existing loader handoff; neither
		// pathname expansion nor a public descriptor read may reopen it.
		selected_exec = true;

		is_macho = true;
	}
#endif

	ret = dserver_rpc_mldr_path(mldr_path, sizeof(mldr_path), &mldr_path_length, &exec_protocol_version);
	if (ret < 0) {
		if (fd >= 0) close_internal(fd);
		return errno_linux_to_bsd(ret);
	}
	if (exec_protocol_version != DSERVER_EXEC_PROTOCOL_VERSION) {
		if (fd >= 0) close_internal(fd);
		return -EPROTONOSUPPORT;
	}
	if (mldr_path_length >= sizeof(mldr_path)) {
		if (fd >= 0) close_internal(fd);
		return -ENAMETOOLONG;
	}

#ifndef VARIANT_DYLD
	if (selected_exec) {
		static const char suffix[] = "/usr/libexec/darling/mldr";
		if (ret != 0 || mldr_path[0] != '/' ||
			mldr_path_length < sizeof(suffix) - 1 || mldr_path[mldr_path_length] != '\0' ||
			memchr(mldr_path, '\0', mldr_path_length) != NULL ||
			strcmp(mldr_path + mldr_path_length - (sizeof(suffix) - 1), suffix) != 0) {
			close_internal(fd);
			return -EPROTO;
		}
		// Bind verifies that startup selected the same packaged loader root.
		// The loader obtains that root again from the exact active attempt;
		// no public or private environment value supplies it for this route.
		selected_root_length = mldr_path_length - (sizeof(suffix) - 1);
		if (!selected_root_length) selected_root_length = 1; // installed at native root
	}
#endif

	if (!selected_exec) {
		vc.flags = VCHROOT_FOLLOW;
		vc.dfd = get_perthread_wd();

		strcpy(vc.path, fname);

		ret = vchroot_expand(&vc);
		__simple_kprintf("execve expand %s -> %s, ret %d", fname, vc.path, ret);
		if (ret < 0)
			return errno_linux_to_bsd(ret);

		fd = sys_open_nocancel(fname, BSD_O_RDONLY, 0);
		if (fd < 0)
			return fd;
		ret = relocate_exec_descriptor(&fd);
		if (ret < 0) {
			close_internal(fd);
			return errno_linux_to_bsd(ret);
		}

		ret = sys_read_nocancel(fd, shebang, sizeof(shebang));
		if (ret < 0) {
			close_internal(fd);
			return ret;
		}

		if (ret >= 4) {
			uint32_t magic = *(uint32_t*)shebang;
			is_macho = magic == MH_MAGIC || magic == MH_CIGAM || magic == MH_MAGIC_64 || magic == MH_CIGAM_64 || magic == FAT_MAGIC || magic == FAT_CIGAM;
		}
		if (requirement_size && !is_macho) {
			close_internal(fd);
			LINUX_SYSCALL(__NR_kill, LINUX_SYSCALL0(__NR_getpid), 9);
			return -EPERM;
		}

		// Preserve upstream's classic-app launcher on the native route. The
		// selected managed route above only admits its direct thin image.
		if (!is_macho && execve_classic_candidate((const uint8_t*)shebang, ret)) {
			struct vchroot_expand_args launcher = { .flags = VCHROOT_FOLLOW, .dfd = get_perthread_wd() };
			strcpy(launcher.path, EXECVE_CLASSIC_LAUNCHER);
			int launcher_fd = vchroot_expand(&launcher) < 0 ? -1 :
				sys_open_nocancel(EXECVE_CLASSIC_LAUNCHER, BSD_O_RDONLY, 0);
			if (launcher_fd >= 0) {
				is_classic = execve_classic_app(fd, vc.dfd, vc.path, fname,
					(const uint8_t*)shebang, ret) != 0;
				if (is_classic) {
					int relocated = relocate_exec_descriptor(&launcher_fd);
					if (relocated < 0) {
						close_internal(launcher_fd);
						close_internal(fd);
						return errno_linux_to_bsd(relocated);
					}
					close_internal(fd);
					fd = launcher_fd;
					classic_argvp[0] = argvp[0] ? argvp[0] : fname;
					classic_argvp[1] = fname;
					classic_argvp[2] = NULL;
					argvp = classic_argvp;
					if (fname[0] == '/' && strlen(fname) < 4096 &&
						env_value(envp, "CFProcessPath") == NULL)
						__simple_snprintf(classic_process_path_env,
							sizeof(classic_process_path_env) - 1, "CFProcessPath=%s", fname);
					strcpy(vc.path, launcher.path);
					is_macho = true;
				} else close_internal(launcher_fd);
			}
		}

		if (!is_classic && ret < 4) {
			close_internal(fd);
			return -ENOEXEC;
		}
		if (!is_classic) {
			is_script = shebang[0] == '#' && shebang[1] == '!';
			if (!is_script && istext(shebang[0]) && istext(shebang[1]) &&
				istext(shebang[2]) && istext(shebang[3])) {
				strcpy(shebang, "#!/bin/sh\n");
				is_script = true;
			}
		}

		// Only a direct Mach-O image carries this exact classified object through
		// checkout and native exec. Scripts continue to load their interpreter.
		if (!is_macho || is_script) {
			close_internal(fd);
			fd = -1;
		}
	}

	if (is_script)
	{
		char *nl, *interp, *arg;
		const char** modargvp;
		int i, j;

		nl = memchr(shebang, '\n', ret);
		if (!nl)
			return -ENOEXEC;

		*nl = '\0';
		for (i = 2; isspace(shebang[i]); i++)
			continue;

		interp = &shebang[i];

		for (i = 0; !isspace(interp[i]) && interp[i]; i++)
			continue;

		if (interp[i] == '\0')
			arg = NULL;
		else
			arg = &interp[i];

		if (arg != NULL)
		{
			*arg = '\0'; // terminate interp
			arg++;
			while (isspace(*arg) && *arg)
				arg++;
			if (*arg == '\0')
				arg = NULL; // no argument, just whitespace
		}

		// Count original arguments
		int orig_argc = 0;
		while (argvp[orig_argc])
			orig_argc++;

		// Allocate a new argvp: mldr_path, interp (vc.path), [arg], fname,
		// argvp[1..orig_argc-1], NULL. That is at most orig_argc + 4 entries,
		// or 5 when the caller passed an empty argv.
		modargvp = (const char**) __builtin_alloca(sizeof(void*) * (orig_argc + 5));

		i = 0;
		modargvp[i++] = mldr_path;
		modargvp[i++] = vc.path; // expanded later
		if (arg != NULL)
			modargvp[i++] = arg;
		modargvp[i++] = fname;

		// Append original arguments (skipping argvp[0])
		for (j = 1; j < orig_argc; j++)
			modargvp[i++] = argvp[j];
		modargvp[i++] = NULL;

		argvp = modargvp;

		// mldr finds out only after our image is gone, so look at the file here: the lookup, and the type, mode and size
		// tests of XNU's exec_check_permissions()
		vc.flags = VCHROOT_FOLLOW;
		strcpy(vc.path, interp);
		ret = vchroot_expand(&vc);
		if (ret < 0)
			return errno_linux_to_bsd(ret);

#ifdef __NR_newfstatat
		const long fstatat_nr = __NR_newfstatat;
#else
		const long fstatat_nr = __NR_fstatat64;
#endif
		struct linux_stat st;
		ret = LINUX_SYSCALL(fstatat_nr, LINUX_AT_FDCWD, vc.path, &st, 0);
		if (ret < 0)
			return errno_linux_to_bsd(ret);
		if ((st.st_mode & 0170000) != 0100000 /* S_IFREG */ || !(st.st_mode & 0111))
			return -EACCES;
		if (st.st_size == 0)
			return -ENOEXEC;

		// mldr runs the path after a '!' in its argv[0]
		char* followed = __builtin_alloca(strlen(mldr_path) + 2 + strlen(vc.path));
		strcpy(followed, mldr_path);
		strcat(followed, "!");
		strcat(followed, vc.path);

		vc.flags = 0;
		strcpy(vc.path, interp);

		ret = vchroot_expand(&vc);
		if (ret < 0)
			return errno_linux_to_bsd(ret);

		// mldr's plain open() takes the target of an absolute symlink from the host's root. If that does not reach the
		// file checked above, give mldr the followed path, and the program the name in the script, as XNU does.
		struct linux_stat opened;
		if (LINUX_SYSCALL(fstatat_nr, LINUX_AT_FDCWD, vc.path, &opened, 0) < 0 ||
				opened.st_dev != st.st_dev || opened.st_ino != st.st_ino)
		{
			modargvp[0] = followed;
			modargvp[1] = interp;
		}

		path_to_exec = mldr_path;
	} else if (is_macho) {
		const char** modargvp;
		char *buf;
		int len = 0;

		// count original arguments
		while (argvp[len++]);

		// allocate a new argvp and argv0
		modargvp = (const char**) __builtin_alloca(sizeof(void*) * (len+1));
		buf = __builtin_alloca(strlen(mldr_path) + 2 + strlen(vc.path));

		// set up the new argv0 (mldr path + "!" + executable path)
		strcpy(buf, mldr_path);
		strcat(buf, "!");
		strcat(buf, vc.path);
		modargvp[0] = buf;

		// append original arguments
		for (int i = 1; i < len+1; i++)
			modargvp[i] = argvp[i-1];

		argvp = modargvp;
		path_to_exec = mldr_path;
	}

	// set up the __mldr_sockpath env var if we're executing mldr
	if (is_script || is_macho) {
		const char** modenvp;
		char* buf;
		int len = 0;
		struct linux_sockaddr_un* server_socket_address = dserver_rpc_hooks_get_server_address();
		const char* server_socket_path = server_socket_address->sun_path;

		__simple_snprintf(mldr_lifetime_pipe_env, sizeof(mldr_lifetime_pipe_env) - 1, "__mldr_lifetime_pipe=%d", __dserver_get_process_lifetime_pipe());

		// RLIMIT_NOFILE survives execve; mldr hands it to the new image
		int have_nofile_env = nofile_limit_exec_env(mldr_nofile_env, sizeof(mldr_nofile_env) - 1);

		int add_android_ld = selected_exec ? 0 :
			android_ld_library_path(android_ld_env, sizeof(android_ld_env), mldr_path, envp);

		// A caller that gave no architecture preferences of its own (posix_spawn does, and then the entry is
		// there already) starts the program with the exec affinity of this process
		cpu_type_t affinity_prefs[BINPREF_COUNT];
		int add_bprefs = !selected_exec && env_value(envp, "__mldr_bprefs") == NULL && exec_affinity_prefs(affinity_prefs);
		if (add_bprefs)
			__simple_snprintf(mldr_bprefs_env, sizeof(mldr_bprefs_env) - 1, "__mldr_bprefs=%x,%x,%x,%x",
				affinity_prefs[0], affinity_prefs[1], affinity_prefs[2], affinity_prefs[3]);

		// count original env vars (handling NULL envp safely)
		if (!selected_exec && envp) {
			while (envp[len]) len++;
		}

		const int add_process_path = classic_process_path_env[0] != 0;
		const int new_env_count = (have_nofile_env ? 4 : 3) + add_android_ld +
			(fd >= 0) + 2 * selected_exec + add_bprefs + add_process_path;


		// allocate a new envp and env0, env1 (+1 for trailing NULL)
		modenvp = (const char**)__builtin_alloca(sizeof(void*) * (len + new_env_count + 1));
		buf = __builtin_alloca(strlen(server_socket_path) + sizeof("__mldr_sockpath="));

		// set up the new env0
		strcpy(buf, "__mldr_sockpath=");
		strcat(buf, server_socket_path);
		int env_idx = 0;
		modenvp[env_idx++] = buf;
		modenvp[env_idx++] = mldr_lifetime_pipe_env;
		// The value is filled after checkout returns the exact operation ID.
		modenvp[env_idx++] = mldr_exec_env;
		if (fd >= 0) {
			if (!dserver_exec_image_format(
				mldr_image_env + sizeof(DSERVER_EXEC_IMAGE_ENV_PREFIX) - 1,
				sizeof(mldr_image_env) - (sizeof(DSERVER_EXEC_IMAGE_ENV_PREFIX) - 1), fd)) {
				close_internal(fd);
				return -EPROTO;
			}
			modenvp[env_idx++] = mldr_image_env;
		}
		if (add_android_ld)
			modenvp[env_idx++] = android_ld_env;
		if (have_nofile_env)
			modenvp[env_idx++] = mldr_nofile_env;
		if (selected_exec) {
			modenvp[env_idx++] = DSERVER_EXEC_GUEST_PATH_ENV_PREFIX DSERVER_EXEC_GUEST_PATH_ENV_VALUE;
			// Filled from an owned sealed snapshot before checkout. The guest
			// environment never becomes native dynamic-loader input.
			modenvp[env_idx++] = mldr_environment_env;
		}
		if (add_bprefs)
			modenvp[env_idx++] = mldr_bprefs_env;
		if (add_process_path)
			modenvp[env_idx++] = classic_process_path_env;

		// append original env vars
		if (envp) {
			for (int i = 0; i < len; i++)
			{
				// Only this invocation supplies the private transition, image and
				// guest-path metadata carriers; the latter grants no authority.
				if (dserver_exec_transition_is_env(envp[i]) || dserver_exec_image_is_env(envp[i]) ||
					dserver_exec_environment_is_env(envp[i]) ||
					env_has_name(envp[i], DSERVER_EXEC_GUEST_PATH_ENV_NAME))
					continue;
				// replaced by the entry that android_ld_library_path built from it
				if (add_android_ld && env_has_name(envp[i], "LD_LIBRARY_PATH"))
					continue;
				modenvp[env_idx++] = envp[i];
			}
		}
		modenvp[env_idx] = NULL;

		envp = modenvp;
	}

	// otherwise it's a Linux executable (ELF or something else binfmt handles);
	// this is the default

	linux_sigset_t set;
	set = (1ull << (SIGNAL_SIGEXC_SUSPEND-1));
	set |= (1ull << (SIGNAL_S2C-1));
	set |= (1ull << (SIGNAL_RESTARTABLE_SYNC-1));

	// darlingserver needs to know whether the execve completes successfully or not.
	// since pidfds don't notify on execve, we have to use a pipe with close-on-exec
	// that darlingserver will monitor. if it reads EOF, it knows the execve succeeded.
	// if it reads a single byte (that we send it), it knows the execve failed.

	int dserver_execve_pipe[2];

	// open a pipe with FD_CLOEXEC set
	ret = LINUX_SYSCALL(__NR_pipe2, dserver_execve_pipe, LINUX_O_CLOEXEC);
	if (ret < 0) {
		if (fd >= 0) close_internal(fd);
		return errno_linux_to_bsd(ret);
	}
	for (size_t endpoint = 0; endpoint < 2; ++endpoint) {
		ret = relocate_exec_descriptor(&dserver_execve_pipe[endpoint]);
		if (ret < 0) {
			close_internal(dserver_execve_pipe[0]);
			close_internal(dserver_execve_pipe[1]);
			if (fd >= 0) close_internal(fd);
			return errno_linux_to_bsd(ret);
		}
	}
	if (selected_exec) {
		ret = darling_exec_environment_capture(guest_environment, &environment_fd);
		if (ret == 0)
			ret = relocate_exec_descriptor(&environment_fd);
		if (ret < 0 || !dserver_exec_environment_format(
			mldr_environment_env + sizeof(DSERVER_EXEC_ENVIRONMENT_ENV_PREFIX) - 1,
			sizeof(mldr_environment_env) - (sizeof(DSERVER_EXEC_ENVIRONMENT_ENV_PREFIX) - 1),
			environment_fd)) {
			close_internal(dserver_execve_pipe[0]);
			close_internal(dserver_execve_pipe[1]);
			if (fd >= 0) close_internal(fd);
			if (environment_fd >= 0) close_internal(environment_fd);
			return ret < 0 ? errno_linux_to_bsd(ret) : -EPROTO;
		}
	}

	// The selected route keeps its source-bound image in the same checkout as
	// spawn options. Ordinary routes retain the same transition identity.
	bool managed = is_script || is_macho;
	// A program of the host is no process of the guest, so there is nothing to record. It starts all the same:
	// disclaiming only says who answers for the new program.
	if (!managed)
		disclaim = false;
	bool checkout_with_options = managed && (materialize || ports_ticket || requirement_size || disclaim);
	uint64_t exec_generation = 0;
	// Descriptor-bound checkout cannot carry disclaim. Never drop the
	// image binding or silently ignore the requested responsibility.
	if ((ports_ticket && !managed) || (disclaim && (selected_exec || fd >= 0)))
		ret = -LINUX_ENOTSUP;
	// The loader presents this same image at check-in on both routes.
	// Keep descriptor-less checkout only for a legacy path without an image.
	else if (checkout_with_options && (selected_exec || fd >= 0))
		ret = dserver_rpc_selected_spawn_exec_checkout(dserver_execve_pipe[0], fd,
			materialize ? *materialize : -1, ports_ticket, (void*)requirement, requirement_size,
			&exec_transition.attempt, &exec_transition.process_identity, &exec_generation);
	else if (checkout_with_options)
		ret = dserver_rpc_spawn_exec_checkout(dserver_execve_pipe[0],
			materialize ? *materialize : -1, ports_ticket, (void*)requirement, requirement_size, disclaim,
			&exec_generation, &exec_transition.attempt, &exec_transition.process_identity);
	else
		ret = dserver_rpc_checkout(dserver_execve_pipe[0], managed, fd,
			&exec_transition.attempt, &exec_transition.process_identity);
#if defined(DARLING_TEST_SELECTED_FORK_CHANNELS) && !defined(VARIANT_DYLD)
	if (selected_exec && ret < 0)
		__simple_fprintf(2, "Selected managed exec stage=checkout result=%d\n", ret);
#endif
	if (ret < 0) {
		// A transport error may follow server preparation. Cancellation uses
		// this call's pipe and cannot retire another image's operation.
		notify_exec_failure(dserver_execve_pipe[1]);
		close_internal(dserver_execve_pipe[0]);
		close_internal(dserver_execve_pipe[1]);
		if (fd >= 0) close_internal(fd);
		if (environment_fd >= 0) close_internal(environment_fd);

		return errno_linux_to_bsd(ret);
	}

	// close the read end for ourselves
	close_internal(dserver_execve_pipe[0]);
	if ((is_script || is_macho) && !dserver_exec_transition_format(
		mldr_exec_env + sizeof(DSERVER_EXEC_ENV_PREFIX) - 1,
		sizeof(mldr_exec_env) - (sizeof(DSERVER_EXEC_ENV_PREFIX) - 1), &exec_transition)) {
		notify_exec_failure(dserver_execve_pipe[1]);
		close_internal(dserver_execve_pipe[1]);
		if (fd >= 0) close_internal(fd);
		if (environment_fd >= 0) close_internal(environment_fd);
		retire_exec_checkout(&exec_transition);
		return -EPROTO;
	}
	if (selected_exec) {
		// Keep the exact checkout reply local. Neither argv nor an environment
		// variable can request restricted startup or change the bound attempt.
		const int checkout_status = ret;
		char runtime_root[DSERVER_EXEC_STARTUP_ROOT_CAPACITY];
		uint32_t version = 0, disposition = 0, root_length = 0;
		uint32_t plan_kind = 0, plan_mask = 0;
		int plan[3] = {-1, -1, -1};
		int standard[3];
		uint32_t standard_flags[3];
		ret = capture_standard_descriptors(standard, standard_flags);
#if defined(DARLING_TEST_SELECTED_FORK_CHANNELS) && !defined(VARIANT_DYLD)
		const char* stage = ret == 0 ? "bind" : "standard-descriptors";
#endif
		if (ret == 0)
			ret = dserver_rpc_exec_startup(exec_transition.process_identity, exec_transition.attempt,
				fd, environment_fd, standard[0], standard[1], standard[2],
				standard_flags[0], standard_flags[1], standard_flags[2],
				dserver_exec_startup_bind, sizeof(runtime_root),
				&version, &disposition, &root_length, (uint8_t*)runtime_root,
				&plan_kind, &plan_mask, &plan[0], &plan[1], &plan[2]);
#if defined(DARLING_TEST_SELECTED_FORK_CHANNELS) && !defined(VARIANT_DYLD)
		if (ret < 0)
			__simple_fprintf(2, "Selected managed exec stage=%s result=%d\n", stage, ret);
#endif
		// Bind never changes the predecessor's standard slots. Only the
		// post-exec loader may receive an owned native disposition plan.
		bool unexpected_plan = plan_kind != dserver_exec_standard_plan_none || plan_mask ||
			plan[0] != -1 || plan[1] != -1 || plan[2] != -1;
		for (unsigned slot = 0; slot < 3; ++slot) {
			if (plan[slot] < 0) continue;
			for (unsigned later = slot + 1; later < 3; ++later)
				if (plan[later] == plan[slot]) plan[later] = -1;
			close_internal(plan[slot]);
		}
		if (ret != 0 || version != DSERVER_EXEC_STARTUP_CONTRACT_VERSION ||
			unexpected_plan ||
			!dserver_exec_bind_matches_checkout(checkout_status, spawn, disposition) ||
			root_length != selected_root_length || root_length >= sizeof(runtime_root) ||
			!dserver_exec_startup_root_valid((const uint8_t*)runtime_root, root_length) ||
			memcmp(runtime_root, mldr_path, root_length) != 0) {
			notify_exec_failure(dserver_execve_pipe[1]);
			close_internal(dserver_execve_pipe[1]);
			close_internal(fd);
			close_internal(environment_fd);
			retire_exec_checkout(&exec_transition);
			return ret < 0 ? errno_linux_to_bsd(ret) : -EPROTO;
		}
	}
	const int inherited_sources[] = {fd, environment_fd};
	for (size_t source_index = 0; source_index < 2; ++source_index) {
		int source = inherited_sources[source_index];
		if (source < 0) continue;
		// The loader takes ownership only when native exec succeeds, including
		// its pre-registration retries. Preserve every other descriptor flag.
		ret = LINUX_SYSCALL(__NR_fcntl, source, LINUX_F_GETFD, 0);
		if (ret >= 0)
			ret = LINUX_SYSCALL(__NR_fcntl, source, LINUX_F_SETFD, ret & ~FD_CLOEXEC);
		if (ret < 0) {
			notify_exec_failure(dserver_execve_pipe[1]);
			close_internal(dserver_execve_pipe[1]);
			if (fd >= 0) close_internal(fd);
			if (environment_fd >= 0) close_internal(environment_fd);
			retire_exec_checkout(&exec_transition);
			return errno_linux_to_bsd(ret);
		}
	}

	linux_sigset_t previous_set;
	bool exec_signals_blocked = false;
	int owned_lifetime_pipe = -1;
	ret = LINUX_SYSCALL(__NR_rt_sigprocmask, 0 /* LINUX_SIG_BLOCK */,
			&set, &previous_set, sizeof(linux_sigset_t));
	if (ret < 0)
		goto exec_failed;
	exec_signals_blocked = true;

	// mldr takes over the lifetime pipe named in __mldr_lifetime_pipe, so it
	// must survive the execve even if the program marked every descriptor
	// close-on-exec. Borrow an already-inheritable writer unchanged; otherwise
	// hand off a separate owned writer rather than changing the caller's flags.
	if (is_script || is_macho) {
		int lifetime_pipe = __dserver_get_process_lifetime_pipe();
		if (lifetime_pipe >= 0) {
			ret = LINUX_SYSCALL(__NR_fcntl, lifetime_pipe, LINUX_F_GETFD, 0);
			if (ret < 0)
				goto exec_failed;
			if (ret & FD_CLOEXEC) {
				ret = LINUX_SYSCALL(__NR_fcntl, lifetime_pipe, LINUX_F_DUPFD, 3);
				if (ret < 0)
					goto exec_failed;
				owned_lifetime_pipe = ret;
				__simple_snprintf(mldr_lifetime_pipe_env, sizeof(mldr_lifetime_pipe_env) - 1,
					"__mldr_lifetime_pipe=%d", owned_lifetime_pipe);
			}
		}
	}

	// The selected route keeps its native bootstrap vector closed after Bind.
	// Ordinary guest variables are restored from the admitted sealed carrier.
	if (!selected_exec)
		_xtrace_execve_inject(&envp);

#ifdef LINUX_ABI_GUEST_BIG_ENDIAN
	// The kernel reads the argument and environment vectors, arrays of pointers: it gets little-endian copies
	if (argvp != NULL)
	{
		int count = 0;
		while (argvp[count])
			count++;
		const char** copy = (const char**) __builtin_alloca(sizeof(void*) * (count + 1));
		memcpy(copy, argvp, sizeof(void*) * (count + 1));
		linux_le32_array(copy, count + 1);
		argvp = copy;
	}
	if (envp != NULL)
	{
		int count = 0;
		while (envp[count])
			count++;
		const char** copy = (const char**) __builtin_alloca(sizeof(void*) * (count + 1));
		memcpy(copy, envp, sizeof(void*) * (count + 1));
		linux_le32_array(copy, count + 1);
		envp = copy;
	}
#endif

	ret = LINUX_SYSCALL(__NR_execve, path_to_exec, argvp, envp);
exec_failed:
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	// The private listener is not a guest descriptor. Its native failure byte
	// must remain deliverable while selected filesystem admission is blocked.
	notify_exec_failure(dserver_execve_pipe[1]);
	close_internal(dserver_execve_pipe[1]);
	if (fd >= 0) close_internal(fd);
	if (environment_fd >= 0) close_internal(environment_fd);
	if (owned_lifetime_pipe >= 0) close_internal(owned_lifetime_pipe);

	bool exec_signals_restored = !exec_signals_blocked ||
		LINUX_SYSCALL(__NR_rt_sigprocmask, 2 /* LINUX_SIG_SETMASK */,
			&previous_set, NULL, sizeof(linux_sigset_t)) == 0;
	// Do not wait for this RPC with the exec-specific signal block in place.
	// Native failure has returned to the old image, whose saved result must
	// survive listener errors, interrupted cancellation or a lost reply.
	if ((is_script || is_macho) && exec_signals_restored)
		retire_exec_checkout(&exec_transition);

	if (checkout_with_options)
		dserver_rpc_spawn_exec_cancel(exec_generation);
	return ret;
}

long sys_execve_with_spawn_options(const char* fname, const char** argvp, const char** envp,
		const bool* materialize, uint64_t ports_ticket, const void* requirement, size_t requirement_size, bool disclaim)
{
	// A spawn without optional actions is still a spawn, even though it
	// shares the direct checkout RPC.
	return execve_impl(fname, argvp, envp, materialize, ports_ticket, requirement, requirement_size, disclaim, true);
}

long sys_execve(const char* fname, const char** argvp, const char** envp)
{
	return execve_impl(fname, argvp, envp, NULL, 0, NULL, 0, false, false);
}
