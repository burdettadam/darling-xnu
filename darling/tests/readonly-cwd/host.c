/* Actual cwd wrappers/helper/resolver with explicit transport and memory
 * seams. Real native directory lookup runs only for the Native controls. */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/common/bsdthread/per_thread_wd.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_guest_cwd.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_descriptor.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/chdir.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fchdir.h>
#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/pthread_chdir.h>
#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/pthread_fchdir.h>

int fixture_set_root(int fd);
void fixture_release_root(void);
static unsigned checks, failures, captures, calls, guards, native_calls, native_opens, closes;
static uint32_t route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED, last_operation;
static int operation_error, capture_error;
static void* native_thread_directory;
static const char* expected = "/private";
static char* mutate_source;

static void check(int condition, const char* label)
{
	++checks;
	if (!condition) {
		++failures;
		fprintf(stderr, "FAIL: %s\n", label);
	}
}

void* _pthread_getspecific_direct(unsigned long key) { (void)key; return native_thread_directory; }
void _pthread_setspecific_direct(unsigned long key, void* value) { (void)key; native_thread_directory = value; }
long native_sysconf(int name) { return name == 30 ? 4096 : -1; }
long darling_copyinstr(char* output, const char* input, size_t capacity, size_t page)
{
	++captures;
	if (capture_error) return capture_error;
	if (!input) return -EFAULT;
	if (page != 4096) return -EINVAL;
	size_t size = strlen(input);
	if (size >= capacity) return -ENAMETOOLONG;
	memcpy(output, input, size + 1);
	return (long)size;
}
int darling_readonly_cwd(uint32_t operation, const char* path, size_t length, uint32_t* selected)
{
	++calls;
	last_operation = operation;
	if (operation != DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CLEAR &&
		(!path || path == mutate_source || length != strlen(expected) || strcmp(path, expected)))
		abort();
	if (operation == DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CLEAR && (path || length))
		abort();
	if (mutate_source) {
		strcpy(mutate_source, "/changed");
		mutate_source = NULL;
	}
	*selected = route;
	return operation_error;
}
int darling_readonly_native_path(void)
{
	++guards;
	return operation_error ? operation_error :
		(route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE ? 0 : -EOPNOTSUPP);
}
static int search_error, failed_close;
long linux_syscall(long a, long b, long c, long d, long e, long f, int number)
{
	(void)b; (void)c; (void)d; (void)e; (void)f;
	++native_calls;
	if (number == SYS_faccessat2) {
		if (a != 88 || strcmp((const char*)b, ".") || c != X_OK || d != AT_EACCESS) abort();
		return -search_error;
	}
	if (number == SYS_chdir) {
		const char* path = (const char*)a;
		size_t length = strlen(path);
		if (length < 8 || strcmp(path + length - 8, "/private")) abort();
		return -ELOOP;
	}
	if (number == SYS_fchdir) return -ENOTDIR;
	abort();
}
long sys_open_nocancel(const char* path, int flags, unsigned int mode)
{
	(void)flags; (void)mode;
	++native_opens;
	if (strcmp(path, expected)) abort();
	return 77;
}
long sys_fcntl_nocancel(int fd, int command, long argument)
{
	if (command != F_DUPFD_CLOEXEC || argument) abort();
	return fd < 0 ? -EBADF : 88;
}
long sys_close_nocancel(int fd) { if (fd != 88) abort(); ++failed_close; return 0; }
long close_internal(int fd) { (void)fd; ++closes; return 0; }

int main(int argc, char** argv)
{
	if (argc != 2) return 2;
	int root = open(argv[1], O_RDONLY | O_DIRECTORY);
	if (root < 0 || fixture_set_root(root)) return 2;
	close(root);
#if defined(DARLING_TEST_CWD_DISPATCH) && !defined(VARIANT_DYLD)
	char changing[32] = "/private";
	mutate_source = changing;
	check(sys_chdir(changing) == 0 && last_operation == DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR &&
		captures == 1 && calls == 1 && !native_calls && !strcmp(changing, "/changed"),
		"Process cwd uses one captured path and no native chdir");
	check(sys_pthread_chdir(expected) == 0 && last_operation == DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CHDIR &&
		!native_opens && !native_thread_directory, "Managed thread cwd does not create native TLS directory state");
	unsigned before = captures;
	check(sys_pthread_fchdir(-1) == 0 && captures == before &&
		last_operation == DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CLEAR && !native_thread_directory,
		"Managed thread clear uses no pathname or native mutation");
	check(sys_fchdir(-1) == errno_linux_to_bsd(-EOPNOTSUPP) &&
		sys_pthread_fchdir(0) == errno_linux_to_bsd(-EOPNOTSUPP) && !native_calls && !closes,
		"unknown directory descriptors refuse before native mutation");
	before = calls;
	check(sys_chdir(NULL) == errno_linux_to_bsd(-EFAULT) &&
		sys_chdir("") == errno_linux_to_bsd(-ENOENT) && calls == before,
		"null and empty cwd paths fail before transport");
	char long_path[DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY + 1];
	memset(long_path, 'x', sizeof(long_path) - 1); long_path[sizeof(long_path) - 1] = 0;
	check(sys_chdir(long_path) == errno_linux_to_bsd(-ENAMETOOLONG) && calls == before,
		"overlong cwd path fails before transport");
	capture_error = -EFAULT;
	check(sys_pthread_chdir(expected) == errno_linux_to_bsd(-EFAULT) && calls == before,
		"inaccessible cwd input never reaches the Server");
	capture_error = 0; operation_error = -ESTALE;
	check(sys_chdir(expected) == errno_linux_to_bsd(-ESTALE) && calls == before + 1 && !native_calls,
		"refused cwd change never falls back or retries");
	operation_error = 0; route = 99;
	check(sys_chdir(expected) == errno_linux_to_bsd(-EBADMSG) && !native_calls,
		"unknown route never invokes native callback");
	route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
	struct vchroot_expand_args arguments = {0}, original;
	arguments.dfd = LINUX_AT_FDCWD;
	strcpy(arguments.path, "/private");
	original = arguments;
	check(vchroot_expand(&arguments) == -EOPNOTSUPP && !memcmp(&original, &arguments, sizeof(arguments)),
		"Managed textual expansion refuses without native lookup or output mutation");
	check(vchroot_resolve(&arguments, VCHROOT_FOLLOW) == -EOPNOTSUPP &&
		!memcmp(&original, &arguments, sizeof(arguments)),
		"Managed retained-object resolver uses the same native-only boundary");
	operation_error = -ENXIO;
	check(vchroot_expand(&arguments) == -ENXIO, "namespace admission errors remain terminal at native resolver");
	operation_error = 0;
	route = DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE;
	check(darling_readonly_chdir_dispatch_bsd(expected, 4096,
		DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR, NULL) == errno_linux_to_bsd(-EOPNOTSUPP),
		"explicit Native still requires an available callback");
#endif
	route = DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE;
	unsigned before_native = native_calls;
	char native_changing[32] = "/private";
#if defined(DARLING_TEST_CWD_DISPATCH) && !defined(VARIANT_DYLD)
	mutate_source = native_changing;
#endif
	check(sys_chdir(native_changing) == errno_linux_to_bsd(-ELOOP) && native_calls == before_native + 1,
		"Native chdir preserves its BSD errno without a second conversion");
#if defined(DARLING_TEST_CWD_DISPATCH) && !defined(VARIANT_DYLD)
	check(!strcmp(native_changing, "/changed"), "Native callback consumes retained text after original memory changes");
#endif
	check(sys_fchdir(-1) == errno_linux_to_bsd(-ENOTDIR) && native_calls == before_native + 2,
		"Native fchdir preserves native operation behavior");
	check(sys_pthread_chdir(expected) == 0 && get_perthread_wd() == 77 && native_opens == 1,
		"Native thread cwd preserves existing descriptor-backed state");
	check(sys_pthread_fchdir(-2) == -EBADF && get_perthread_wd() == 77 && !closes && !failed_close,
		"invalid descriptor preserves the old directory");
	search_error = ENOTDIR;
	check(sys_pthread_fchdir(5) == errno_linux_to_bsd(-ENOTDIR) && get_perthread_wd() == 77 &&
		!closes && failed_close == 1, "non-directory releases only the failed duplicate");
	search_error = EACCES;
	check(sys_pthread_fchdir(5) == errno_linux_to_bsd(-EACCES) && get_perthread_wd() == 77 &&
		!closes && failed_close == 2, "denied search preserves the old directory");
	search_error = 0;
	check(sys_pthread_fchdir(-1) == 0 && get_perthread_wd() == LINUX_AT_FDCWD && closes == 1,
		"Native thread clear closes its native reference");
	check(sys_pthread_fchdir(-1) == -EBADF && closes == 1, "clearing an absent override fails");
	check(sys_pthread_fchdir(5) == 0 && get_perthread_wd() == 88 &&
		sys_pthread_fchdir(-1) == 0 && closes == 2, "valid retained directory can be cleared");
	// The old private number was released outside the cwd wrapper. The
	// duplicate can reclaim it and must not be closed as the retired cwd.
	set_perthread_wd(88);
	check(sys_pthread_fchdir(5) == 0 && get_perthread_wd() == 88 && closes == 2,
		"reused descriptor number keeps the newly retained directory open");
	check(sys_pthread_fchdir(-1) == 0 && closes == 3, "reused directory closes once on reset");
	struct vchroot_expand_args allowed = {0};
	allowed.dfd = LINUX_AT_FDCWD;
	strcpy(allowed.path, "/private");
	check(vchroot_expand(&allowed) == 0 && strstr(allowed.path, argv[1]) == allowed.path,
		"Native textual expansion retains actual resolver behavior");
	strcpy(allowed.path, "/private");
	int fd = vchroot_resolve(&allowed, VCHROOT_FOLLOW);
	check(fd >= 0, "Native retained-object lookup returns an actual directory reference");
	if (fd >= 0) close(fd);
#if !defined(DARLING_TEST_CWD_DISPATCH) || defined(VARIANT_DYLD)
	check(!calls && !guards && !captures, "default and dyld wrappers never invoke the cwd adapter");
#endif
	fixture_release_root();
	printf("readonly cwd wrappers: %u checks, %u failures\n", checks, failures);
	return failures ? 1 : 0;
}
