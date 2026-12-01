/*
 * Host regression for the real guest credential syscall adapters.
 * The matching server generates the RPC declarations; only the transport is
 * replaced here. Public contracts and runtime limits are in README.md.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>
#include <darlingserver/rpc.h>
#include <darlingserver/rpc-supplement.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getuid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/geteuid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getgid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getegid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/setuid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/seteuid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/setgid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/setegid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/settid.h>

static uint32_t ids[6] = {501, 0, 0, 20, 0, 0};
static uint32_t last_operation, last_first, last_second;
static unsigned calls, legacy_calls, checks, failures;
static int reply_status;

static void check(int condition, const char* description)
{
	++checks;
	if (!condition) ++failures;
	printf("%s: %s\n", condition ? "PASS" : "FAIL", description);
}

int dserver_rpc_credentials(uint32_t operation, uint32_t first, uint32_t second,
	uint32_t* real_uid, uint32_t* effective_uid, uint32_t* saved_uid,
	uint32_t* real_gid, uint32_t* effective_gid, uint32_t* saved_gid)
{
	uint32_t* outputs[] = {real_uid, effective_uid, saved_uid, real_gid, effective_gid, saved_gid};
	++calls;
	last_operation = operation;
	last_first = first;
	last_second = second;
	if (reply_status != 0) return reply_status;
	for (unsigned i = 0; i < 6; ++i) {
		if (outputs[i]) *outputs[i] = ids[i];
	}
	return 0;
}

int dserver_rpc_uidgid(int new_uid, int new_gid, int* old_uid, int* old_gid)
{
	(void)new_uid;
	(void)new_gid;
	++legacy_calls;
	if (old_uid) *old_uid = (int)ids[1];
	if (old_gid) *old_gid = (int)ids[4];
	return reply_status;
}

/* Observe the client's fatal path in a child without a core dump. */
__attribute__((noreturn)) void __simple_abort(void)
{
	_exit(86);
}

static void expect_child(pid_t child, int expected, const char* description)
{
	int status = 0;
	check(child > 0 && waitpid(child, &status, 0) == child &&
		WIFEXITED(status) && WEXITSTATUS(status) == expected, description);
}

int main(void)
{
	check(sys_getuid() == 501, "getuid selects the real UID");
	check(sys_geteuid() == 0, "geteuid selects the effective UID");
	check(sys_getgid() == 20, "getgid selects the real GID");
	check(sys_getegid() == 0, "getegid selects the effective GID");
	check(calls == 4 && last_operation == dserver_credential_get &&
		last_first == 0 && last_second == 0, "getters query the typed server interface");

	ids[0] = 123;
	ids[1] = 456;
	ids[3] = 234;
	ids[4] = 567;
	check(sys_getuid() == 123 && sys_geteuid() == 456 &&
		sys_getgid() == 234 && sys_getegid() == 567,
		"getters observe changed server state without a client setter");
	int32_t uid = -1, gid = -1;
	unsigned before = calls;
	__getuidgid(&uid, &gid);
	check(uid == 456 && gid == 567 && calls == before + 1,
		"the legacy pair reader gets effective IDs in one server snapshot");
	__getrealuidgid(&uid, &gid);
	check(uid == 123 && gid == 234, "the real pair reader selects both real IDs");
	__getuidgid(NULL, NULL);
	check(last_operation == dserver_credential_get, "optional pair outputs remain supported");

	ids[0] = UINT32_MAX - 1;
	ids[1] = UINT32_MAX;
	ids[3] = UINT32_MAX - 2;
	ids[4] = UINT32_MAX - 3;
	check((unsigned long)sys_getuid() == (unsigned long)ids[0] &&
		(unsigned long)sys_geteuid() == (unsigned long)ids[1] &&
		(unsigned long)sys_getgid() == (unsigned long)ids[3] &&
		(unsigned long)sys_getegid() == (unsigned long)ids[4],
		"all getters preserve unsigned ID bit patterns");

	struct setter { long (*call)(int); uint32_t operation; } setters[] = {
		{sys_setuid, dserver_credential_setuid},
		{sys_seteuid, dserver_credential_seteuid},
		{sys_setgid, dserver_credential_setgid},
		{sys_setegid, dserver_credential_setegid},
	};
	for (unsigned i = 0; i < sizeof(setters) / sizeof(setters[0]); ++i) {
		before = calls;
		reply_status = 0;
		check(setters[i].call(-2) == 0 && calls == before + 1 &&
			last_operation == setters[i].operation && last_first == UINT32_MAX - 1 && last_second == 0,
			"each setter selects its operation and preserves an unsigned ID");
		reply_status = -22; /* Linux EINVAL, also Darwin EINVAL. */
		check(setters[i].call(-1) == -22 && last_first == UINT32_MAX,
			"a single-ID -1 is sent for validation, never treated as unchanged");
		reply_status = -11; /* Linux EAGAIN maps to Darwin EAGAIN (35). */
		check(setters[i].call(123) == -35,
			"setter failures use the real Linux-to-Darwin errno conversion");
		check(legacy_calls == 0, "a failed typed setter never falls back to the permissive interface");
	}
	reply_status = 0;
	check(sys_getuid() == (long)(uint32_t)ids[0], "setters do not fabricate cached server state");

	fflush(NULL);
	pid_t child = fork();
	if (child == 0) {
		ids[0] = 321;
		ids[1] = 654;
		_exit(sys_getuid() == 321 && sys_geteuid() == 654 ? 0 : 1);
	}
	expect_child(child, 0, "a fork child reads its server reply instead of an inherited client cache");
	fflush(NULL);
	child = fork();
	if (child == 0) {
		reply_status = -32; /* Broken RPC transport. */
		(void)sys_getuid();
		_exit(1);
	}
	expect_child(child, 86, "a getter transport failure takes the existing fatal path");
	check(legacy_calls == 0, "public getters and single-ID setters never use the collapsed-ID RPC");
	const int thread_ids[][2] = {{1, 2}, {0, 0}, {-1, -1}, {-1, 20}, {501, -1}, {-2, -2}};
	before = calls;
	reply_status = 0;
	for (unsigned i = 0; i < sizeof(thread_ids) / sizeof(thread_ids[0]); ++i) {
		/* The real UNIX03 converter maps Linux EOPNOTSUPP to Darwin 102. */
		check(sys_settid(thread_ids[i][0], thread_ids[i][1]) == -102,
			"thread identity is explicitly unsupported, including query-shaped operands");
	}
	check(calls == before && legacy_calls == 0,
		"unsupported thread identity performs neither a typed process update nor a legacy RPC");
	printf("CREDENTIAL_CLIENT_RESULT checks=%u failures=%u\n", checks, failures);
	return failures ? 1 : 0;
}
