/*
 * Host regression for the real guest credential syscall adapters.
 * The matching server generates the RPC declarations; only the transport is
 * replaced here. Public contracts and runtime limits are in README.md.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/setreuid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/setregid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/settid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/issetugid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getgroups.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/setgroups.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/initgroups.h>

_Static_assert(dserver_callnum_credentials == 118U && dserver_callnum_credential_taint == 119U,
	"the matching server must append the taint query without renumbering credentials");
_Static_assert(dserver_credential_setreuid == 5U && dserver_credential_setregid == 6U,
	"the matching server must implement the reserved paired-ID operations");

static uint32_t ids[6] = {501, 0, 0, 20, 0, 0};
static uint32_t last_operation, last_first, last_second;
static unsigned calls, legacy_calls, checks, failures;
static int reply_status;
static uint32_t taint_reply;
static unsigned taint_calls;
static uint32_t groups[DSERVER_GROUPS_MAX] = {20, 42, 57};
static uint64_t group_count = 3, last_new_count, last_old_space;
static const uint32_t* last_new_groups;
static uint32_t* last_old_groups;
static unsigned group_calls;
static int group_reply_status;

int dserver_rpc_groups(const uint32_t* incoming, uint64_t incoming_count,
	uint32_t* outgoing, uint64_t outgoing_space, uint64_t* outgoing_count)
{
	++group_calls;
	last_new_groups = incoming;
	last_new_count = incoming_count;
	last_old_groups = outgoing;
	last_old_space = outgoing_space;
	if (group_reply_status) return group_reply_status;
	if (incoming) {
		if (incoming_count > DSERVER_GROUPS_MAX || outgoing || outgoing_space) return -22;
		if (incoming_count) memcpy(groups, incoming, incoming_count * sizeof(*groups));
		group_count = incoming_count;
	} else {
		if (outgoing_count) *outgoing_count = group_count;
		if (outgoing_space) {
			if (outgoing_space < group_count) return -22;
			if (group_count) memcpy(outgoing, groups, group_count * sizeof(*groups));
		}
	}
	return 0;
}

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

int dserver_rpc_credential_taint(uint32_t* tainted)
{
	++taint_calls;
	if (reply_status != 0) return reply_status;
	if (tainted) *tainted = taint_reply;
	return 0;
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

static void test_groups(void)
{
	int output[DSERVER_GROUPS_MAX];
	check(sys_getgroups(0, (int*)(uintptr_t)1) == 3 && group_calls == 1 &&
		last_new_groups == NULL && last_new_count == 0 && last_old_space == 0,
		"zero-capacity query uses the server count without accessing its buffer");
	check(sys_getgroups(DSERVER_GROUPS_MAX, output) == 3 && output[0] == 20 && output[2] == 57,
		"getgroups returns the complete server list");
	groups[0] = 88;
	groups[1] = 89;
	group_count = 2;
	check(sys_getgroups(DSERVER_GROUPS_MAX, output) == 2 && output[0] == 88 && output[1] == 89,
		"a subsequent getter observes changed server state without a client setter");
	unsigned before = group_calls;
	check(sys_getgroups(UINT32_MAX, output) == -22 && group_calls == before,
		"negative public capacity returns EINVAL before transport");
	check(sys_getgroups(1, NULL) == -14 && group_calls == before,
		"a nonzero getter with a null buffer returns EFAULT");
	check(sys_setgroups(DSERVER_GROUPS_MAX + 1, output) == -22 && group_calls == before,
		"oversized group list returns EINVAL before transport");
	check(sys_setgroups(UINT32_MAX, output) == -22 && group_calls == before,
		"negative public group count returns EINVAL before transport");
	check(sys_setgroups(1, NULL) == -14 && group_calls == before,
		"a nonzero setter with a null buffer returns EFAULT");
	output[0] = 1234;
	check(sys_getgroups(1, output) == -22 && last_old_space == 1 && output[0] == 1234,
		"small capacity is sent for server validation instead of fetching into a hidden cache");
	check(sys_setgroups(0, NULL) == 0 && last_new_groups != NULL && last_new_count == 0 &&
		last_old_groups == NULL && last_old_space == 0 && group_count == 0,
		"setgroups zero uses a non-null private marker and clears server state");
	check(sys_getgroups(0, NULL) == 0, "empty group state is a valid result");
	check(sys_setgroups(0, (int*)(uintptr_t)1) == 0 && last_new_count == 0 &&
		last_new_groups != (uint32_t*)(uintptr_t)1,
		"an empty setter does not expose or dereference the caller's unused address");
	for (unsigned i = 0; i < DSERVER_GROUPS_MAX; ++i) output[i] = 1000 + i;
	check(sys_setgroups(DSERVER_GROUPS_MAX, output) == 0 && group_count == DSERVER_GROUPS_MAX,
		"the documented maximum group count reaches the server unchanged");
	memset(output, 0, sizeof(output));
	check(sys_getgroups(INT_MAX, output) == DSERVER_GROUPS_MAX && last_old_space == INT_MAX &&
		output[0] == 1000 && output[DSERVER_GROUPS_MAX - 1] == 1000 + DSERVER_GROUPS_MAX - 1,
		"a large valid capacity is not a larger group count or a reason to truncate the list");
	int incoming[] = {70, 80};
	check(sys_setgroups(2, incoming) == 0 && last_new_groups == (uint32_t*)incoming &&
		last_new_count == 2 && group_count == 2, "ordinary setgroups sends the caller's exact list");
	check(sys_getgroups(2, output) == 2 && output[0] == 70 && output[1] == 80,
		"readback comes from the resulting server state");
	check(setenv("__FAKE_SETGID_ROOT", "1", 1) == 0, "spoof-variable fixture is installed");
	before = group_calls;
	check(sys_getgroups(2, output) == 2 && output[0] == 70 && group_calls == before + 1,
		"the former environment override cannot fabricate group zero");
	unsetenv("__FAKE_SETGID_ROOT");
	group_reply_status = -1;
	check(sys_setgroups(0, NULL) == -1 && group_count == 2,
		"a denied clear returns EPERM without aborting or fabricating local state");
	check(sys_initgroups(2, incoming, 501) == -1 && last_new_count == 2,
		"initgroups uses the same server-validated setter and propagates denial");
	group_reply_status = -11;
	check(sys_getgroups(0, NULL) == -35 && sys_setgroups(2, incoming) == -35,
		"getgroups and setgroups both convert Linux EAGAIN to Darwin EAGAIN");
	group_reply_status = -14;
	check(sys_getgroups(2, (int*)(uintptr_t)1) == -14 && last_old_groups == (uint32_t*)(uintptr_t)1,
		"invalid non-null output address is passed to the server and returns EFAULT");
	check(sys_setgroups(2, (int*)(uintptr_t)1) == -14 && last_new_groups == (uint32_t*)(uintptr_t)1,
		"invalid non-null input address returns EFAULT without a local dereference");
	group_reply_status = 0;
	groups[0] = UINT32_MAX;
	group_count = 1;
	check(sys_getgroups(2, output) == 1 && (uint32_t)output[0] == UINT32_MAX,
		"RPC group ID bit patterns are not interpreted as a cache terminator");
	fflush(NULL);
	pid_t child = fork();
	if (child == 0) {
		alarm(5);
		groups[0] = 321;
		groups[1] = 654;
		group_count = 2;
		_exit(sys_getgroups(2, output) == 2 && output[0] == 321 && output[1] == 654 ? 0 : 1);
	}
	expect_child(child, 0, "a fork child queries fresh group state without an inherited client cache lock");
}

static void test_pairs(void)
{
	const struct pair_setter {
		long (*call)(uint32_t, uint32_t);
		uint32_t operation;
	} setters[] = {
		{sys_setreuid, dserver_credential_setreuid},
		{sys_setregid, dserver_credential_setregid},
	};
	const uint32_t operands[][2] = {
		{0, 0}, {501, 502}, {UINT32_MAX, 502}, {501, UINT32_MAX},
		{UINT32_MAX, UINT32_MAX}, {UINT32_MAX - 1, UINT32_MAX - 2},
		{UINT32_C(0x80000000), UINT32_C(0x80000001)},
	};
	for (unsigned i = 0; i < sizeof(setters) / sizeof(setters[0]); ++i) {
		for (unsigned j = 0; j < sizeof(operands) / sizeof(operands[0]); ++j) {
			unsigned before = calls;
			reply_status = 0;
			check(setters[i].call(operands[j][0], operands[j][1]) == 0 && calls == before + 1,
				"one paired syscall sends exactly one credentials RPC, including both KEEP operands");
			check(last_operation == setters[i].operation && last_first == operands[j][0] &&
				last_second == operands[j][1], "both pair operands retain all 32 bits in the correct wire positions");
		}
		const struct { int linux_error, darwin_error; } errors[] = {
			{-1, -1}, {-11, -35}, {-22, -22}, {-38, -78}, {-32, -32},
		};
		for (unsigned j = 0; j < sizeof(errors) / sizeof(errors[0]); ++j) {
			unsigned before = calls;
			reply_status = errors[j].linux_error;
			check(setters[i].call(UINT32_MAX, 61001) == errors[j].darwin_error && calls == before + 1 &&
				last_operation == setters[i].operation && last_first == UINT32_MAX && last_second == 61001,
				"denial, retry, invalid, unavailable and transport errors use the actual Darwin errno converter");
			check(legacy_calls == 0, "a failed paired setter never retries through legacy or separate scalar RPCs");
		}
		reply_status = 0;
		check(sys_getuid() == ids[0] && sys_geteuid() == ids[1] &&
			sys_getgid() == ids[3] && sys_getegid() == ids[4],
			"a paired setter does not synthesize a local credential cache");
	}
	check(group_calls == 0 && taint_calls == 0 && legacy_calls == 0,
		"paired setters neither emulate groups/taint locally nor use the collapsed-ID interface");
}

int main(int argc, char** argv)
{
	if (argc == 2 && strcmp(argv[1], "pairs") == 0) {
		test_pairs();
		printf("CREDENTIAL_PAIRS_CLIENT_RESULT checks=%u failures=%u\n", checks, failures);
		return failures ? 1 : 0;
	}
	if (argc == 2 && strcmp(argv[1], "groups") == 0) {
		test_groups();
		printf("GROUPS_CLIENT_RESULT checks=%u failures=%u\n", checks, failures);
		return failures ? 1 : 0;
	}
	if (argc > 2 || (argc == 2 && strcmp(argv[1], "credentials") != 0)) return 2;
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

	ids[0] = ids[1] = ids[2] = 501;
	ids[3] = ids[4] = ids[5] = 20;
	taint_reply = 0;
	before = calls;
	check(sys_issetugid() == 0, "issetugid returns a known clean server snapshot");
	taint_reply = 1;
	check(sys_issetugid() == 1, "equal IDs do not hide the server's stored sticky taint");
	check(taint_calls == 2 && calls == before && legacy_calls == 0,
		"each issetugid reads one taint reply without comparing or caching IDs");
	fflush(NULL);
	child = fork();
	if (child == 0) {
		/* A different server-selected task is a transport fixture, not an exec-reset policy. */
		taint_reply = 0;
		_exit(sys_issetugid() == 0 && taint_calls == 3 ? 0 : 1);
	}
	expect_child(child, 0, "a forked client reads its own reply rather than an inherited taint cache");
	check(sys_issetugid() == 1 && taint_calls == 3,
		"the parent continues to read its own server-selected taint");
	const struct { int code; uint32_t value; } failed_taint[] = {
		{-32, 0}, /* Broken transport. */
		{-38, 0}, /* Query unavailable on the peer. */
		{-3, 0},  /* The selected server process no longer exists. */
		{0, 2}, {0, UINT32_MAX}, /* A successful reply must still be a valid 0/1. */
	};
	for (unsigned i = 0; i < sizeof(failed_taint) / sizeof(failed_taint[0]); ++i) {
		fflush(NULL);
		child = fork();
		if (child == 0) {
			reply_status = failed_taint[i].code;
			taint_reply = failed_taint[i].value;
			(void)sys_issetugid();
			_exit(1);
		}
		expect_child(child, 86, "an unavailable or malformed taint query uses the fatal getter path");
	}
	printf("CREDENTIAL_CLIENT_RESULT checks=%u failures=%u\n", checks, failures);
	return failures ? 1 : 0;
}
