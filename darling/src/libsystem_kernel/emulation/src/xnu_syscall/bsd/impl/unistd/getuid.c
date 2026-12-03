#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getuid.h>

#include <stddef.h>

#include <darling/emulation/common/simple.h>
#include <darling/emulation/conversion/errno.h>

#include <darlingserver/rpc.h>
#include <darlingserver/rpc-supplement.h>

static void get_uidgid(int32_t* uid, int32_t* gid, int effective)
{
	uint32_t real_uid, effective_uid, real_gid, effective_gid;

	// The server owns process credentials. Read one snapshot rather than keeping
	// a client cache that can become stale or inherit a held lock across fork.
	if (dserver_rpc_credentials(dserver_credential_get, 0, 0,
		&real_uid, &effective_uid, NULL, &real_gid, &effective_gid, NULL) < 0) {
		// These getters have no documented error return. Preserve the existing
		// fatal transport-error behavior instead of inventing a guest identity.
		__simple_abort();
	}
	if (uid) {
		*uid = (int32_t)(effective ? effective_uid : real_uid);
	}
	if (gid) {
		*gid = (int32_t)(effective ? effective_gid : real_gid);
	}
}

void __getuidgid(int32_t* uid, int32_t* gid)
{
	get_uidgid(uid, gid, 1);
}

void __getrealuidgid(int32_t* uid, int32_t* gid)
{
	get_uidgid(uid, gid, 0);
}

long __set_credential(uint32_t operation, uint32_t id)
{
	return __set_credential_pair(operation, id, 0);
}

long __set_credential_pair(uint32_t operation, uint32_t real, uint32_t effective)
{
	// The server validates both operands against one pre-call credential tuple.
	// Keep the pair in one RPC; two scalar setters cannot provide that contract.
	int result = dserver_rpc_credentials(operation, real, effective,
		NULL, NULL, NULL, NULL, NULL, NULL);
	return result < 0 ? errno_linux_to_bsd(result) : result;
}

long sys_getuid(void)
{
	int32_t uid;
	__getrealuidgid(&uid, NULL);
	// uid_t/gid_t are unsigned: return the value zero-extended, so that
	// ids such as -2 (nobody) are not taken for -errno.
	return (uint32_t) uid;
}
