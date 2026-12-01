#include <darling/emulation/xnu_syscall/bsd/impl/unistd/issetugid.h>

#include <stdint.h>
#include <darling/emulation/common/simple.h>
#include <darlingserver/rpc.h>

long sys_issetugid(void)
{
	uint32_t tainted = UINT32_MAX;
	// Equal IDs do not erase an earlier change. Read the server's sticky state
	// on every call; exec reset remains subject to authoritative server policy.
	if (dserver_rpc_credential_taint(&tainted) != 0 || tainted > 1) {
		// This API has no error return. Use the existing getter failure path,
		// rather than inventing a clean state when the query is unavailable.
		__simple_abort();
	}
	return tainted;
}
