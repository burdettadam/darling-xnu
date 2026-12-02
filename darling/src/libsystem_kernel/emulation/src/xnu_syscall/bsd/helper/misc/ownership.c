#include <darling/emulation/xnu_syscall/bsd/helper/misc/ownership.h>

#include <stddef.h>
#include <sys/errno.h>

#include <darling/emulation/conversion/errno.h>
#include <darlingserver/rpc.h>
#include <darlingserver/rpc-supplement.h>

int ownership_check_owner_request(uint32_t owner)
{
	if (owner == UINT32_MAX)
		return 0;

	uint32_t effective_uid;
	int result = dserver_rpc_credentials(dserver_credential_get, 0, 0,
		NULL, &effective_uid, NULL, NULL, NULL, NULL);
	if (result != 0)
		return result < 0 ? errno_linux_to_bsd(result) : -EIO;

	/* Apple's public chown(2) contract reserves owner changes for root.
	 * A non-root caller requesting a different UID cannot succeed: it would
	 * either give away its own object or operate without owner permission.
	 * This rejects a request without trusting caller-dependent stat IDs.
	 * It neither supplies the missing object authority nor authorizes the
	 * remaining requests. See darling/tests/ownership-inputs/README.md. */
	if (effective_uid != 0 && owner != effective_uid)
		return -EPERM;
	return 0;
}
