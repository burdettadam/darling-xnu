#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getgroups.h>

#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/syslimits.h>

#include <darling/emulation/common/linux_abi.h>
#include <darling/emulation/common/user_memory.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darlingserver/rpc.h>
#include <darlingserver/rpc-supplement.h>

_Static_assert(sizeof(unsigned int) == sizeof(uint32_t), "group IDs must match the RPC width");
_Static_assert(NGROUPS_MAX == DSERVER_GROUPS_MAX, "server group limit must match the Darwin SDK");

long __getgroups(unsigned int size, unsigned int* gidset)
{
	// The public capacity is signed. A zero capacity is a count query and
	// must not inspect the supplied buffer, even if its address is invalid.
	if (size > INT_MAX) return -EINVAL;
	if (size != 0 && gidset == NULL) return -EFAULT;
	uint64_t count = 0;
#ifdef LINUX_ABI_GUEST_BIG_ENDIAN
	// Keep each result authoritative on the Server; only this call's wire
	// bytes are temporary. No process-local group cache is reintroduced.
	uint32_t wire[NGROUPS_MAX];
	_Static_assert(sizeof(wire) <= 256, "bounded group wire storage");
	int result = dserver_rpc_groups(NULL, 0, size ? wire : NULL,
		size < NGROUPS_MAX ? size : NGROUPS_MAX, &count);
	if (result < 0) return errno_linux_to_bsd(result);
	if (count > NGROUPS_MAX || (size && count > size)) return -EPROTO;
	if (size) {
		linux_le32_array(wire, count);
		if (!darling_copyout_complete(gidset, wire, count * sizeof(*wire))) return -EFAULT;
	}
	return (long)count;
#else
	int result = dserver_rpc_groups(NULL, 0, gidset, size, &count);
	return result < 0 ? errno_linux_to_bsd(result) : (long)count;
#endif
}

long __setgroups(unsigned int size, const unsigned int* gidset)
{
	if (size > NGROUPS_MAX) return -EINVAL;
	if (size != 0 && gidset == NULL) return -EFAULT;
	// The pointer distinguishes SET from GET in the existing wire layout.
	// No bytes are read for an empty list, but SET must still reach the
	// server's permission check and clear its state rather than query it.
	const uint32_t empty = 0;
#ifdef LINUX_ABI_GUEST_BIG_ENDIAN
	uint32_t wire[NGROUPS_MAX];
	if (size) {
		if (!darling_copyin_complete(wire, gidset, size * sizeof(*wire))) return -EFAULT;
		linux_le32_array(wire, size);
		gidset = wire;
	}
#endif
	if (size == 0) gidset = &empty;
	int result = dserver_rpc_groups(gidset, size, NULL, 0, NULL);
	return result < 0 ? errno_linux_to_bsd(result) : result;
}

long sys_getgroups(unsigned int size, int* gidset)
{
	return __getgroups(size, (unsigned int*)gidset);
}
