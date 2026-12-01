#include <darling/emulation/xnu_syscall/bsd/impl/unistd/setegid.h>

#include <stddef.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getuid.h>

#include <darlingserver/rpc.h>
#include <darlingserver/rpc-supplement.h>

long sys_setegid(int egid)
{
	return __set_credential(dserver_credential_setegid, (uint32_t)egid);
}
