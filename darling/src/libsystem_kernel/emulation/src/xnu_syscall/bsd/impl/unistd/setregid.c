#include <darling/emulation/xnu_syscall/bsd/impl/unistd/setregid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getuid.h>
#include <darlingserver/rpc-supplement.h>

long sys_setregid(uint32_t real, uint32_t effective)
{
	return __set_credential_pair(dserver_credential_setregid, real, effective);
}
