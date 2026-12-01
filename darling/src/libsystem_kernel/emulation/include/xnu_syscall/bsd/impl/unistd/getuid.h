#ifndef LINUX_GETUID_H
#define LINUX_GETUID_H

#include <stdint.h>

long sys_getuid(void);

void __getuidgid(int32_t* uid, int32_t* gid);
void __getrealuidgid(int32_t* uid, int32_t* gid);
long __set_credential(uint32_t operation, uint32_t id);
long __setuidgid(int32_t uid, int32_t gid);

#endif // LINUX_GETUID_H
