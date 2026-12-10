#ifndef LINUX_GETDIRENTRIES_H
#define LINUX_GETDIRENTRIES_H

#include <stddef.h>
#include <stdint.h>

long sys_getdirentries(int fd, char* buf, unsigned int len, long* basep);
long sys_getdirentries64(int fd, char* buf, size_t len, int64_t* basep);

#endif // LINUX_GETDIRENTRIES_H
