#ifndef LINUX_READLINKAT_H
#define LINUX_READLINKAT_H

long sys_readlinkat(int fd, const char* path, char* buf, __SIZE_TYPE__ count);


#endif // LINUX_READLINKAT_H
