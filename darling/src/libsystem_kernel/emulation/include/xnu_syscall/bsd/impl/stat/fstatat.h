#ifndef LINUX_FSTATAT_H
#define LINUX_FSTATAT_H

#include <stdbool.h>
struct stat;
#include <darling/emulation/conversion/stat/types.h>

long sys_fstatat(int fd, const char* path, struct stat* stat, int flag);
/* Preserve the terminal classification of the same lookup for ownership checks. */
long darling_fstatat64_classified(int fd, const char* path, darling_stat64_t* stat, int flag,
	bool* managed_terminal);
long sys_fstatat64(int fd, const char* path, darling_stat64_t* stat, int flag);

#endif // LINUX_FSTATAT_H
