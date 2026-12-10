/* Pinned syscall declarations: syscalls.master 58 uses int; 473 uses size_t. */
#include <stddef.h>
#include "../../src/libsystem_kernel/emulation/include/xnu_syscall/bsd/impl/unistd/readlink.h"
#include "../../src/libsystem_kernel/emulation/include/xnu_syscall/bsd/impl/unistd/readlinkat.h"

_Static_assert(__builtin_types_compatible_p(__typeof__(&sys_readlink),
    long (*)(const char*, char*, int)), "legacy readlink retains its raw int ABI");
_Static_assert(__builtin_types_compatible_p(__typeof__(&sys_readlinkat),
    long (*)(int, const char*, char*, size_t)), "readlinkat preserves the public/raw size_t count");
