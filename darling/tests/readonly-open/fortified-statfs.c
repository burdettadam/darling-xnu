/* Compile the actual wrappers with a function-like checked string interface,
 * as exposed by the SDK. The call must remain checked after its declaration. */
#include <string.h>

#undef strcpy
#define strcpy(destination, source) \
    __builtin___strcpy_chk((destination), (source), __builtin_object_size((destination), 1))

#if defined(FIXTURE_DESCRIPTOR_STATFS)
#include "../../src/libsystem_kernel/emulation/src/xnu_syscall/bsd/impl/stat/fstatfs.c"
#else
#include "../../src/libsystem_kernel/emulation/src/xnu_syscall/bsd/impl/stat/statfs.c"
#endif

#ifndef strcpy
#error "the statfs wrapper must preserve the checked string interface"
#endif
