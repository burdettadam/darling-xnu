/* Reuse the real resolver's existing native-test mode and name comparison. */
#undef _GNU_SOURCE
#define TEST 1
#include "../../src/libsystem_kernel/emulation/src/linux_premigration/name_equivalence.c"
#define main ownership_unused_resolver_main
#include "../../src/libsystem_kernel/emulation/src/linux_premigration/vchroot_userspace.c"
#undef main
