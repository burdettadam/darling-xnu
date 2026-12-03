/* Use the production resolver's existing native-test mode. */
#undef _GNU_SOURCE
#define TEST 1
#include "../../src/libsystem_kernel/emulation/src/linux_premigration/name_equivalence.c"
#define main getattrlist_unused_resolver_main
#include "../../src/libsystem_kernel/emulation/src/linux_premigration/vchroot_userspace.c"
#undef main

void getattrlist_force_walk(int force) { vch_fast_off = force; }
