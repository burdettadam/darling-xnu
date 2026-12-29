#!/bin/sh
set -eu
if [ "$(uname -s):$(uname -m)" != Linux:x86_64 ]; then
    echo 'FAIL: getattrlist metadata fixture requires a Linux x86_64 host' >&2
    exit 2
fi
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
emulation="$here/../../src/libsystem_kernel/emulation"
compiler=${1:-cc}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-getattrlist-metadata.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/include/darling" "$work/darwin-errno/sys"
ln -s "$emulation/include" "$work/include/darling/emulation"
ln -s "$here/../../../bsd/sys/errno.h" "$work/darwin-errno/sys/errno.h"
# common_at.h also needs Darwin ENOTCAPABLE in Linux-host translation units.
set -- -DENOTCAPABLE=107 -D_GNU_SOURCE -std=gnu11 -Wall -Wextra -g -O1 \
    -I"$work/include" -I"$here/../ownership-inputs/include"
if [ "${GETATTRLIST_METADATA_SANITIZE:-0}" = 1 ]; then
    set -- "$@" -fsanitize=address,undefined -fno-omit-frame-pointer
fi
"$compiler" "$@" -isystem "$work/darwin-errno" -D__DARWIN_UNIX03=1 -D__DARWIN_C_LEVEL=200809L \
    -Wno-override-init -Wno-sign-compare \
    -c "$emulation/src/conversion/errno.c" -o "$work/errno.o"
# The upstream packer reads resource forks through the real native/AppleDouble store.
for source in xattr_store appledouble; do
    "$compiler" "$@" -U_GNU_SOURCE -D_DEFAULT_SOURCE -isystem "$work/darwin-errno" \
        -D__DARWIN_UNIX03=1 -D__DARWIN_C_LEVEL=200809L \
        -Wno-unused-parameter -Wno-sign-compare \
        -c "$emulation/src/xnu_syscall/bsd/helper/xattr/$source.c" -o "$work/$source.o"
done
# This pure projection has no platform dependencies; compile its production body.
awk '/^unsigned long long guest_mount_fsid\(/ { active=1 } active { print } active && /^}/ { exit }' \
    "$emulation/src/xnu_syscall/bsd/helper/stat/guest_mount.c" > "$work/mount-fsid.c"
"$compiler" "$@" -include string.h -c "$emulation/src/xnu_syscall/bsd/helper/stat/id_paths.c" -o "$work/id_paths.o"
"$compiler" "$@" -c "$work/mount-fsid.c" -o "$work/mount-fsid.o"
"$compiler" "$@" -c "$emulation/src/xnu_syscall/bsd/helper/misc/common_at.c" -o "$work/common_at.o"
"$compiler" "$@" -Wno-unused-parameter -Wno-sign-compare -Wno-cpp \
    -c "$here/resolver.c" -o "$work/resolver.o"
"$compiler" "$@" -Werror -DGETATTRLIST_HOST -Dmain=getattrlist_fixture_main \
    -c "$here/../getattrlist-basic-metadata.c" -o "$work/fixture.o"
run_attributes() {
    # Avoid glibc's GNU statx headers: the production code declares its Linux ABI.
    for source in getattrlist getattrlistat fgetattrlist; do
        "$compiler" "$@" -U_GNU_SOURCE -D_DEFAULT_SOURCE -isystem "$work/darwin-errno" \
            -Wno-unused-parameter -Wno-sign-compare \
            -Dvchroot_resolve=observed_resolve \
            -c "$emulation/src/xnu_syscall/bsd/impl/xattr/$source.c" -o "$work/$source.o"
    done
    "$compiler" "$@" -Werror "$here/host.c" "$work"/*.o -o "$work/test"
    "$work/test"
}
run_attributes "$@"
run_attributes "$@" -DDARLING_TEST_PUBLIC_DIRECTORY=1
mkdir "$work/include/darlingserver"
printf '%s\n' 'int dserver_rpc_legacy_held_owner(int, uint32_t*, uint32_t*, uint32_t*, uint32_t*);' \
    > "$work/include/darlingserver/rpc.h"
run_attributes "$@" -DDARLING_HELD_PATH_METADATA=1
