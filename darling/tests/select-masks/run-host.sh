#!/bin/sh
set -eu
if [ "$(uname -s):$(uname -m)" != Linux:x86_64 ]; then
    echo 'Select mask controls require Linux x86_64' >&2
    exit 2
fi
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
emulation="$here/../../src/libsystem_kernel/emulation"
compiler=${CC:-cc}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-select-masks.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/include/darling" "$work/include/sys" "$work/include/libsimple"
ln -s "$emulation/include" "$work/include/darling/emulation"
echo 'typedef unsigned int sigset_t;' >"$work/include/sys/signal.h"
cat >"$work/include/libsimple/lock.h" <<'EOF'
typedef int libsimple_lock_t;
#define LIBSIMPLE_LOCK_INITIALIZER 0
void libsimple_lock_lock(libsimple_lock_t*);
void libsimple_lock_unlock(libsimple_lock_t*);
EOF
set -- -std=gnu11 -Wall -Wextra -Werror -Wno-unused-parameter -Wno-attributes -Ulinux -O1 -g
if [ "${SELECT_MASKS_SANITIZE:-0}" = 1 ]; then
    set -- "$@" -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -fno-pie
fi
for unit in common/user_memory linux_premigration/misc/ioctl xnu_syscall/bsd/impl/select/select xnu_syscall/bsd/impl/select/pselect; do
    "$compiler" "$@" -I"$work/include" -c "$emulation/src/$unit.c" -o "$work/${unit##*/}.o"
done
"$compiler" "$@" -no-pie "$here/host.c" "$work"/*.o -o "$work/test"
"$work/test"
