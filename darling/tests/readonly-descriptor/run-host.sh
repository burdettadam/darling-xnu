#!/bin/sh
set -eu
if [ "$(uname -s):$(uname -m)" != Linux:x86_64 ]; then
    echo 'BLOCKED: descriptor identity controls require Linux x86_64' >&2
    exit 2
fi
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
emulation="$here/../../src/libsystem_kernel/emulation"
server=${1:?matching darlingserver source directory is required}
compiler=${2:-cc}
profile=${3:-all}
case "$profile" in all|owned-pipe|guest-read|directories|enumeration|exec-prepare) ;; *) echo 'unknown descriptor test profile' >&2; exit 2 ;; esac
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-readonly-adapter.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/include/darling" "$work/generated/darlingserver"
ln -s "$emulation/include" "$work/include/darling/emulation"
python3 "$server/scripts/generate-rpc-wrappers.py" \
    "$work/generated/darlingserver/rpc.h" "$work/rpc-internal.h" \
    "$work/rpc.c" darlingserver/rpc.h
set -- -D_GNU_SOURCE -std=gnu11 -Wall -Wextra -Werror -O1 -g \
    -I"$work/include" -isystem "$work/generated" -isystem "$server/include"
if [ "${READONLY_ADAPTER_SANITIZE:-0}" = 1 ]; then
    set -- "$@" -fsanitize=address,undefined -fno-omit-frame-pointer
fi
if [ "$profile" = exec-prepare ]; then
    "$compiler" "$@" -ffunction-sections -fdata-sections \
        "$emulation/src/xnu_syscall/bsd/helper/misc/readonly_descriptor.c" \
        "$here/exec-prepare.c" -Wl,--gc-sections -o "$work/test"
    "$work/test"
    exit
fi
# Path-query and exec-preparation entry points have separate controls. Keep
# only entry points reached by this descriptor fixture, as for exec-prepare.
"$compiler" "$@" -ffunction-sections -fdata-sections \
    "$emulation/src/common/user_memory.c" \
    "$emulation/src/xnu_syscall/bsd/helper/misc/readonly_descriptor.c" \
    "$emulation/src/xnu_syscall/bsd/helper/misc/readonly_guest_open.c" \
    "$here/host.c" -Wl,--gc-sections -o "$work/test"
if [ "$profile" = owned-pipe ]; then
    "$work/test" --owned-pipe
elif [ "$profile" = guest-read ]; then
    "$work/test" --guest-read
elif [ "$profile" = directories ]; then
    "$work/test" --directories
elif [ "$profile" = enumeration ]; then
    "$work/test" --enumeration
else
    "$work/test"
fi
