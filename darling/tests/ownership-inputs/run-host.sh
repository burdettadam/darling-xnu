#!/bin/sh
set -eu
if [ "$(uname -s):$(uname -m)" != Linux:x86_64 ]; then
    echo 'FAIL: ownership input fixture requires a Linux x86_64 host' >&2
    exit 2
fi
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
emulation="$here/../../src/libsystem_kernel/emulation"
server=${1:?matching darlingserver source directory is required}
compiler=${2:-cc}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-ownership-inputs.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/include/darling" "$work/darwin-errno/sys" "$work/fixture" "$work/generated/darlingserver"
ln -s "$emulation/include" "$work/include/darling/emulation"
ln -s "$here/../../../bsd/sys/errno.h" "$work/darwin-errno/sys/errno.h"
python3 "$server/scripts/generate-rpc-wrappers.py" \
    "$work/generated/darlingserver/rpc.h" "$work/rpc-internal.h" \
    "$work/rpc.c" darlingserver/rpc.h
set -- -D_GNU_SOURCE -std=gnu11 -Wall -Wextra -g -O1 \
    -I"$work/include" -I"$here/include" -isystem "$work/generated" -isystem "$server/include"
if [ "${OWNERSHIP_INPUTS_SANITIZE:-0}" = 1 ]; then
    set -- "$@" -fsanitize=address,undefined -fno-omit-frame-pointer
fi
# Each Darwin-returning adapter and the actual errno table use Darwin errors.
# Native fixture setup and the existing resolver TEST mode use Linux errors.
"$compiler" "$@" -isystem "$work/darwin-errno" -D__DARWIN_UNIX03=1 -D__DARWIN_C_LEVEL=200809L \
    -Wno-override-init -Wno-sign-compare \
    -c "$emulation/src/conversion/errno.c" -o "$work/errno.o"
for source in fchown fchownat chown lchown; do
    "$compiler" "$@" -isystem "$work/darwin-errno" -Wno-unused-parameter \
        -c "$emulation/src/xnu_syscall/bsd/impl/unistd/$source.c" -o "$work/$source.o"
done
for source in fstat fstatat; do
    "$compiler" "$@" -isystem "$work/darwin-errno" \
        -c "$emulation/src/xnu_syscall/bsd/impl/stat/$source.c" -o "$work/$source.o"
done
"$compiler" "$@" -Werror -isystem "$work/darwin-errno" \
    -c "$emulation/src/xnu_syscall/bsd/helper/misc/ownership.c" -o "$work/ownership.o"
"$compiler" "$@" -c "$emulation/src/xnu_syscall/bsd/helper/misc/common_at.c" -o "$work/common_at.o"
# Keep the resolver's preexisting test-mode warnings separate from strict
# fixture diagnostics; no production resolver code is replaced by a mock.
"$compiler" "$@" -Wno-unused-parameter -Wno-sign-compare -Wno-cpp \
    -c "$here/resolver.c" -o "$work/resolver.o"
"$compiler" "$@" -Werror "$here/inputs.c" "$work"/*.o -o "$work/test"
"$work/test" "$work/fixture"
