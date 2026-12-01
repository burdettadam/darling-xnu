#!/bin/sh
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
compiler=${1:-cc}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-vchroot-paths.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/include/darling" "$work/fixture"
ln -s "$here/../../src/libsystem_kernel/emulation/include" "$work/include/darling/emulation"
set -- -g -O1 -Wall -I"$work/include"
if [ "${VCHROOT_TEST_SANITIZE:-0}" = 1 ]; then
    set -- "$@" -fsanitize=address,undefined -fno-omit-frame-pointer
fi
"$compiler" "$@" "$here/../vchroot-fastpath-equiv.c" -o "$work/test"
"$work/test" "$work/fixture"
