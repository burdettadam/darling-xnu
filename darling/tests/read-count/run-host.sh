#!/bin/sh
set -eu
if [ "$(uname -s):$(uname -m)" != Linux:x86_64 ]; then
    echo 'BLOCKED: read-count dispatch controls require Linux x86_64' >&2
    exit 2
fi
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
emulation="$here/../../src/libsystem_kernel/emulation"
compiler=${1:-cc}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-read-count.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/include/darling"
ln -s "$emulation/include" "$work/include/darling/emulation"
set -- -std=gnu11 -Wall -Wextra -Werror -O1 -g -I"$work/include"
# The unchanged generic dispatcher compares its signed syscall number with
# the table's sizeof-derived bound. Keep that preexisting warning local.
"$compiler" "$@" -Wno-sign-compare -c \
    "$emulation/src/xnu_syscall/bsd/impl/misc/syscall.c" -o "$work/dispatch.o"
"$compiler" "$@" \
    "$emulation/src/xnu_syscall/bsd/impl/unistd/read.c" \
    "$emulation/src/xnu_syscall/bsd/impl/unistd/pread.c" \
    "$here/host.c" "$work/dispatch.o" -o "$work/test"
"$work/test"
