#!/bin/sh
set -eu
if [ "$(uname -s):$(uname -m)" != Linux:x86_64 ]; then
    echo 'BLOCKED: counted memory controls require Linux x86_64' >&2
    exit 2
fi
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
emulation="$here/../../src/libsystem_kernel/emulation"
compiler=${1:-cc}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-user-memory.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/include/darling"
ln -s "$emulation/include" "$work/include/darling/emulation"
set -- -D_GNU_SOURCE -std=gnu11 -Wall -Wextra -Werror -O1 -g -I"$work/include"
if [ "${USER_MEMORY_SANITIZE:-0}" = 1 ]; then
    set -- "$@" -fsanitize=address,undefined -fno-omit-frame-pointer
fi
"$compiler" "$@" "$emulation/src/common/user_memory.c" "$here/host.c" -o "$work/test"
"$work/test"
