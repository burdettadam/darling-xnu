#!/bin/sh
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
include="$here/../../src/libsystem_kernel/emulation/include/xnu_syscall/bsd/helper/bpf"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
"${1:-cc}" -std=c11 -Wall -Wextra -Werror -O2 -I"$include" "$here/host.c" -o "$tmp/fork-registry"
"$tmp/fork-registry"
