#!/bin/sh
set -eu
if [ "$(uname -s):$(uname -m)" != Linux:x86_64 ]; then
    echo 'BLOCKED: signal mask controls require Linux x86_64' >&2
    exit 2
fi
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
emulation="$here/../../src/libsystem_kernel/emulation"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
mkdir -p "$tmp/include/darling"
ln -s "$emulation/include" "$tmp/include/darling/emulation"
"${1:-cc}" -std=gnu11 -Wall -Wextra -Werror -O2 -I"$tmp/include" "$here/host.c" -o "$tmp/signal-mask"
"$tmp/signal-mask"
