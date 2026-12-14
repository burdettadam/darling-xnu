#!/bin/sh
set -eu
if [ "$(uname -s):$(uname -m)" != Linux:x86_64 ]; then
    echo 'Terminal settings controls require Linux x86_64' >&2
    exit 2
fi
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
emulation="$here/../../src/libsystem_kernel/emulation"
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-tty-settings.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/darling" "$work/sys"
ln -s "$emulation/include" "$work/darling/emulation"
for header in appleapiopts ttychars ttydefaults ttydev ioctl_compat; do
    ln -s "$here/../../../bsd/sys/$header.h" "$work/sys/$header.h"
done
set -- -std=gnu11 -Wall -Wextra -Werror -Wno-unused-parameter -Wno-attributes -Ulinux -O1 -g
if [ "${TTY_SETTINGS_SANITIZE:-0}" = 1 ]; then
    set -- "$@" -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -fno-pie -no-pie
fi
"${CC:-cc}" "$@" -I"$work" "$emulation/src/xnu_syscall/bsd/helper/ioctl/termios.c" \
    "$here/host.c" -o "$work/test"
"$work/test"
"${CC:-cc}" "$@" -I"$work" "$emulation/src/xnu_syscall/bsd/helper/ioctl/termios.c" \
    "$here/flow.c" -o "$work/flow" -lutil
"$work/flow"
"${CC:-cc}" "$@" -I"$work" "$emulation/src/xnu_syscall/bsd/helper/ioctl/filio.c" \
    "$here/device-type.c" -o "$work/device-type" -lutil
"$work/device-type"
