#!/bin/sh
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
emulation="$here/../../src/libsystem_kernel/emulation"
server=${1:?matching darlingserver source directory is required}
compiler=${2:-cc}
test_case=${3:-credentials}
if [ "$test_case" = pairs ]; then
    python3 "$here/check-pair-route.py"
fi
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-credential-client.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/include/darling" "$work/generated/darlingserver" "$work/darwin-errno/sys" "$work/darwin-limits/sys"
ln -s "$emulation/include" "$work/include/darling/emulation"
ln -s "$here/../../../bsd/sys/errno.h" "$work/darwin-errno/sys/errno.h"
ln -s "$here/../../../bsd/sys/syslimits.h" "$work/darwin-limits/sys/syslimits.h"
python3 "$server/scripts/generate-rpc-wrappers.py" \
    "$work/generated/darlingserver/rpc.h" "$work/rpc-internal.h" \
    "$work/rpc.c" darlingserver/rpc.h

set -- -std=c11 -Wall -Wextra -Werror -g \
    -I"$work/include" -isystem "$work/generated" -isystem "$server/include" -isystem "$work/darwin-limits"
if [ "${CREDENTIAL_CLIENT_SANITIZE:-0}" = 1 ]; then
    set -- "$@" -fsanitize=address,undefined -fno-omit-frame-pointer
fi
# Keep strict diagnostics for the adapters and test. The unchanged errno table
# has duplicate alias initializers and a signed comparison on native compilers.
# Use this checkout's public Darwin errno constants, not the Linux host values.
"$compiler" "$@" -isystem "$work/darwin-errno" -D__DARWIN_UNIX03=1 -D__DARWIN_C_LEVEL=200809L \
    -Wno-override-init -Wno-sign-compare \
    -c "$emulation/src/conversion/errno.c" -o "$work/errno.o"
# The existing initgroups adapter ignores gmuid; compile it unchanged with only
# that warning suppressed so the regression can exercise its setgroups path.
"$compiler" "$@" -Wno-unused-parameter \
    -c "$emulation/src/xnu_syscall/bsd/impl/unistd/initgroups.c" -o "$work/initgroups.o"
for source in getuid geteuid getgid getegid setuid seteuid setgid setegid setreuid setregid settid issetugid getgroups setgroups; do
    set -- "$@" "$emulation/src/xnu_syscall/bsd/impl/unistd/$source.c"
done
"$compiler" "$@" "$work/errno.o" "$work/initgroups.o" "$here/client.c" -o "$work/test"
"$work/test" "$test_case"
