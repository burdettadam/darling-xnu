#!/bin/sh
set -eu
if [ "$(uname -s):$(uname -m)" != Linux:x86_64 ]; then
    echo 'BLOCKED: shared pathname controls require Linux x86_64' >&2
    exit 2
fi
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
emulation="$here/../../src/libsystem_kernel/emulation"
server=${1:?matching darlingserver source directory is required}
compiler=${2:-cc}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-shared-path.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/include/darling" "$work/darwin-errno/sys" "$work/generated/darlingserver"
ln -s "$emulation/include" "$work/include/darling/emulation"
ln -s "$here/../../../bsd/sys/errno.h" "$work/darwin-errno/sys/errno.h"
python3 "$server/scripts/generate-rpc-wrappers.py" \
    "$work/generated/darlingserver/rpc.h" "$work/rpc-internal.h" \
    "$work/rpc.c" darlingserver/rpc.h
# Only new public constants missing from Linux's fcntl.h are imported.
awk '$1 == "#define" && ($2 == "O_DP_AUTHENTICATE" || $2 == "AUTH_OPEN_NOAUTHFD") { print }' \
    "$here/../../../bsd/sys/fcntl.h" > "$work/darwin-open-extra.h"
set -- -D_GNU_SOURCE -std=gnu11 -Wall -Wextra -g -O1 -include "$work/darwin-open-extra.h" \
    -I"$work/include" -I"$here/../ownership-inputs/include" \
    -isystem "$work/generated" -isystem "$server/include"
if [ "${SHARED_PATH_SANITIZE:-0}" = 1 ]; then
    set -- "$@" -fsanitize=address,undefined -fno-omit-frame-pointer
fi
"$compiler" "$@" -isystem "$work/darwin-errno" -D__DARWIN_UNIX03=1 -D__DARWIN_C_LEVEL=200809L \
    -Wno-override-init -Wno-sign-compare \
    -c "$emulation/src/conversion/errno.c" -o "$work/errno.o"
for source in unistd/faccessat unistd/access unistd/fchmodat fcntl/openat; do
    object=$(basename "$source")
    "$compiler" "$@" -Werror -U_GNU_SOURCE -D_DEFAULT_SOURCE -isystem "$work/darwin-errno" \
        -c "$emulation/src/xnu_syscall/bsd/impl/$source.c" -o "$work/$object.o"
done
"$compiler" "$@" -Werror -U_GNU_SOURCE -D_DEFAULT_SOURCE -isystem "$work/darwin-errno" \
    -c "$emulation/src/xnu_syscall/bsd/helper/misc/file_metadata.c" -o "$work/file-metadata.o"
"$compiler" "$@" -Werror -c "$emulation/src/conversion/fcntl/open.c" -o "$work/flags.o"
"$compiler" "$@" -Werror -c "$emulation/src/xnu_syscall/bsd/helper/misc/common_at.c" -o "$work/common-at.o"
"$compiler" "$@" -Wno-unused-parameter -Wno-sign-compare -Wno-cpp \
    -c "$here/../getattrlist-basic-metadata/resolver.c" -o "$work/resolver.o"
python3 -I "$here/mount-source.py" "$emulation" "$work/mount-source.c"
"$compiler" "$@" -Werror -isystem "$work/darwin-errno" \
    -c "$work/mount-source.c" -o "$work/mount-source.o"
"$compiler" "$@" -Werror -U_GNU_SOURCE -D_DEFAULT_SOURCE \
    -c "$here/mount-controls.c" -o "$work/mount-controls.o"
"$compiler" "$@" -Werror "$here/host.c" "$work"/*.o -o "$work/test"
"$work/test"
