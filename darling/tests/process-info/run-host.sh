#!/bin/sh
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
server=${1:?matching darlingserver source directory is required}
sources=${2:-"$here/../../src/libsystem_kernel/emulation/src/xnu_syscall/bsd"}
compiler=${3:-${CC:-cc}}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-process-adapters.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
if [ -f "$sources/proc_info.c" ]; then
    proc_info="$sources/proc_info.c"
    sysctl_proc="$sources/sysctl_proc.c"
else
    proc_info="$sources/impl/misc/proc_info.c"
    sysctl_proc="$sources/helper/misc/sysctl_proc.c"
fi
extract() {
    file=$1
    shift
    for name in "$@"; do
        awk -v name="$name" '
            !active && /^[^[:space:]#]/ && index($0, " " name "(") && $0 !~ /;$/ { active = 1 }
            active { print }
            active && /^};?$/ { active = 0; found = 1 }
            END { exit found ? 0 : 1 }
        ' "$file"
    done
}
if grep -q '^long proc_read_self_stat(' "$sysctl_proc"; then
    extract "$sysctl_proc" proc_read_self_stat > "$work/short.inc"
    echo '#define PROCESS_INFO_SELF 2' >> "$work/short.inc"
elif grep -q '^static long read_self_stat(' "$proc_info"; then
    extract "$proc_info" read_self_stat > "$work/short.inc"
    echo '#define PROCESS_INFO_SELF 1' >> "$work/short.inc"
else
    : > "$work/short.inc"
fi
extract "$proc_info" _proc_pidinfo_shortbsdinfo >> "$work/short.inc"
if grep -q '^static void _proc_bsdinfo_credentials(' "$proc_info"; then
    extract "$proc_info" _proc_bsdinfo_credentials > "$work/bsdcredentials.inc"
else
    : > "$work/bsdcredentials.inc"
fi
extract "$proc_info" _proc_pidinfo_tbsdinfo > "$work/bsd.inc"
extract "$proc_info" _proc_pidinfo_taskallinfo > "$work/taskall.inc"
extract "$sysctl_proc" load_proc > "$work/sysctl.inc"
extract "$sysctl_proc" next_stat_elem skip_stat_elems > "$work/parser.inc"
if grep -q '^bool proc_stat_tty(' "$sysctl_proc"; then
    extract "$sysctl_proc" proc_stat_tty >> "$work/parser.inc"
fi
if grep -q '^bool proc_tty_foreground(' "$sysctl_proc"; then
    extract "$sysctl_proc" proc_tty_foreground >> "$work/parser.inc"
fi
set -- -std=c11 -g -O1 -Wall -Wextra -Werror -Wno-unused-function -Wno-sign-compare \
    -I"$server/include" -DPARSER_INC=\""$work/parser.inc"\" \
    -DSHORT_INFO_INC=\""$work/short.inc"\" -DSYSCTL_INFO_INC=\""$work/sysctl.inc"\" \
    -DBSD_CREDENTIALS_INC=\""$work/bsdcredentials.inc"\" \
    -DBSD_INFO_INC=\""$work/bsd.inc"\" -DTASKALL_INFO_INC=\""$work/taskall.inc"\"
if ! grep -q 'int\* error' "$work/sysctl.inc"; then
    set -- "$@" -DPROCESS_INFO_BASELINE
fi
if [ "${PROCESS_INFO_SANITIZE:-0}" = 1 ]; then
    set -- "$@" -fsanitize=address,undefined -fno-omit-frame-pointer
fi
"$compiler" "$@" "$here/host.c" -o "$work/test"
"$work/test"
