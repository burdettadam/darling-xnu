#!/bin/bash
# Usage: darling/tests/run-exec-checkout-pipe.sh [source-root]
# Compile the production pipe setup on Linux, without a Darling build/server.
# Pass an older checkout as source-root to run the same regression before the fix.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "${1:-$here/../..}" && pwd)
emu=$root/darling/src/libsystem_kernel/emulation
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Include the helper when present (old revisions lack it), then the actual setup
# through the checkout call. Missing setup boundaries are an error, not a pass.
awk '
	/^static (int relocate_exec_(pipe_)?descriptor|void notify_exec_failure)\(/ { helper = 1 }
	helper { print; if (/^}/) helper = 0; next }
	/^[[:space:]]*int dserver_execve_pipe\[2\];/ {
		setup = 1
		print "static int setup_pipe(void)\n{\n\tint ret;"
		print "\tconst int is_script = 0, is_macho = 0, fd = -1, environment_fd = -1;"
	}
	# Skip only selected environment capture. Keep the ordinary decision
	# between plain checkout and the two spawn variants.
	setup && /^\tif \(selected_exec\) \{/ { specialized = 1 }
	specialized && /bool managed =/ {
		print "\tconst bool selected_exec = false; bool disclaim = false; (void)disclaim;"
		print "\tconst bool* materialize = NULL; const uint64_t ports_ticket = 0;"
		print "\tconst size_t requirement_size = 0;"
		specialized = 0
	}
	specialized { next }
	setup && /\/\/ close the read end for ourselves/ {
		print "\treturn ret;\n}"
		found = 1
		exit
	}
	setup { print; if (/ret = dserver_rpc_checkout\(/) checkout = 1 }
	END { if (!found || !checkout) exit 2 }
' "$emu/src/xnu_syscall/bsd/impl/process/execve.c" > "$work/exec_checkout_pipe.inc" || {
	echo "run-exec-checkout-pipe: could not find the pipe setup in $root" >&2
	exit 2
}

mkdir -p "$work/include/darling"
ln -s "$emu/include" "$work/include/darling/emulation"
${CC:-cc} -std=gnu11 -O2 -Wall -Wextra -Werror -I"$work/include" \
	-DEXEC_CHECKOUT_PIPE_INC="\"$work/exec_checkout_pipe.inc\"" \
	-o "$work/test" "$here/exec-checkout-pipe.c"
"$work/test"
