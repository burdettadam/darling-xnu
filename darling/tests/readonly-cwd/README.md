# Authenticated cwd wrapper controls

`python3 run-host.py /path/to/matching/darlingserver [cc]` compiles the actual
cwd helper, four public cwd wrappers and shared native pathname resolver.
Transport and pathname capture are explicit controlled seams; the separate
readonly adapter tests exercise the actual capability/RPC adapter, and the
signed Mach-O profile exercises actual guest capture and Server state.

Managed operations preserve native cwd/TLS, use retained captured path bytes,
and refuse unsupported numeric directory descriptors. Both textual expansion
and retained native resolution refuse before using native cwd. Default and
dyld variants retain the existing native behavior. Native lookup controls use
real temporary directories; native cwd-changing syscalls are controlled and
do not change host cwd or credentials.

`DARLING_TEST_CWD_DISPATCH` is OFF by default and requires the isolated pathname
stat profile. It routes process/thread chdir, thread reset and stat/lstat only.
Remaining native pathname consumers and F_GETPATH refuse Managed selection.
Darling Libc's current getcwd uses directory open/fstat/F_GETPATH and a directory
walk fallback; public getcwd remains unsupported until directory operations are
coherent. No cwd text cache, native directory fd adoption, public file-I/O or
production activation is introduced.

Provenance: existing Darling public source and the documented process/thread
directory operations; no restricted implementation material. Pinned Libc
implementation: `darlinghq/darling-Libc` commit
`47cb739db04b209e0f6d981dbaaadc3f685dc363`, `gen/FreeBSD/getcwd.c`.
