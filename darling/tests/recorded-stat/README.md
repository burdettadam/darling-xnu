# Recorded regular-file stat projection

The production converter consumes an explicitly complete, trusted guest-policy
tuple and projects it into the selected Darwin legacy or wide public stat
structure. It refuses missing required source groups, unknown availability
bits, invalid nanoseconds and unrepresentable inode, link, size or block fields.
The legacy layout has no birth-time field. The wide layout reports zero when
the source availability mask says birth time is unavailable, matching the
public XNU `bsd/man/man2/stat.2` contract; it never substitutes ctime. An
unavailable birth field must also carry zero transport values. It preserves
recorded UID/GID/mode, flags, generation and identity; it does not use the
native descriptor or current caller credentials. Only regular files are
supported. Failed conversions preserve the trusted output; no public wrapper
or guest copyout is enabled.

The host test selects the public stat structure declarations from the pinned
XNU header and maps their declared primitive types for Linux x86_64. It
compiles the actual production converter, checks both selected layout sizes,
field widths, explicit metadata, refusals and output preservation. This is
not execution through the Mach-O guest, full SDK, ARM64, or 32-bit ABI. The
32-bit timestamp check is implemented but not exercised by this host fixture.

The projection tuple now comes from the matching Server's shared private
`darlingserver/recorded-regular-stat.h`. It is not an RPC wire format.

## Private descriptor-stat delivery

The dormant helper composes one existing selected regular-stat request, the
existing checked projector, and one counted self-process copyout. It reports
success only for a complete ABI object. Source or projection refusal never
touches guest storage; a short copy reports EFAULT and does not roll back the
written prefix. There is no public wrapper, fallback, or retry. The host
controls use a controlled metadata source and the actual production copy
primitive against writable and guard-page mappings; they are not an
authenticated transport or Mach-O guest qualification.

Run: `python3 darling/tests/recorded-stat/run-host.py cc /path/to/darlingserver`.

The focused `run-cwd-probe-host.py` runner compiles and calls the actual test-only
cwd/stat probe under the CWD, public-open, startup-stream, composed public-read
and directory profiles. Explicit syscall-result seams check profile expectations and descriptor
cleanup, including metadata mismatch and unsupported native-only lookups. Older
profiles retain plain-open refusal; the composed profile requires the opened
regular descriptor to match the authoritative pathname metadata. These controls
do not execute a guest or qualify the underlying filesystem implementations.

The directory variant additionally requires authoritative directory fstat/path
identity, both descriptor-relative stat layouts and process/thread fchdir. It
preserves the unsupported F_GETPATH assertion for the startup pipe. Metadata,
pathname or cwd failures retire every opened descriptor and restore cwd state;
older profile refusals remain intact. Actual exported libc getcwd is exercised
by the separate guest fixture, not called from this libsystem_kernel probe.

Provenance: public XNU `bsd/sys/stat.h` and `bsd/sys/_types.h`, public
[Apple stat(2)](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/stat.2.html),
and Darling's existing conversion/stat/types.h and layout selection. No
third-party implementation copying or restricted material. This converter
does not decide guest device assignment, inode lifetime, timestamp or
allocation policy, nor equate record content revision with st_gen.

## Dormant descriptor dispatch

The typed legacy/wide dispatcher composes the existing capture/classification,
private managed projection and copyout with an explicit native callback.
It passes only the retained fd to that callback and releases the operand
once after either route or refusal. Missing native handling is unsupported,
not an authorization or metadata fallback. The host controls use a controlled
capture/route fixture to test dispatch and lifetime; the real capture adapter
has separate native and isolated Mach-O controls. Public wrappers are unchanged.
Native BPF descriptor alias handling, normal startup and older peers, and
complete public path/device/directory routing require further qualification.

## Authenticated path dispatch candidate

The matching Server now supplies one explicit namespace decision together with
typed metadata for a managed path. The client first negotiates capability 8192
through the existing status message. A Legacy server may advertise only this
bit; original managed-descriptor operations still require their original mask.
Older peers refuse before the appended message is sent. Missing selection,
authorization failure, unsupported relative anchors and missing managed paths
never select native handling.

The shared path dispatcher copies the guest string once and passes only the
captured string to either route. The Managed route uses the existing checked
legacy/wide projection and counted copyout. The Native callback delegates to
existing `fstatat` with its existing final-link policy; its BSD error is returned
directly. The adapter's Linux errors are converted once. Native metadata from
the wire must be empty, and unknown route values refuse.

`DARLING_TEST_PATH_STAT_DISPATCH` is OFF by default and requires the existing
isolated stat-probe profile. It connects only public `stat`, `stat64`, `lstat`
and `lstat64` in `emulation`; dyld and direct `fstatat` remain on their existing
path. There is no production activation, relative managed anchor, descriptor
or read admission, mutable ownership or privilege change.

The host runner compiles the actual four public wrapper bodies, generated RPC
declarations and test-only probe syntax, with controlled namespace/native-libc
providers. It checks both typed layouts, terminal errors, input/output faults,
original-path mutation and the BSD error boundary. Separate default/dyld
controls link no namespace helper and require native delegation. These are
native controls, not signed Mach-O execution; the isolated guest profile also
calls ordinary exported libc `stat`/`lstat` and the test-only ABI probe.

Local recovery on 8 December 2026 compiled these controls, but this execution
environment refuses self `process_vm_readv`/`process_vm_writev` with EPERM.
The prior adapter at `df5a92c` failed 41 of 188 controls and this candidate failed
the same 41 of 195; all seven added wire-routing controls passed. The new
recorded-stat run failed 34 of 62 controls, so guest-memory qualification is
pending the GitHub-hosted run. Default and dyld wrapper controls passed, as did
the unchanged native vchroot metadata/error-precedence suite (335/335). No
failed assertion was removed or weakened.

Provenance: the same public Darwin stat contract and pinned public type headers
listed above, plus the existing Darling native path behavior. No external
implementation was copied and no restricted material was used.
