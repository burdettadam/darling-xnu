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
