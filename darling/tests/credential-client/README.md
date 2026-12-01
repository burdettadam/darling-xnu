# Server-backed credential client

This branch makes `getuid`/`getgid` select the server's real IDs and
`geteuid`/`getegid` select its effective IDs. The four single-ID setters send
distinct typed operations to darlingserver, which owns permission checks and
real/effective/saved-ID transitions. Linux host credentials are unchanged.

The old client cache and its lock are removed. A getter reads one server snapshot
each time, so it does not reuse a stale identity or a lock inherited from another
thread across `fork`. This adds an RPC to each getter; any future optimization
must retain server authority and define invalidation across fork, exec and
credential changes.

## Dependencies and activation

Build with the matching darlingserver `feature/guest-credential-operations`
branch, including the fix that serializes credential updates with task
replacement. The RPC is appended to the existing protocol; this client requires
the matching generated header and server. It deliberately has no permissive
fallback when a typed operation fails.

This is one component of the fork-only sudo replacement series. It is not a
complete privilege implementation and is not selected by the integration branch
yet. Coordinated activation still requires coherent Mach token readers,
fork-time credential capture, supplementary groups, exec/set-ID and sticky taint
handling, and the guest filesystem authority described by that series.
`sys_settid` retains the legacy collapsed-ID RPC, whose permissive mutation
policy must be resolved before activation. Existing `issetugid` and ownership
reporting are also incomplete. The paired-ID Libc interfaces are unchanged.

Getters preserve the existing fatal response to RPC transport failure because
their public interfaces do not have an error return. Setter errors continue
through the actual Linux-to-Darwin errno conversion. Unsigned 32-bit IDs retain
their bit patterns; single-ID `-1` reaches server validation and is not an
unchanged-ID request.

## Host regression

Configure this directory independently:

```sh
cmake -S darling/tests/credential-client -B build-credential-client \
  -DDSERVER_SOURCE_DIR=/absolute/path/to/matching/darlingserver
(cd build-credential-client && ctest --output-on-failure)
```

The full Darling build also registers `xnu_credential_client`. The test compiles
the eight actual syscall adapters and the actual errno conversion. It generates
the RPC declarations from the supplied server, and replaces the RPC functions
with a transport fixture. It reuses this checkout's public Darwin errno header
for the conversion object; the Linux host's numeric error values are not
substituted for Darwin's.

The 31 assertions cover distinct real/effective replies, server state changes,
unsigned IDs, operation selection, error conversion, no permissive fallback,
and the fatal transport path. A host fork checks that the child reads a fresh
fixture reply. It does not validate Darling's fork handshake, microthreads,
wire transport, set-ID execution or filesystem access decisions. Those require
the matched full runtime and guest contract suite.

For compiler sanitizers, run `CREDENTIAL_CLIENT_SANITIZE=1 sh run-host.sh
/absolute/path/to/matching/darlingserver`. In an executor where LeakSanitizer
cannot run under ptrace, `ASAN_OPTIONS=detect_leaks=0` leaves AddressSanitizer and
UndefinedBehaviorSanitizer enabled; that run does not establish leak freedom.

## Provenance

The behavior follows Apple's public manuals for
[getuid/geteuid](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/getuid.2.html),
[getgid/getegid](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/getgid.2.html)
and [the single-ID setters](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/setuid.2.html).
The implementation reuses Darling's generated RPC interface and errno converter.
The test is independently written; numeric fixture IDs are local inputs, not
copied external fixtures. No restricted Apple source, disassembly or undocumented
paired-ID rule informed this change.
