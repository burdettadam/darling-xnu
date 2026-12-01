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

Build with the matching darlingserver `feature/credential-taint-query` branch,
including its typed operations and serialization with task replacement. Both
credential RPCs are appended to the existing protocol; this client requires the
matching generated header and server. It deliberately has no permissive
fallback when an operation or taint query fails.

This is one component of the fork-only sudo replacement series. It is not a
complete privilege implementation and is not selected by the integration branch
yet. Coordinated activation still requires coherent Mach token readers,
fork-time credential capture, supplementary groups, exec/set-ID and sticky taint
handling, and the guest filesystem authority described by that series.
The companion server change rejects legacy `uidgid` mutations; this client
also rejects unsupported thread identity locally as described below. The
`issetugid` adapter now reads stored taint, while its trusted exec/set-ID policy
and ownership reporting remain incomplete. The paired-ID Libc interfaces are
unchanged.

Getters preserve the existing fatal response to RPC transport failure because
their public interfaces do not have an error return. Setter errors continue
through the actual Linux-to-Darwin errno conversion. Unsigned 32-bit IDs retain
their bit patterns; single-ID `-1` reaches server validation and is not an
unchanged-ID request.

## Stored taint

Apple's public [issetugid manual][issetugid] specifies a history-sensitive 0/1
answer without an error return. Comparing current real/effective IDs misses
changes followed by restoration. The adapter now calls the private
`credential_taint` RPC (119), reading the server's stored sticky bit every time.
It does not cache taint or reconstruct it through the ID getters.

Success requires status zero and a value of 0 or 1. Unavailable transport,
server errors, and malformed values call `__simple_abort`, as the existing
credential getters do on failure. They never produce a successful clean
answer. This branch is matched to the server's lifetime-safe, locked taint
snapshot; the existing `credentials` call (118) retains its wire layout.

The server currently preserves known taint across exec because trusted
set-ID/clean-exec provenance is incomplete. This adapter introduces no reset
rule. A full runtime must still qualify fork, exec, ID-change history, and the
documented clean-exec behavior before claiming complete compatibility.

## Unsupported thread identity

Apple's public [pthread_setugid_np manual][thread-identity] specifies a credential
override for the calling thread, including its groups and the ability to revert
to process credentials. The old `sys_settid` sent a process-wide collapsed-ID
update instead. That path could bypass the new process-operation permission
checks and did not implement the documented thread behavior.

`sys_settid` now fails without an RPC for every argument combination. In
particular, `(-1, -1)` must fail locally: the server preserves that tuple only as
a legacy read-only query, so sending it would falsely report a successful
thread-identity change. The unused `__setuidgid` client helper is removed.

The emulation syscall returns a **negative Darwin errno**, using the existing
Linux-to-Darwin converter for Linux `EOPNOTSUPP`. With the current UNIX03 errno
table that is `-102` (Darwin `EOPNOTSUPP`). The public `pthread_setugid_np` symbol
is a libsyscall alias for `__settid`; its generated `cerror_nocancel` path returns
`-1` and sets `errno`, as the manual describes. It is not a pthread routine that
returns a positive errno directly. The choice to report unsupported operation
is an explicit Darling limitation, not a claimed Darwin compatibility rule.

At the main project's audited libpthread pin
`f0ec3a35342741bfb32d308ebc3e943ba9af0c52`, its tracked tree has no `ugid`,
`settid` or UID/GID setter callers. The public alias lives in this repository's
`libsyscall/Platforms/syscall.map` and generated `gen/bsdsyscalls/___settid.S`.
Libc declares the public API but does not implement an alternate setter path.
The existing `sys_gettid` process-pair reader is unchanged; this patch does not
claim to implement thread credential overrides.

## Host regression

Configure this directory independently:

```sh
cmake -S darling/tests/credential-client -B build-credential-client \
  -DDSERVER_SOURCE_DIR=/absolute/path/to/matching/darlingserver
(cd build-credential-client && ctest --output-on-failure)
```

The full Darling build also registers `xnu_credential_client`. The test compiles
the ten actual syscall adapters and the actual errno conversion. It generates
the RPC declarations from the supplied server, and replaces the RPC functions
with a transport fixture. It reuses this checkout's public Darwin errno header
for the conversion object; the Linux host's numeric error values are not
substituted for Darwin's.

The 47 assertions cover distinct real/effective replies, server state changes,
unsigned IDs, operation selection, error conversion, no permissive fallback,
the fatal transport path, and rejection of thread-identity requests without an
RPC, including `(-1, -1)`. Taint cases check equal-ID history, fresh server
queries, and fatal unavailable or malformed replies. A host fork checks that
the child reads a fresh fixture reply; changing that fixture is not an
implementation of clean-exec reset. The original `issetugid` adapter at
`ab20d1ad3435131caf9fbed11f4e4eb9105dd096` fails six of these checks.
The fixture does not validate Darling's fork handshake, microthreads, wire
transport, set-ID execution or filesystem access decisions. Those require the
matched full runtime and guest contract suite.

For compiler sanitizers, run `CREDENTIAL_CLIENT_SANITIZE=1 sh run-host.sh
/absolute/path/to/matching/darlingserver`. In an executor where LeakSanitizer
cannot run under ptrace, `ASAN_OPTIONS=detect_leaks=0` leaves AddressSanitizer and
UndefinedBehaviorSanitizer enabled; that run does not establish leak freedom.

## Provenance

The behavior follows Apple's public manuals for
[getuid/geteuid](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/getuid.2.html),
[getgid/getegid](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/getgid.2.html)
and [the single-ID setters](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/setuid.2.html).
The thread-identity boundary comes from the public manual in
`bsd/man/man2/pthread_setugid_np.2`, also published in Apple's source distribution.
The taint query follows the [public issetugid contract][issetugid], with the
conservative exec limitation stated above.
The implementation reuses Darling's generated RPC interface and errno converter.
The test is independently written; numeric fixture IDs are local inputs, not
copied external fixtures. No restricted Apple source, disassembly or undocumented
paired-ID rule informed this change.

[thread-identity]: https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/pthread_setugid_np.2
[issetugid]: https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/issetugid.2.html
