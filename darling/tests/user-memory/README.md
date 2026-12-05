# Counted native guest-memory copies

The common emulation layer now supplies `darling_copyin_counted` and
`darling_copyout_counted` in `common/user_memory.h` / `src/common/user_memory.c`.
Each nonempty valid request performs one native `process_vm_readv` or
`process_vm_writev` against the current native process. It returns the actual
transferred byte count, including a positive short count, or negative Linux
errno. It never retries, probes access ahead of the transfer, catches a signal
to continue an unchecked copy, or falls back to `memcpy`.

The common layer has no Mach queue, RPC, BSD wrapper or initialization
dependency. It obtains the current native PID for each operation rather than
retaining a PID across fork. The existing Mach shared-queue `sq_copyin` and
`sq_copyout` functions delegate through complete-transfer adapters. They still
report success only when the whole requested object transferred. A false result
does not undo a prefix that was already copied.

## Private contract

- Zero bytes return zero without inspecting either address or issuing a native
  syscall. This memory rule does not bypass a higher-level operation's admission
  checks.
- A count larger than native `LONG_MAX` returns negative `EINVAL` before a
  transfer. A wrapping source or destination address range returns negative
  `EFAULT`.
- The caller owns the trusted side, and the source and destination ranges must
  not overlap. Both directions retain native fault checking for the transfer.
- A positive short count describes an already changed destination prefix.
  Memory transfers are not atomic, and no rollback is promised.
- Native errors are terminal and remain negative Linux errno. These helpers
  define neither Darwin errno conversion nor public cancellation/restart rules.

The dormant descriptor adapter uses these primitives in explicitly named guest
pathname acquisition and positional delivery operations. Positional delivery
first completes one admitted, bounded source read, then copies the validated
reply's actual bytes. Trusted-memory operations retain their previous interface.
See the [adapter contract](../readonly-descriptor/README.md) for ordering and
the remaining public boundary.

## Bounded guest strings

`darling_copyinstr` acquires a NUL-terminated string through the existing counted
copyin primitive. Its trusted caller supplies capacity including NUL and the
actual native page size. A future public wrapper must obtain that size from its
established native runtime; an arbitrary guest value or unverified Darwin page
size does not satisfy the contract. This lower layer adds no runtime lookup or
initialization dependency.

Each request ends at the current native page boundary or the remaining capacity.
Only bytes returned by that copy are searched. The first copied NUL completes
acquisition, including when it appears in a positive short prefix. A short
prefix without NUL returns negative `EFAULT` and is not retried. A completely
copied capacity without NUL returns negative `ENAMETOOLONG`; zero capacity has
the same result without accessing memory. Invalid page size or a capacity above
native `LONG_MAX` returns negative `EINVAL`, and wrapping declared ranges return
negative `EFAULT` before any copy. Other native errors remain unchanged.

Success returns the string length excluding NUL. The trusted buffer may contain
a copied prefix on failure; it is not a published caller output. Multiple page
copies do not establish an atomic snapshot while another thread mutates the
source. Once acquired, higher layers use the captured bytes rather than reading
the original guest pathname during an RPC.

## Focused native controls

```sh
sh darling/tests/user-memory/run-host.sh cc
```

The expected complete result is **39 checks, zero failures**. The test compiles
the actual production common module and uses real Linux mappings, protections,
unmapped pages and guarded page boundaries. It checks both complete and counted
entry points, positive short copies, unchanged tails, read-only mappings,
non-dumpable self-copy, zero bytes, signed-count and address-range bounds, and
PID freshness after a native fork. The fork case does not qualify guest
descriptor inheritance. Deliberately injected native errors additionally check
that refusal never causes a retry or unsafe fallback.

String controls cover page boundaries, a terminator next to a protected page,
empty strings, exact capacity, missing terminators, short-copy prefixes,
interruption and integer bounds. A deterministic syscall observer refuses any
cross-page string iovec in its entirety, so success cannot depend on Linux
returning a partial prefix for that request. Accepted requests still perform
real native transfers. The short-copy control limits an actual native request;
it does not synthesize transferred data or replace failed real-copy cases.

Optional sanitizer controls use the same test:

```sh
USER_MEMORY_SANITIZE=1 sh darling/tests/user-memory/run-host.sh cc
```

The test is registered in ordinary emulation CTest and its standalone CMake
project. Its host fixture requires Linux x86-64. A host policy that refuses
`process_vm_*` with `EPERM` cannot qualify real transfer behavior: the tests
remain failed and must execute in a suitable native environment. No passing
result is synthesized by substituting a controlled copy or skipping those cases.

## Public boundary still pending

The public implementation pairs
`src/xnu_syscall/bsd/impl/unistd/{read,pread}.c` and their headers now retain
`size_t` counts and native `long` results, including the BPF read hook's complete
input count. The separate [read-count control](../read-count/README.md) verifies
argument and result width through the actual generic dispatcher and existing
native cancellation routes. It does not qualify guest execution, managed
routing or a public chunking policy. The private 4096-byte limit is not a public
short-read rule.

Cancelable wrappers currently enter `CANCELATION_POINT` and use the native
`LINUX_SYSCALL_C` path; their noncancelable variants have a distinct route.
Moving reads through RPC requires a separate contract for pending cancellation,
source completion, delivery, interruption and restart. A sequential server
cursor can already be committed before a later delivery failure, so this
positional primitive cannot qualify sequential delivery by itself.

The paused acknowledgment implementation in
`src/linux_premigration/resources/dserver-rpc-defs.c` still waits through
`sys_read_nocancel`. It is unchanged. Resolving that native-only boundary remains
a separate authorization and public-activation dependency; public read routing
must not intercept the transport that carries its own operations.

## Provenance

This implementation extracts the existing Darling Mach-SQ native copy mechanism
into a common lower layer and preserves its complete-transfer callers. New
counted semantics and native test cases follow the public
[Linux process_vm documentation](https://man7.org/linux/man-pages/man2/process_vm_readv.2.html):
transfers return their actual count, can stop with a positive prefix at an
inaccessible page, and are not atomic. Its guidance for unknown-length strings
also informs the separate page-bounded acquisition requests. The
[Apple read/pread contract](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/read.2.html)
informs the remaining public audit, including positional offset preservation;
this private operation does not infer additional Darwin partial-fault behavior.

No restricted source, Apple binary inspection, third-party implementation
copying or new dependency was used.
