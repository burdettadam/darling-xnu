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

The dormant descriptor adapter uses this primitive only in its explicitly named
`darling_readonly_read_at_guest` operation. It first completes one admitted,
bounded positional source read, then copies the validated reply's actual bytes.
Its trusted-memory read operations retain their previous interface. See the
[adapter contract](../readonly-descriptor/README.md) for source ordering and
the remaining public boundary.

## Focused native controls

```sh
sh darling/tests/user-memory/run-host.sh cc
```

The expected complete result is **30 checks, zero failures**. The test compiles
the actual production common module and uses real Linux mappings, protections,
unmapped pages and guarded page boundaries. It checks both complete and counted
entry points, positive short copies, unchanged tails, read-only mappings,
non-dumpable self-copy, zero bytes, signed-count and address-range bounds, and
PID freshness after a native fork. The fork case does not qualify guest
descriptor inheritance. Deliberately injected native errors additionally check
that refusal never causes a retry or unsafe fallback.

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

The existing public implementation pairs
`src/xnu_syscall/bsd/impl/unistd/{read,pread}.c` and corresponding
`include/xnu_syscall/bsd/impl/unistd/{read,pread}.h` use `int len` and an `int ret`
temporary in each common body, while the documented public byte count is
`size_t` and the result is `ssize_t`. Their declarations, syscall dispatch,
architecture bridges and error/result paths need a coordinated ABI audit and
public tests before widening or chunking a public request. This change does not
modify those wrappers or claim that a private 4096-byte limit is a public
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
inaccessible page, and are not atomic. The
[Apple read/pread contract](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/read.2.html)
informs the remaining public audit, including positional offset preservation;
this private operation does not infer additional Darwin partial-fault behavior.

No restricted source, Apple binary inspection, third-party implementation
copying or new dependency was used.
