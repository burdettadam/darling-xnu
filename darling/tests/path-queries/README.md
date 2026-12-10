# Selected pathname-query component controls

Run only this new component from the XNU checkout:

```sh
python3 -I -B darling/tests/path-queries/run-host.py ../darlingserver
```

The runner compiles the actual `readlink`, `readlinkat`, `access`, and
`faccessat` syscall wrappers, the new dispatcher, and the dormant transport
adapter in default, dyld, and selected variants. It uses the pinned Darwin
errno declarations and the current generated RPC declarations. The controlled
peer records counted path/target bytes, explicit credential basis, final-link
policy, and actual local directory aliases. It tests only these new routes.

Memory transfers have an explicit test peer. The local execution environment
refused actual `process_vm_readv`/`process_vm_writev` with `EPERM`; those failed
attempts are retained in private evidence. The common copy code is compiled,
but the peer supplies counted transfers and controlled faults. Passing these
checks does not establish actual guest copy behavior, authenticated access
decisions, Mach-O execution, or sudo replacement.

## Public contract and chosen range

The public contracts are the pinned `bsd/man/man2/readlink.2` and
`bsd/man/man2/access.2`, with `bsd/sys/unistd.h`, `bsd/sys/fcntl.h`, and
`bsd/kern/syscalls.master` defining the relevant types, flags and raw ABI.
Apple's published [readlink(2)](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/readlink.2.html)
and [access(2)](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/access.2.html)
describe transferred link bytes without an appended NUL and real-ID access
checks. `AT_EACCESS` explicitly selects effective IDs; final-link retention is
independent of that credential choice. Access is only a query.

The selected readlink route validates even a zero-count request, then returns
zero without touching output storage. This follows the truncation/count
contract and the historical-zero rationale in the public
[POSIX draft, pages 1756–1757](https://www.open-std.org/jtc1/sc22/open/n4217.pdf#page=1756).
It is not an Apple-observed quirk. In the implementation-defined range above
`SSIZE_MAX`, this selected implementation returns `EINVAL`. Valid counts are
bounded for transport only after that check. No count is narrowed to `int`.
The legacy raw syscall 58 retains its `int` ABI; the modern `readlinkat` raw
syscall 473 preserves `size_t`. This does not qualify giant public `readlink`
counts across the older syscall boundary.

The tests require exact returned counts, short/exact/large target buffers,
zero and invalid ranges, non-link/lookup refusals, full and short output
faults, captured path bytes, absolute omission of invalid dirfd, retained
directory aliases, invalid/closed/non-directory anchors, valid/invalid access
modes and flags, old-server capability refusal, and malformed reply rejection.
Only Darwin's `AT_FDCWD` (`-2`) selects cwd for relative public `*at` calls.
Errors and partial-copy handling make no Apple-specific ordering or atomicity
claim. Default/dyld and explicit Legacy selections retain native callbacks.

`DARLING_TEST_PUBLIC_PATH_QUERIES` is OFF by default and requires the composed
enumeration profile in a real build. No runtime is started by this runner.
The implementation and fixtures are independently authored from public
contracts and existing Darling layers; no restricted material was used.
