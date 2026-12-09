# Dormant public open and descriptor metadata candidate

Run from the XNU checkout with a matching Server checkout:

```sh
python3 darling/tests/readonly-open/run-host.py /path/to/darlingserver
```

An optional second argument selects the host C compiler. CMake registers this
as `xnu_readonly_open_wrappers` on Linux x86_64.

The runner compiles the actual `open`/`openat`, `fstat`/`fstat64`, `fcntl`,
`dup`/`dup2`, `close`, `lseek`, and scalar/vector read wrapper bodies. It checks
default, dyld, and candidate builds. Native operations use owned host descriptors;
the transport, pathname preparation, and counted memory interfaces are explicit
fixture seams. Public stat layouts and fcntl constants come from the pinned XNU
headers, shared with the recorded-stat runner. This is a wrapper contract test,
not a live guest or Server integration result.

`DARLING_TEST_PUBLIC_FILE_OPEN` defaults to `OFF` and requires the existing
isolated authenticated cwd profile when enabled. The signed guest profile keeps
it off. Default and dyld wrappers retain their existing routes.

The candidate supports Managed read-only open with `O_CLOEXEC`, optionally
`O_NOFOLLOW`, through the authenticated cwd-aware open transport. Absolute paths
ignore `openat`'s directory descriptor; relative paths require `AT_FDCWD`.
Other flag combinations and numeric relative directory descriptors are refused.
The returned value is a real descriptor alias closed by ordinary `close`.
Metadata, logical status flags, and seek use the existing retained descriptor
adapters. `F_DUPFD_CLOEXEC` transfers one authenticated capture at the requested
minimum as the new close-on-exec alias; per-alias
`F_GETFD` and setting `FD_CLOEXEC` retain their native meaning. Plain duplication,
replacement of another descriptor slot, and clearing Managed close-on-exec state
remain unsupported. Same-slot `dup2` validates its source without changing flags.

Scalar and vector reads on Managed descriptors explicitly return `EOPNOTSUPP`,
including zero-length requests. Data delivery is a separate milestone. Native
routes require the appended authenticated dispatch capability. An explicitly
selected Legacy Native namespace invokes existing callbacks on the original
descriptor before retention, preserving ordinary descriptor allocation,
record-lock lifetime, subsystem bookkeeping and callback errors. Existing
absolute private-open and descriptor-classification contracts remain unchanged.

This candidate does not qualify general public file I/O, inherited descriptor
admission, Managed-to-Native descriptor/import handling, arbitrary subsystem
descriptors within a Managed namespace, mmap/readiness/export operations,
managed exec, or sudo. Existing positively classified callbacks for that
unqualified Managed-to-Native route remain dormant. The focused checks cover
accepted flags, captured paths,
descriptor lifetime and limits, metadata layouts, status and descriptor flags,
read refusal, explicit routing, callback errors, and default/dyld preservation.
The Native controls include real lowest-slot and one-free-slot duplication,
record-lock observations from owned child processes, and an original-slot
subsystem callback seam. The Managed duplication controls cover the minimum,
one-free-slot success and ownership on refusal.
