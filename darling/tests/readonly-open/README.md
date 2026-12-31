# Dormant public open and descriptor metadata candidate

Run from the XNU checkout with a matching Server checkout:

```sh
python3 darling/tests/readonly-open/run-host.py /path/to/darlingserver
```

An optional second argument selects the host C compiler. CMake registers this
as `xnu_readonly_open_wrappers` on Linux x86_64.

The runner compiles the actual `open`/`openat`, `fstat`/`fstat64`, `fcntl`,
`dup`/`dup2`, `pipe`, `socketpair`, `close`, `lseek`, scalar/vector read/write, directory enumeration,
and filesystem-metadata wrapper bodies. It checks
default, dyld, public-open, startup-owned-pipe, composed regular-read, and
selected-directory and selected-enumeration builds. Native operations use owned host descriptors;
the transport, pathname preparation, and counted memory interfaces are explicit
fixture seams. Public stat layouts and fcntl constants come from the pinned XNU
headers, shared with the recorded-stat runner. This is a wrapper contract test,
not a live guest or Server integration result.

The POSIX contracts for [pipe](https://man7.org/linux/man-pages/man3/pipe.3p.html)
and [socketpair](https://man7.org/linux/man-pages/man3/socketpair.3p.html)
require failed allocation to leave the output array unchanged. Both tests
reject each end in turn at the guest limit, then reuse both slots on retry.
The socket test checks registration and bidirectional stream traffic.
The pipe controls check [Darwin pipe ordering](../../../bsd/man/man2/pipe.2)
and observe the x86_64 stub's two result registers and original output pointer
with strong stack protection enabled. A failed [counted copy](../user-memory/README.md)
retires both ends. A short copy may already have written an output prefix.

Native open controls use the pinned Darwin public `_o_sync.h` and
`_o_dsync.h` definitions under `bsd/sys/_types` and Linux's own flag
constants. They reopen the fixture's memory file, compare kernel status
with `F_GETFL` through a duplicate, and change the shared mutable flags.
Linux `O_SYNC` includes `O_DSYNC`, so requesting both maps to full
synchronization and reports that effective mode. The checks cover flag
translation only. They do not measure physical storage durability.
Managed regular files continue to refuse both options before acquisition.

The [Darwin fcntl manual](../../../bsd/man/man2/fcntl.2) lists `O_ASYNC`
among the mutable status flags. The native pipe control uses the public
value from [fcntl.h](../../../bsd/sys/fcntl.h) and checks Linux status
independently on a duplicate. It changes `O_NONBLOCK` by reading and
writing back the flags, then clears and sets `O_ASYNC` explicitly. The
pipe has no signal recipient. Signal delivery is outside this check.
Managed regular files and directories still reject `O_ASYNC` and retain
their previous logical flags.

`DARLING_TEST_PUBLIC_FILE_OPEN` defaults to `OFF` and requires the existing
isolated authenticated cwd profile when enabled. The original startup-stream
profile keeps it off; the separately selected regular-read profile composes it
with startup streams. Default and dyld wrappers retain their existing routes.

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

The native record-lock controls follow `bsd/man/man2/fcntl.2`. A child
compares a conflicting Darwin `F_GETLK` query with Linux's result for the
parent's lock. After unlock, only the lock type may change to `F_UNLCK`.
The setter commands take an input record. Only the query copies a result
back. The wrapper build treats pointer conversion diagnostics as errors.

The region checks use the current file position above 8 GiB without
allocating file data. A child verifies the absolute range via Linux,
tries an overlapping and an adjacent lock, then a fresh child retries
after a whole-file unlock. Managed regular files reject lock operations
without a native call.

## Separate startup pipe profile

`DARLING_TEST_STARTUP_PIPE_STREAMS` also defaults to `OFF`. It requires the
isolated cwd profile and can be combined with public-open only through the
separate regular-read profile below. Its
appended typed classification distinguishes ordinary owned pipe endpoints from
regular-file leases and unrelated native descriptors. Explicit Legacy selection
retains the original native callback; selected pipe operations retain their
actual endpoint through the native operation. Both stat layouts reuse the
existing projection and counted-copyout path.

The managed pipe creation fixture uses the production descriptor adapter and
a controlled RPC peer that supplies blocking, close-on-exec Linux pipes. The
host runner uses `objcopy` to expose only the pipe adapter entry point. It
checks the inheritable Darwin pair, nonblocking setup, failed delivery and
flag restoration, and independent native creation for RPC synchronization.
Managed `F_SETFD` rejects unknown bits. The native callback accepts them and
retains only `FD_CLOEXEC`.

The pipe variant covers scalar/vector reads and writes, native nonseekable
positional-operation errors, metadata, access/status flags, per-alias CLOEXEC,
`dup`, `F_DUPFD`, `F_DUPFD_CLOEXEC`, and same-slot/replacement `dup2`. Duplication
transfers its single captured alias; a capture that already occupies the
requested `dup2` destination remains owned by the caller. Ordinary close keeps
its native slot semantics. The fixture checks final-close EOF/EPIPE, alias
survival, lowest-slot allocation, one-free-slot duplication, and unrelated
object refusal after a slot is reused. Endpoint direction and all data behavior
are supplied by native pipes, with no new stream implementation.

A private child registers its own pipe with the fixture, duplicates both
ends, marks the writer close-on-exec and restores the reader to standard
input. After a Linux self-exec the replacement must read the queued byte
and then EOF. A retained writer prevents completion. An unregistered pipe
must still fail the selected descriptor check.

Guest startup handoff, live Server admission, managed exec inheritance,
terminals and public regular-file reads remain separate runtime
requirements. Replacement `dup2` retains an
extra endpoint during typed admission; descriptor-table exhaustion parity is
not established by this initial profile.

## Composed regular-read profile

`DARLING_TEST_PUBLIC_FILE_READ` defaults to `OFF` and requires public-open,
startup streams and cwd dispatch together. The existing Legacy and pipe
callbacks remain intact. A selected regular-file lease uses negotiated
Server-owned scalar, positional and vector delivery, logical seek/status, and
the shared recorded-stat projection. The inert lease pipe is never used for
file data or reported as the regular file. Unrelated selected descriptors
remain refused; errors never enable native fallback.

The composed profile admits plain `O_RDONLY`, with optional `O_CLOEXEC` and
`O_NOFOLLOW`. Transport receipt stays atomically CLOEXEC; plain open clears
that slot flag before publishing the descriptor. `dup`, `F_DUPFD`,
`F_DUPFD_CLOEXEC`, same-slot and replacement `dup2`, both descriptor-flag values,
and native close reuse the pipe profile's retained-object alias machinery.
Aliases share the Server description's offset and supported status flags.
Read-only regular descriptors return `EBADF` for the write families. Numeric
relative directory descriptors, other open flags, and unsupported regular
status/control operations remain explicit refusals. The retained-source
full-table replacement-`dup2` limit remains unchanged.

The wrapper controls preserve all original profile cases and add ordinary open
flags, both regular stat layouts, independent open offsets, shared alias reads,
positional cursor preservation, large requests and full-width return counts,
zero/short/EOF results, alias flags, slot replacement, write refusal and cleanup.
Delivery and pathname behavior are declared fixture seams here; these checks
do not qualify actual guest memory delivery, later selected fork/exec, readiness,
file mappings, directory I/O, writable storage, or production activation.

The corresponding adapter controls in `readonly-descriptor` separately test
capability negotiation, bounded result validation, complete vector capture and
the canonical four-slice wire representation. No client copyout or reported
transfer count advances the Server's shared cursor.

Provenance: independently implemented from the existing native wrappers and
the public [pipe](https://man7.org/linux/man-pages/man7/pipe.7.html),
[dup](https://man7.org/linux/man-pages/man2/dup.2.html), and
[fcntl](https://man7.org/linux/man-pages/man2/fcntl.2.html) contracts. No external
implementation code or restricted material was used.

The added regular-read controls follow the public
[read](https://man7.org/linux/man-pages/man2/read.2.html),
[pread](https://man7.org/linux/man-pages/man2/pread.2.html),
[readv/preadv](https://man7.org/linux/man-pages/man2/readv.2.html), and
[open](https://man7.org/linux/man-pages/man2/open.2.html) contracts. They do not
infer undocumented platform behavior or add application-specific handling.

## Selected directory descriptions

`DARLING_TEST_PUBLIC_DIRECTORY` defaults to `OFF` and requires public-read,
public-open, startup streams and cwd dispatch together. The new typed adapter
admits read-only regular and directory descriptions. Ordinary directory
`O_RDONLY` supports the existing libc `getcwd` fast path; `O_DIRECTORY`,
`O_CLOEXEC`, `O_NOFOLLOW` and `O_NONBLOCK` compose explicitly. NONBLOCK is retained
for both admitted kinds and shared across aliases; CLOEXEC remains per slot.
Existing profiles retain their previous flag, classification and refusal rules.

Relative numeric `openat` and both `fstatat` layouts use the caller descriptor
as one mandatory SCM_RIGHTS input, without a preliminary duplicate that would
consume the lowest free result slot. Absolute paths ignore that descriptor;
Darwin `AT_FDCWD` uses the existing effective cwd. Both `fstat` layouts consume typed
authoritative metadata. Process/thread `fchdir` use retained directory
descriptions, while the existing `pthread_fchdir(-1)` clears the thread override.

The public contract comes from `bsd/sys/fcntl.h` and the relative descriptor
errors in `bsd/man/man2/open.2` and `bsd/man/man2/stat.2`. Darwin defines
`AT_FDCWD` as `-2`. For a relative guest path, `-100` is an invalid descriptor.
The directory controls check `EBADF`, untouched stat outputs, absolute paths
and both plain open variants with a native thread descriptor installed. The
earlier open-only profile still refuses numeric relative anchors as unsupported.
Native plain open resolves the thread directory in `atfd`. An unsupported
`fsctl` request exercises its metadata lookup without changing the file.
Valid nondirectory anchors return ENOTDIR and invalid slots return EBADF.

Directory `F_GETPATH` and `F_GETPATH_NOFIRMLINK` share the same lookup.
The pinned `bsd/sys/fcntl.h` and `bsd/man/man2/fcntl.2` define the latter
as the path without firmlinks. Neither the native guest path projection
nor the recorded directory graph has a separate firmlink layer. Both
commands use the original descriptor and route checks. On the native
route a missing descriptor link can mean either a closed descriptor or
an unavailable pathname. Only a native `F_GETFD` result of `EBADF`
changes `ENOENT` to `EBADF`. The wrapper checks both cases without
writing a pathname on failure. The selected
directory lookup accepts an authority-owned absolute path of at most
MAXPATHLEN bytes including NUL. The adapter validates the complete reply before
counted copyout. Output faults return EFAULT and may leave a copied prefix;
authority/format refusal leaves output untouched. Regular-file and pipe
pathname queries remain unsupported. The existing libc implementation owns
`getcwd` size and ERANGE handling; no replacement libc routine is introduced.

### Native working directory after rename

Build [getcwd-rename.c](../getcwd-rename.c) as an ordinary user.
Run the following in a writable XNU checkout.

```sh
cc -std=gnu11 -Wall -Wextra -Werror darling/tests/getcwd-rename.c -o getcwd-rename
./getcwd-rename
```

The test creates a private directory, opens a child through a symlink,
renames the current directory and puts another directory at its old name.
It checks that the physical path names the held object both immediately
and after returning by descriptor. Each stage checks PATH_MAX, exact
and one-byte-short buffers.

The last stage creates a nested directory whose physical path fills
the same `PATH_MAX` buffer sudo uses, including the terminator. Renaming
the leaf to add one byte must make that lookup fail with `ERANGE`.
Retrying with one extra byte must recover the complete path. This
exercises libc's directory walk when the fixed-size descriptor path
no longer fits. Setup and teardown use relative operations on held
directories. Start in a short scratch path with space for the hierarchy.
The test removes its temporary entries.
This requires native writable storage and runs separately from the
read-only wrapper profiles. A host run exercises the host libc. A Darwin
link alone gives no evidence of guest execution.

The directory controls include real alias lifetime and slot flags, both stat
layouts, direct relative anchors and absolute ignored anchors, final-link
policy, thread/process cwd dispatch, NONBLOCK sharing, and counted pathname
output. Directory read families return EISDIR; seek remains unsupported because
this increment defines no enumeration cursor. Read-only writes remain EBADF.
No directory enumeration, writable filesystem, descriptor import, managed exec,
general table-exhaustion dup2 parity, or production activation is qualified.

Provenance: public [POSIX open](https://man7.org/linux/man-pages/man3/open.3p.html)
and [fstatat](https://man7.org/linux/man-pages/man3/fstatat.3p.html), Apple's
[fchdir](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/fchdir.2.html)
and [fcntl](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/fcntl.2.html),
and pinned XNU ABI declarations. No external implementation was copied.

## Selected enumeration and filesystem metadata

`DARLING_TEST_PUBLIC_ENUMERATION` defaults to `OFF` and requires the composed
directory profile. Legacy/default/dyld callbacks remain native. In a selected
namespace, retained regular or directory objects report the authority's volume
through both `statfs` and `fstatfs` layouts. Names identify the logical recorded
volume, flags report read-only, and unavailable capacity, ownership and type
fields use the documented all-ones/-1 sentinel. Reserved storage is zeroed;
legacy narrowing is checked before counted output. Pipes do not gain a native
backing-filesystem metadata route. The global secure-kernel answer is unchanged.

`getdirentries` retains its unsigned-32 count and native-long base pointer.
`getdirentries64` uses a full `size_t` count and signed-64 base pointer. The
selected initial owner is x86_64 only. Each operation returns complete records
in the selected public layout and a starting block cookie. The Server owns the
shared directory cursor, stable record selection, emission and counted delivery.
It writes the complete batch before basep and commits only after both outputs
succeed. A short or failed write returns EFAULT without advancing; already
written bytes may remain. Larger requests may return a bounded 64KiB batch.
EOF leaves the record buffer untouched but writes basep; zero capacity is
EINVAL. The optional wide EOF footer remains untouched.

Directory seek supports restoring zero or an issued cookie and querying the
current position with SEEK_CUR/0. The older directory profile continues to
refuse seek. Ordinary directory byte reads still return EISDIR and writes still
return EBADF. Aliases use the existing retained description and slot machinery.
No mutable enumeration, arbitrary import, managed exec, full-table replacement
dup2 parity or production activation is added.

The wrapper fixture binds encoded field offsets and widths to the pinned
`bsd/sys/dirent.h`, exercises both statfs projections and counted output, checks
large wide syscall inputs, and retains the native callback controls in every
profile. Authority, cursor publication and memory-owner behavior are validated
separately in Server; actual libc opendir/readdir acceptance remains a hosted
integration gate. The actual cwd/stat hook is also compiled with the enumeration
profile by `../recorded-stat/run-cwd-probe-host.py`.

`fortified-statfs.c` also compiles the actual statfs/fstatfs bodies in default,
dyld and enumeration profiles with a function-like checked `strcpy` interface.
This catches declarations that expand as calls while preserving the checked
macro at call sites. It is a host compile control, not an SDK or guest build.

Provenance: Apple's public
[getdirentries](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/getdirentries.2.html),
[statfs](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/statfs.2.html),
and [directory](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man3/directory.3.html)
contracts, pinned XNU public declarations, and the existing libc layering. The
explicit whole-batch publication rule does not claim undocumented Apple fault
ordering. No external implementation code, restricted material or new dependency
was used.
