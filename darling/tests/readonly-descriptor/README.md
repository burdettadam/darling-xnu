# Dormant read-only descriptor adapter

This adapter supplies libsystem_kernel transport for authenticated
selected-filesystem RPCs. Its original bounded operations remain private.
Separate default-OFF wrapper profiles are documented in `../readonly-open`;
their composed regular-read profile uses the negotiated delivery APIs described
below. Production activation, general descriptor routing, guest fork/exec
inheritance and unchanged sudo remain unqualified.

## Implemented boundary

`readonly_descriptor.c` keeps the acquired native kernel object through
classification and dispatch. Acquisition uses native `F_DUPFD_CLOEXEC` before
the status or classification RPC, so closing/replacing the original descriptor
number during either call cannot redirect the operation. The caller must use
the retained operand's `fd` for a successful native route, then release it.
There is no descriptor-number cache or server development handle. Operands are
single owners and must not be copied, concurrently mutated or independently
closed by the caller.

An error is terminal, including admission, permission, lifetime, unsupported
feature and communication failures. Only the explicit successful `NATIVE` result
permits native dispatch. The matching classifier conservatively refuses every
unknown FIFO object, regardless of its read/write endpoint flags; it cannot
establish an ordinary pipe's provenance in this slice. The later typed
owned-pipe classifier is separate; its positive admission does not change this
original classification contract.

The adapter checks the existing status operation for the required capabilities
before invoking an appended RPC. It does not cache admission. Its private open
accepts 1..4095 absolute path bytes without a terminator or embedded NUL. It
adopts only a received close-on-exec lease that the server classifies as managed.
It publishes recorded kind, UID, GID, mode, size, link count and content revision,
not native pipe attributes or a fabricated Darwin `stat` structure.

`darling_readonly_open_absolute` retains the original Follow operation and its
existing capability requirements. The separately negotiated
`darling_readonly_open_absolute_policy` accepts only the private Follow and
Reject values. It requires the added `OPEN_POLICY` capability before invoking
the appended RPC. Reject returns the server's final-symlink `ELOOP` refusal;
prefix symlinks still follow the existing resolver policy. An unknown policy
returns `EINVAL` before inspecting path storage or sending an RPC. Both entries
share path validation, lease classification, close-on-exec verification and
ownership cleanup. This original policy entry adds no public flag parsing or syscall routing.

The generated bounded open requires an explicitly available atomic close-on-exec
receive hook. Providers without the hook refuse before sending the request.
The XNU provider opts in through a narrowly scoped wrapper using native
`MSG_CMSG_CLOEXEC`. Its ordinary RPC wrapper still receives with flags zero.
The existing S2C handling body is shared unchanged; the push-reply acknowledgment
implementation is untouched. New descriptor adoption verifies the native
close-on-exec flag and closes a nonconforming reply instead of attempting a
racy `F_SETFD` repair. Received-descriptor rejection and exact rights validation
remain responsibilities of the matching generated transport.

Sequential read, positional read, signed seek, recorded description and
file-status flags delegate to one server-owned description. An alias has no
client-owned cursor. Each read is one RPC of at most 4096 bytes; it never loops
or retries a completed or failed operation. Reply bytes and status tuples are
staged before publication. Read-at leaves the shared cursor untouched. The
supported BSD file-status conversion is exactly read access plus optional
`O_APPEND`; it never returns the native pipe's `O_WRONLY` flag or changes its
native file-status/descriptor flags. Other status semantics are refused.

All private errors are negative Linux errno. Public wrappers must perform the
existing Darwin errno conversion when they are eventually integrated. The
original functions require valid internal memory. The explicitly named
`darling_readonly_read_at_guest` entry point below accepts a guest destination.
A server operation can commit before a reply is lost; an adapter error does not
promise that a sequential cursor or file-status mutation was rolled back.

## Bounded positional guest delivery

`darling_readonly_read_at_guest` keeps the operand in trusted internal storage
and accepts an arbitrary destination address for guest data. It validates the
managed operand, the nonnegative offset and the existing 4096-byte request
limit, then performs exactly one authenticated positional source operation.
Zero count still performs that source admission; an empty operand, invalid
offset or refused source does not become successful because no bytes were
requested.

Only after a successful bounded reply does it call the lower common
`darling_copyout_counted` primitive with the actual returned byte count. Source
errors and malformed replies leave guest storage untouched. Zero bytes and EOF
do not access the destination. A positive short copy returns exactly the number
of bytes delivered; a copy that delivers none reports its negative Linux errno.
The operation does not pre-probe guest mappings, repeat the source request,
retry a failed copy, fall back to a native descriptor read, or roll back a
changed destination prefix. It leaves the shared server cursor and flags alone.

This is a private positional-delivery contract. Public `pread` width,
partial-fault and cancellation behavior remain unqualified. There is no new
sequential guest-delivery entry point: a copy after an already committed server
cursor cannot establish the correct public sequential result. Public syscall
wrappers and the paused acknowledgment path remain unchanged. The
[common memory contract](../user-memory/README.md) records these boundaries and
the native copy controls.

## Dormant guest pathname acquisition

`darling_readonly_open_absolute_policy_guest` accepts a guest string pointer,
the trusted caller's actual native page size and the existing explicit final
symlink policy. Operand and metadata storage remain trusted internal memory.
The entry validates its internal arguments, then uses the common
`darling_copyinstr` helper to acquire a bounded NUL-terminated string before any
RPC. The existing 4096-byte private capacity includes NUL; it does not declare a
new public Darwin `PATH_MAX`.

Empty guest strings return negative Linux `ENOENT`. Inaccessible or incomplete
strings return `EFAULT`, and a missing terminator within capacity returns
`ENAMETOOLONG`. Relative names retain this private adapter's `EINVAL` refusal.
Native errors are terminal without retry or native-open fallback. After capture,
the existing policy negotiation, absolute open and close-on-exec descriptor
adoption handle the same trusted byte sequence. Failed acquisition performs no
RPC or descriptor adoption and leaves operand/metadata outputs unchanged.

This original pathname entry adds no public open flags, relative directory anchors,
descriptor limits, exports or public wrapper activation. The existing trusted-path entry
points, including their private empty-input error, remain unchanged.

## Dormant managed open flag and limit admission

`darling_readonly_open_absolute_flags_guest` is only for a path already selected
by a future routing layer. It accepts the existing BSD flag constants for
read-only access with mandatory `O_CLOEXEC` and optional `O_NOFOLLOW`. Other
flags, including ordinary opens without CLOEXEC, are refused with private
negative Linux `EOPNOTSUPP` before guest copy or RPC. This deliberately narrow
subset is not a public `open` ABI; it avoids silently discarding flags or
promising inheritance before the exec/fork contract is qualified.

The helper delegates pathname acquisition and final-symlink policy to the
existing private adapter. It stages the received operand and recorded metadata
locally, then calls the existing `nofile_limit_exceeded` on the newly acquired
native descriptor. If refused, it closes only its unpublished native alias,
returns negative Linux `EMFILE`, and leaves caller outputs unchanged. It does
not promise that a previously admitted server lease is synchronously rolled
back. All earlier path, provider and classification failures remain terminal.
No public wrappers, relative routing, devices, guest close hooks or new limit
state are introduced. The host test uses an explicit limit-query seam over a
real native descriptor; actual guest RLIMIT state and the public syscall remain
unqualified.

## Focused controls

```sh
sh darling/tests/readonly-descriptor/run-host.sh /path/to/matching/darlingserver cc
```

The host test compiles the actual production C adapter with freshly generated
matching RPC declarations. Its controlled RPC peer exercises local failure and
malformed-result handling; real Linux descriptors establish the identity and
ownership observations. It covers replacement of the original descriptor
number during negotiation, terminal classification errors, unknown FIFO
objects, alias lifetime, shared-operation delegation, close-on-exec adoption,
unchanged caller outputs, bounded requests, no retry on interruption, and
file-status conversion distinct from native pipe flags. This is adapter evidence,
not execution of a Darwin syscall or of the actual Server.

The fixture includes the previous 131 checks and the new flag/limit-admission controls. Open-policy controls
cover legacy capability compatibility, negotiation before the appended call,
both explicit values, early invalid-policy refusal, terminal `ELOOP` and owned
reply cleanup with unchanged outputs. Guest delivery
controls use real native `process_vm_writev` calls and mapped, unmapped,
read-only and guarded destination pages. The controlled source peer supplies
only file contents and operation outcomes; it does not simulate successful
memory delivery. Controls cover positive short copies, source-before-copy
ordering, mapping changes during the source operation, source and delivery
refusals, malformed reply counts, zero-byte admission, EOF, bounds, unchanged
shared state, and no native read fallback or retry. A local host policy that
denies the native memory syscall leaves those real transfer checks failed.

Guest pathname controls exercise real copies from a readable page ending next
to a protected page, pathname mutation during capability negotiation, empty and
relative inputs, inaccessible and unterminated strings, exact capacity, and
terminal copy/refusal outcomes. The existing RPC peer verifies the captured
bytes and shared descriptor adoption. Failed copies leave its in-peer assertions
unreached, so a locally blocked run has fewer executed checks than a complete
native pass; those failures are retained rather than skipped.

The same production module can be linked into the native Server fixture using
its real generated RPC provider. It needs the normal emulation include mapping,
matching generated/server headers, the actual `src/common/user_memory.c` module,
`memcpy`, and the existing native syscall ABI
`linux_syscall(long, long, long, long, long, long, int)`. No replacement adapter
implementation or test-only dispatch abstraction is required. That join remains
a native fixture, with its own results and source inventory.

Optional memory controls use the same focused test:

```sh
READONLY_ADAPTER_SANITIZE=1 sh darling/tests/readonly-descriptor/run-host.sh /path/to/matching/darlingserver cc
```

The test is registered both in the ordinary emulation CTest list and its
standalone CMake project. Host controls require Linux x86_64. Generated headers
use system include paths as in the other XNU controls; an initial strict compile
using ordinary `-I` for them stopped on the generator's existing static
`always_inline` and unused-function warnings. Adapter diagnostics remain strict.

## Gates before a public adapter

- Complete public guest input/output-memory and partial-transfer semantics, including
  interruption, cancellation and the disposition of a committed operation
  whose reply or output copy fails. Private counted positional delivery is not
  a public sequential-copy or cancellation contract.
- Resolve guest descriptor limits, per-alias descriptor flags, close/dup2
  subsystem hooks, unsupported ordinary FIFO objects, and native/managed
  replacement in both directions. Native references kept for one operation do
  not qualify guest fork/exec inheritance.
- Define complete guest stat identity, timestamps, blocks, flags and both
  layouts. The recorded tuple intentionally supplies none of the missing fields.
- Integrate logical guest pathname routing, directory/relative anchors, public
  flags and devices before using this absolute regular read-only
  open as a public open/openat implementation.
- Cover vector reads and explicitly route or reject write, mapping, readiness,
  pathname queries, storage-control and descriptor export. Ordinary operations
  must not observe inert-pipe behavior as file semantics.
- Keep internal RPC, S2C and acknowledgment reads/closes on native paths so
  public file routing cannot recursively intercept its transport.

## Provenance

Implementation uses the existing Darling adapter/provider interfaces, the
matching internally documented server protocol and these public contracts:

- [Apple open documentation](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/open.2.html):
  final-symlink refusal with `O_NOFOLLOW` reports `ELOOP`. The private policy is
  preparatory; it does not accept or activate public open flags.
- [Apple syscall error documentation](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/intro.2.html):
  an empty pathname reports `ENOENT`; the open documentation also identifies
  invalid pathname addresses and excessive pathname lengths. The guest helper
  uses these error meanings while retaining its narrower private routing limit.
- [Apple dup documentation](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/dup.2.html):
  aliases share file offset and file-status state while descriptor close-on-exec
  is separate. The new private retained alias does not implement public dup.
- [Apple fcntl documentation](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/fcntl.2.html):
  descriptor flags are distinct from shared file-status flags.
- [Linux F_DUPFD/F_DUPFD_CLOEXEC documentation](https://man7.org/linux/man-pages/man2/F_DUPFD.2const.html):
  native duplication can establish close-on-exec at allocation.
- [Linux recvmsg documentation](https://man7.org/linux/man-pages/man2/recvmsg.2.html):
  `MSG_CMSG_CLOEXEC` sets close-on-exec when SCM_RIGHTS descriptors are received.
- [Linux process_vm documentation](https://man7.org/linux/man-pages/man2/process_vm_readv.2.html):
  fault-checked native copies return the transferred count, including a positive
  short prefix, without promising atomicity.
- [Apple read/pread documentation](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/read.2.html):
  positional reads leave the shared file offset unchanged. Public count and
  delivered-result requirements remain separate from this bounded private API.

The supported private subset is explicit; it does not infer undocumented Apple
behavior. No Apple binary inspection, restricted implementation source,
third-party implementation copying or new dependency was used.

## Dormant positional vector delivery

The internal readv-at helper snapshots at most 16 guest iovecs using the existing
counted native copyin. An incomplete capture or aggregate byte count above the
existing private 4096-byte read limit is refused before source admission. It
shares bounded reply validation with scalar reads and delivers that one positional
reply in vector order through counted copyout. Zero-length vectors are skipped;
EOF does not touch destinations. A later fault returns any positive delivered
prefix, and a short copy stops delivery without retry or native fallback. The
shared offset is unchanged. Vector mutation during RPC cannot redirect the
captured array. This is a private, bounded contract, not public IOV_MAX, preadv,
readv, cancellation or sequential-delivery semantics. It follows the public
[Apple readv contract](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/readv.2.html)
and the existing counted copy mechanism; no public wrapper is activated.

## Dormant regular-file metadata RPC

The adapter negotiates the appended capability before borrowing the retained
managed writer for a private scalar metadata reply. It validates availability,
identity, mode, owner sentinels and timestamps with the shared Server header,
then publishes the trusted tuple. Missing policy, absent birth and malformed
metadata remain distinct outcomes. The existing stat converter will check
Darwin layout widths; no public wrapper, guest copyout or fallback is enabled.

## Negotiated current-image delivery

The new `darling_readonly_read_guest` and `darling_readonly_readv_guest` adapters
require `GUEST_READ_DELIVERY` before sending either appended RPC. That capability
is advertised only while the Server has published its admitted initial-image
destination owner. One scalar or vector request returns the Server's actual
delivered count. These adapters neither copy file bytes locally nor acknowledge
a caller-reported count, and never replay a failed operation. Sequential cursor
ownership, transfer permission and publication/retirement checks remain with
the Server operation. The earlier bounded byte-reply APIs retain their private
4096-byte limit and original behavior.

Public delivery requests can exceed that old limit. Counts must fit the native
guest `ssize_t`; explicit offsets must be nonnegative; wrapped address ranges
are refused. Vector metadata is captured once with counted copyin into an owned
anonymous native mapping, without a libc allocator or descriptor allocation.
A short metadata capture returns `EFAULT` before file-data dispatch. A valid
request contains 1 through 1024 vectors, encoded as fixed little-endian 64-bit
address/length pairs in four canonical 4096-byte slices, in one RPC. Zero vectors
return `EINVAL` before metadata capture; one valid zero-length vector still
permits a zero-byte request. The mapping is released after success, refusal,
malformed response or transport failure.

Run the isolated adapter controls with:

```sh
sh darling/tests/readonly-descriptor/run-host.sh /path/to/darlingserver cc guest-read
```

The controls exercise the real adapter, native mapping ownership and descriptor
capture with a declared protocol peer and controlled metadata-copy provider.
They cover capability absence, large/full-width requests, scalar and vector
result bounds, all slice boundaries, metadata mutation, short/unavailable input,
aggregate overflow, address wrapping and cleanup. They supply no actual Server
delivery or guest-runtime qualification. The complete runner retains the older
provider controls unchanged.

The added contract follows the public
[read](https://man7.org/linux/man-pages/man2/read.2.html),
[pread](https://man7.org/linux/man-pages/man2/pread.2.html), and
[readv/preadv](https://man7.org/linux/man-pages/man2/readv.2.html) documentation,
plus the appended protocol's explicit bounds. The public vector count lower
bound follows Apple's archived
[read(2)](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/read.2.html)
contract; the upper bound follows `UIO_MAXIOV` in the target's `bsd/sys/uio.h`.
No external implementation code, undocumented platform quirk or new dependency
was used.

## Negotiated directory description adapters

The appended directory capability is separate from all previous masks and RPCs.
New open, relative-open/stat, descriptor-stat/cwd/path, typed-classification and
status adapters support admitted regular and directory descriptions without
changing the old regular-only providers. Typed replies are validated before
trusted outputs are published. Failed open/classification closes any unpublished
native lease; native CLOEXEC receipt remains mandatory. Relative input anchors
are captured by the single SCM_RIGHTS transport operation, avoiding a client
alias allocation before open returns its lowest free descriptor.

The pathname adapter accepts an absolute, exactly terminated reply of at most
1024 bytes including NUL and uses counted output. Protocol/refusal errors touch
no guest output; a short memory transfer reports EFAULT with its actual prefix.
Logical NONBLOCK and APPEND share the description; native descriptor flags stay
per alias. No directory data cursor or enumeration behavior is fabricated.

```sh
sh darling/tests/readonly-descriptor/run-host.sh /path/to/darlingserver cc directories
```

This focused mode compiles the actual adapter with generated declarations and
the declared peer in `directory-controls.inc`. It checks negotiation, exact
input selection, received-descriptor ownership, malformed route/kind/access,
typed metadata, flag replies, cwd errors and bounded pathname copyout. The
pathname copy provider is explicitly controlled in this mode; older provider
tests and their actual native memory behavior remain unchanged. It supplies no
Server authority, guest runtime, permission or production qualification.

Contracts use public POSIX [open](https://man7.org/linux/man-pages/man3/open.3p.html)
and [fstatat](https://man7.org/linux/man-pages/man3/fstatat.3p.html), Apple's
[fcntl](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/fcntl.2.html)
and [fchdir](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/fchdir.2.html),
the pinned public XNU bounds, and the new explicit protocol fields. No external
implementation code was copied.

## Negotiated enumeration and filesystem metadata

`DIRECTORY_ENUMERATION` is negotiated before the four appended operations.
The directory adapter carries layout, full-width capacity and destination/base
addresses in one request; no local copy or caller-reported progress commits a
cursor. Successful counts must fit the request, the 64KiB operation bound and
the complete-record alignment. Cookie queries/restores validate reply width and
exact restore position. Refusals and malformed replies are terminal, with no
native fallback or retry. Server retains responsibility for kind, issued-cookie
membership, actual destination ranges, publication ordering and shared position.

The typed statfs adapter captures no native mount information. It validates
explicit availability, the required logical identity/flags/names, zero absent
fields, and exact NUL-terminated bounded strings before publishing trusted
metadata. Public legacy/wide projection and counted output are provided by the
separately gated wrapper layer.

```sh
sh darling/tests/readonly-descriptor/run-host.sh /path/to/darlingserver cc enumeration
```

This mode checks the real adapter and generated declarations with the controlled
peer in `enumeration-controls.inc`: absent capabilities, layout/count/base-range
checks, full-width requests, malformed results, cookie validation, all metadata
availability/name failures, terminal error handling and retained-operand cleanup.
It does not supply Server-owned memory delivery or qualify a guest runtime. The
previous directory, regular-read, pipe and native provider modes remain intact.

Provenance: public Apple
[getdirentries](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/getdirentries.2.html)
and [statfs](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/statfs.2.html)
contracts, pinned public ABI widths and the explicit appended protocol. No
external implementation or restricted source was copied.

## Ordinary executable preparation

`./run-host.sh /path/to/darlingserver cc exec-prepare` runs only the new
preparation adapter controls. The new helper in the existing adapter receives real native
descriptors from a controlled RPC peer and checks ownership, read-only access,
all required memfd seals, actual size, bounded replies and cleanup on errors.
This uses no guest-memory model and runs no executable. It does not establish
server admission, exec checkout/completion, descriptor inheritance or a public
`execve` route. The internal preparation helper leaves those existing gates
unchanged and creates no attempt identity.

The peer deliberately does not model image admission or Mach-O parsing; those
belong to the Server. The checks follow the internal preparation protocol and
the native descriptor/seal contract already used for retained image sources.
