# Ownership-call input validation

This component repairs input validation in the existing `fchown`, `chown`,
`fchownat` and `lchown` adapters. It does **not** implement guest ownership or
authorize an ownership change. The guest file-identity suite's two unauthorized
ownership-change successes remain failures. No native ownership syscall is
enabled, and native metadata is not used as guest-root authority.

## Contract and implementation

The public [Apple ownership-call manual][apple-chown] requires invalid-descriptor,
missing-path and non-directory errors, and distinguishes `chown` following the
final symlink from `lchown` operating on the link. The [POSIX.1-2017 ownership
contract][posix-chown] additionally specifies relative-directory descriptors and
the standard `AT_SYMLINK_NOFOLLOW` option. Unchanged owner/group sentinels do not
remove the requirement for a valid target.

`fchown` now obtains errors from the existing `sys_fstat64`; `fchownat` uses
`sys_fstatat64` and the same resolver already used by other filesystem APIs.
Both use the explicit `darling_stat64_t` payload type so the caller's stack
storage matches the selected conversion routine on each guest architecture.
`chown` retains its existing delegation. `lchown` delegates with the no-follow
option, preserving the validity of a dangling symlink as the target.

Only flag zero and `AT_SYMLINK_NOFOLLOW` are accepted by `fchownat`. Other bits
return `EINVAL`. In particular, this change does not silently strip unsupported
`AT_SYMLINK_NOFOLLOW_ANY`, `AT_RESOLVE_BENEATH`, descriptor-only, or other extension
flags through the generic at-flags converter. Supporting an extension requires
its own documented semantics and tests. Empty paths return `ENOENT`; this API
does not enable an empty-path extension.

The old disabled Linux ownership implementations are removed from the edited
stubs. Valid requests still have the existing incomplete ownership behavior;
input validation is not evidence that ownership changed or that access was
authorized. Read-only filesystem handling, owner/group permission checks,
set-ID-bit clearing, timestamp changes, socket-specific `fchown` behavior and
complete fault-safe pathname copying remain outside this change. The existing
stat path's limitations remain visible: it reads pathname memory directly,
so the NULL-path assertion does not qualify arbitrary bad-address handling.
A path lookup also does not pin an
object against rename, close/reuse or a later operation.

## Host test boundary

Run the reusable fixture with:

```sh
sh darling/tests/ownership-inputs/run-host.sh cc
OWNERSHIP_INPUTS_SANITIZE=1 ASAN_OPTIONS=detect_leaks=0 \
    UBSAN_OPTIONS=halt_on_error=1 \
    sh darling/tests/ownership-inputs/run-host.sh cc
```

The fixture compiles the actual ownership adapters, actual `fstat`/`fstatat`
handlers, actual at-flag/dirfd conversion and actual Linux-to-Darwin errno table.
The existing resolver's native `TEST` mode performs real path resolution on
temporary files; no mount or elevated native identity is required. The stat
handlers issue real native stat/xattr-read syscalls. Their syscall fixture
rejects every other syscall and asserts that none was requested.

The stat payload is deliberately discarded by the implementation under test.
The fixture supplies no-op payload/flag converters, an inactive BPF hook and
minimal thread-local-working-directory storage. These boundaries do not qualify
Darwin stat layout, virtual ownership reporting, BPF devices, real guest TLS,
native assembly syscall entry, or complete pathname-copy faults. They do not
replace the actual resolver, actual stat error paths or actual errno mapping.

The assertions cover negative/closed descriptors; existing and absent targets;
null, empty and overlong names; non-directory components; final symlink follow
and no-follow behavior, including dangling and looping links; invalid relative
directory descriptors; absolute-path descriptor independence; current-directory
selection; rejected flags; and a valid held descriptor after the last unlink.
Native owner, group and mode remain unchanged throughout.

On a Linux x86_64 host, the standalone CMake project and full libsystem_kernel
build both register `xnu_ownership_inputs`. This native fixture currently uses
the x86_64 syscall interface. The standalone configuration and script reject
other hosts; the full build reports that this fixture is not registered there.
Absence of that test is not a pass or coverage for another architecture.
CMake/CTest 3.13 is supported:

```sh
cmake -S darling/tests/ownership-inputs -B build-ownership-inputs
(cd build-ownership-inputs && ctest --output-on-failure)
```

## Preserved results

At parent `bc58cffb9997de77076583f8a00b94192ca0ac16`, the new fixture completed
35 checks with 21 failed assertions and exit status 1. With this input-validation
change, the same 35 assertions passed under ASan/UBSan; standalone CTest 3.13.2
discovered and passed the fixture on an x86_64 Linux host. Other host architectures
have not been executed.
LeakSanitizer was disabled in this executor,
so this is not a leak-freedom claim.

The three changed production adapters also compiled without diagnostics to
Mach-O x86_64 objects using the recovered matching source SDK, clang 19,
`-target x86_64-apple-macos10.15`, `__DARWIN_ONLY_UNIX_CONFORMANCE=1`, the normal
`DARLING` definition, and `-Wall -Wextra -Werror`. This checks the actual headers
and explicit 64-bit stat types; it is not a linked or executed guest test.
An initial standalone compile omitted `DARLING` and failed on the private
thread-local key declaration already used by `lchown`; adding the normal build
definition resolved that missing prerequisite.

An initial fixture build failed because its native Linux stat headers collided
with the production Linux-stat layout aliases. The fixture now forward-declares
the discarded payload rather than including that layout. An initial CTest
invocation used `--test-dir`, unsupported by CTest 3.13, and found no tests; the
corrected invocation ran from the build directory. Neither attempt counts as a
behavioral pass.

The existing guest file-identity assertions are unchanged and remain required.
These host results do not qualify the guest syscall path, privilege boundaries,
filesystem authority, or unchanged upstream sudo replacement.

## Provenance

The change and fixture were independently written from the public contracts
linked here and existing Darling adapters/resolver. No external implementation,
restricted Apple source, disassembly, or corecrypto material was used. The
POSIX source used is the identified IEEE 1003.1-2017 reproduction, not a claim
about unverified later editions. No dependency, storage backend or native
privilege mechanism is added.

[apple-chown]: https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/chown.2.html
[posix-chown]: https://man7.org/linux/man-pages/man3/chown.3p.html
