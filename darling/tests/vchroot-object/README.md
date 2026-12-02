# Held-object metadata after vchroot resolution

`vchroot_resolve(args, final_flags)` returns an owned native `O_PATH | O_CLOEXEC`
descriptor or a negative Linux errno. The existing pathname-only expansion API
remains available to its other callers. This increment connects the new result
to `stat`, `stat64`, `lstat`, `lstat64`, `fstatat` and `fstatat64`.

The admitted `openat2` fast path transfers the descriptor it already opened.
When the compatibility component walk is needed, it finishes its existing
expansion and binds the resulting object once. Native stat information and BSD
flags then come from that held object; a subsequent rename, unlink or filename
replacement does not redirect either query to the replacement. Every adapter
releases the descriptor once, including when native stat fails.

This is identity binding **after resolution**, not an atomic or
authorization-safe traversal of the component walk. Its intermediate name
lookups and cwd/dirfd-to-path conversion retain their existing behavior. Mutable
stat fields and xattrs are also not one atomic snapshot. The original source
object can change while its descriptor remains open.

## Compatibility and authority boundary

The shared stat converters are unchanged: they still report the querying
process's guest UID/GID. This patch does not establish trusted image origin,
guest ownership, an installation generation, access authority, a persistent
object key, or a filesystem metadata format. It changes no backend or mount
options. It does not implement the later common ownership/access/mutation
interface, and these controls do not qualify guest filesystem ownership or
privileged exec.

The owned result preserves the existing expansion policies for guest absolute
symlinks, final links, case lookup, per-thread/native cwd, directory descriptors
and explicit host exports. Two existing limitations remain explicit:

- `/.nofollow/` disables following the final link during expansion, but the
  consuming native operation still selects its own final-link policy. If those
  policies differ, the owned API completes the compatibility walk before binding
  with the consuming operation's policy. It does not reopen a diagnostic
  pathname after an admitted fast-path descriptor has been published.
- `AT_SYMLINK_NOFOLLOW_ANY` still only disables final-link following, and an
  empty path with `AT_FDONLY` still fails during expansion with `ENOENT`. This
  increment does not complete either contract or silently change their current
  behavior. The existing fast/walk symlink-depth difference also remains.

Invalid stat flags still undergo the old expansion first, so expansion errors
retain their precedence over `EINVAL`. A missing final object remains later than
invalid flags. Flags translated for other `*at` operations, such as
`AT_REMOVEDIR` and `AT_SYMLINK_FOLLOW`, remain invalid for stat. The `lstat`
wrappers now share `fstatat`'s existing bounded path copy.

Binding needs a native descriptor. Exhaustion returns the native allocation
error; the adapter does not fall back to a pathname metadata query. No readable
file open is introduced, including for pipes and unreadable objects.

BSD flags use the existing `darling_bsdflags_get_fd` helper. A native `fgetxattr`
on `O_PATH` returns `EBADF`; the helper then queries `/proc/self/fd/<held-fd>`.
This follows the live descriptor reference, not the mutable diagnostic filename.
The existing procfs dependency and zero-on-unavailable-xattr behavior are
unchanged. Symlinks and other non-regular/non-directory objects still report no
stored BSD flags.

## Actual-source controls

The driver compiles the complete current resolver and name-equivalence sources
using their existing native `TEST` mode. It separately compiles the complete
production stat/lstat/fstatat adapters, `common_at` and errno translation. The
BSD-flags helper comes from the production header. It extracts the complete,
unchanged stat conversion and flag-setting function bodies from `common.c`.

Host wrappers interleave operations after a resolver returns or after the native
stat call, and can inject a native metadata `EIO`. Otherwise the metadata
syscalls reach the real kernel. The controls use private native files, hard-link
aliases, symlinks, directory descriptors, pipes, xattrs and descriptor numbers;
they do not model a filesystem or substitute synthetic metadata results.

The native fixture substitutes per-thread cwd storage and guest UID/GID
observations. `guest-stat.h` provides storage for the actual converter's fields,
not the Darwin binary layout. Device-number conversion is an unused fixture
identity adapter for these regular/directory/link/pipe cases. These controls
therefore do not prove Darwin ABI layout, a running Process credential snapshot,
character/block-device conversion, full guest execution or mounted OverlayFS
behavior.

The 335 checks cover:

- Both admitted native fast resolution and the forced compatibility walk,
  through all six metadata entry points.
- Absolute and relative guest symlinks, a symlink in an ancestor, dangling and
  looping links, hard-link identity, case lookup, parent components, per-thread
  and native cwd, ordinary and `O_PATH` dirfds, and explicit host exports.
- Native `/proc/self/fd` pipe magic links with final follow and nofollow,
  without opening the pipe for reading.
- Existing guest owner conversion, public input errors, invalid-flag precedence
  and the explicitly retained compatibility limitations above.
- Rename or unlink plus filename replacement both immediately after binding and
  between native stat and BSD-flags observation. The helper must observe the
  real `O_PATH` xattr rejection and then read the held descriptor's xattr.
- One release on success and metadata failure, untouched output on failure, no
  flags lookup after failed stat, descriptor-number reuse at release, descriptor
  zero, real descriptor exhaustion and unchanged native descriptor count.

Unavailable xattr storage or an unavailable admitted fast path is reported as
`BLOCKED` with a failing exit, not as a passed control. The fixture is confined
to Linux x86_64. Its two native child controls have three-second alarms; the main
fixture has a fifteen-second alarm and the Python runner a twenty-second run
timeout. The CTest gate has a sixty-second limit. No mounts, native privileges,
installed runtime or arbitrary command execution are involved.

## Reproduction and observed results

Run from the XNU component checkout:

```sh
python3 -B darling/tests/vchroot-object/run-host.py --cc cc
ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 \
    python3 -B darling/tests/vchroot-object/run-host.py --cc cc --sanitize

baseline_status=0
python3 -B darling/tests/vchroot-object/run-host.py --cc cc \
    --baseline 982963053d716597ef27548d7cb6be2c42e36764 || baseline_status=$?
test "$baseline_status" -eq 1

cmake -S darling/tests/vchroot-object -B build-vchroot-object
ctest --test-dir build-vchroot-object -R '^xnu_vchroot_object_metadata$' --output-on-failure

sh darling/tests/vchroot/run-host.sh cc
sh darling/tests/ownership-inputs/run-host.sh ../darlingserver cc
```

The baseline option reads the pinned production bodies and resolver/errno
headers with `git show`; it does not move the checkout. The remaining supporting
headers are unchanged by this increment. The historical `lstat` body omitted a
`strcpy` declaration, so both builds receive the host's `string.h` declaration
without changing those bodies. Baseline-only absent-interface wrappers return
`ENOSYS` and produce explicit failures; they implement no replacement resolver.

Observed locally with native GCC 14.2.0 on December 2, 2026:

| Control | Result |
|---|---|
| Corrected actual-source fixture | 335 checks, 0 failures |
| Corrected fixture, ASan + UBSan | 335 checks, 0 failures |
| Exact `9829630` production baseline | 327 checks, 126 failures; exit 1 |
| Registered `xnu_vchroot_object_metadata` | 1/1 passed, 0.91 seconds |
| Existing `xnu_vchroot_paths` fixture | 52 descriptor checks and 1,105 comparisons passed; its three documented depth differences unchanged |
| Existing ownership-input fixture after cleanup allowance | 71 checks, 0 failures |

The baseline's 126 failed assertions concern lost identity or flags after
replacement, absent held-descriptor ownership/cleanup, descriptor zero and
exhaustion. They are not 126 separate defects. Its ordinary compatibility and
error controls pass. The current build has eight more assertions because its ten
direct owned-API checks replace the baseline's two explicit absent-API failures.

The existing ownership fixture initially rejected 19 new `close` calls in its
raw-syscall allowlist. Besides its forbidden-call assertion, retaining those
descriptors caused a later closed-dirfd check to observe a reused non-directory
descriptor. Adding only `SYS_close` restored all 71 assertions. Every native
ownership mutation remains forbidden by that allowlist. The new fixture
independently checks successful native release and absence of descriptor leaks.

LeakSanitizer was disabled for the constrained executor; the sanitizer result
does not qualify leak detection. The real descriptor-count and ownership
controls are separate evidence. Full matched-source build and guest CI remain
separate gates.

## Provenance

The behavior and controls follow the public [Darwin stat manual](../../../bsd/man/man2/stat.2),
the Linux [open](https://man7.org/linux/man-pages/man2/open.2.html),
[stat](https://man7.org/linux/man-pages/man2/stat.2.html) and
[getxattr](https://man7.org/linux/man-pages/man2/getxattr.2.html) manuals, and the
existing Darling resolver/adapter contracts. The implementation and added
controls were written independently from those contracts and repository code.
No external implementation or restricted source was copied or translated.
