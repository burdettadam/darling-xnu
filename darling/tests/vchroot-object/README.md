# Held-object metadata after vchroot resolution

`vchroot_resolve(args, final_flags)` returns an owned native `O_PATH | O_CLOEXEC`
descriptor or a negative Linux errno. The existing pathname-only expansion API
remains available to its other callers. This increment connects the new result
to `stat`, `stat64`, `lstat`, `lstat64`, `fstatat` and `fstatat64`.

The admitted `openat2` fast path transfers the descriptor it already opened.
The compatibility component walk now selects components relative to held
parents and returns its selected object (see the separate
[`vchroot-ancestors` controls](../vchroot-ancestors/README.md)). Native stat information and BSD
flags then come from that held object; a subsequent rename, unlink or filename
replacement does not redirect either query to the replacement. Every adapter
releases the descriptor once, including when native stat fails.

These metadata controls exercise identity binding after resolution. The
additional ancestor controls cover replacement during owned resolution, but
neither establishes an atomic namespace snapshot or guest authorization.
Mutable stat fields and xattrs are also not one atomic snapshot. The original
source object can change while its descriptor remains open.

## Compatibility and authority boundary

The default legacy prefix maps the launcher's own non-root Linux IDs to one paired
guest credential snapshot. Foreign native owners retain their Linux IDs. Each root field retains its namespace translation.
With DARLING_MANAGED_PATH_STAT enabled, the conversion instead reports
the held object's backing IDs until a bound guest owner is available.
Neither fallback establishes trusted image origin,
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
  policies differ, the owned API uses the consuming operation's native policy
  to select the final object relative to the held parent. It does not reopen a diagnostic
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
BSD-flags helper comes from the production header. The driver extracts the
owner helper, stat conversion and flag-setting functions from `common.c`.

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

The controls cover:

- Legacy prefix mapping with a single paired credential read.
- Managed native UID/GID projection without reading caller credentials,
  including independent owner/group translation and preservation of high-bit
  IDs in both stat layouts.

- Creation times for wide-inode queries on both resolver paths. Compare seconds
  and nanoseconds with Linux statx on the selected file. If the syscall is
  unavailable or the result lacks STATX_BTIME, require zero in both fields
  as specified by [Darwin stat(2)](../../../bsd/man/man2/stat.2).

- Both admitted native fast resolution and the forced compatibility walk,
  through all six metadata entry points.
- Absolute and relative guest symlinks, a symlink in an ancestor, dangling and
  looping links, hard-link identity, case lookup, parent components, per-thread
  and native cwd, ordinary and `O_PATH` dirfds, and explicit host exports.
- Native `/proc/self/fd` pipe magic links with final follow and nofollow,
  without opening the pipe for reading.
- Native owner conversion, public input errors, invalid-flag precedence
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
| Standalone registered `xnu_vchroot_object_metadata` | 1/1 passed, 0.91 seconds |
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

## Integrated compiler registration correction

Candidate 16, CI run `46993310878` / job `143865865571`, used XNU
`bcf98d81d4448ff867017d0b255425fbf9101a22`. Its host suite passed 142 of
143 tests; this test failed before its native assertions ran:

```text
FAIL: vchroot metadata driver: [Errno 2] No such file or directory: '-D_GNU_SOURCE'
```

The integrated emulation CMake registration passed `--cc ""` when `HOST_CC`
was unset or empty. That explicit empty value displaced the Python driver's
existing `CC_FOR_BUILD`/`cc` default. Splitting it yielded no compiler arguments,
so the first compile flag became the attempted executable. The earlier
standalone registration had found a compiler with `find_program`, and its
successful result did not exercise this integrated configuration.

The integrated registration now omits `--cc` when `HOST_CC` is unset or empty.
A nonempty override is still passed as one unchanged argument, including any
compiler options in that string. The driver, production sources, native
assertions, warnings, timeout, and `FAIL|BLOCKED` gate are unchanged.

Local controls extracted the actual integrated metadata registration and its
Linux x86_64 guard into a minimal CMake project. They did not use the standalone
`find_program` path. The pre-change block from `bcf98d81` reproduced the exact
CI error with both unset and explicitly empty `HOST_CC`; each CTest returned 8.
The corrected block produced these results with GCC 14.2.0:

| Integrated configuration | Observed command and result |
|---|---|
| `HOST_CC` unset; `CC_FOR_BUILD` unset | No `--cc`; default `cc`; 335/335 checks and CTest 1/1 passed, 1.17 seconds |
| `HOST_CC` explicitly empty; `CC_FOR_BUILD` set | No `--cc`; the supplied wrapper recorded all nine real compiler invocations; 335/335 checks and CTest 1/1 passed, 0.95 seconds |
| `HOST_CC=/usr/bin/cc -DVCHROOT_HOST_CC_OVERRIDE=1`; unusable `CC_FOR_BUILD` | The entire nonempty override remained one CTest argument and took precedence; 335/335 checks and CTest 1/1 passed, 0.88 seconds |

These are local executions through the actual registration block, not a new full
integrated build or guest CI result. Sanitizers were not rerun for the CMake-only
correction; the earlier sanitizer result above remains scoped to that fixture
run.

To stage the historical and corrected integrated blocks without moving the
checkout, run from this XNU component:

```sh
registration_work=$(mktemp -d)
python3 -B - "$registration_work" <<'PY'
from pathlib import Path
import subprocess
import sys

root = Path.cwd()
emulation = root / "darling/src/libsystem_kernel/emulation"
relative = "darling/src/libsystem_kernel/emulation/CMakeLists.txt"
old = subprocess.run([
    "git", "show", "bcf98d81d4448ff867017d0b255425fbf9101a22:" + relative
], check=True, capture_output=True, text=True).stdout
guard = 'if(CMAKE_HOST_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_HOST_SYSTEM_PROCESSOR STREQUAL "x86_64")\n'
for name, source in (("before", old), ("after", (root / relative).read_text())):
    start = source.rindex(guard, 0, source.index("add_test(NAME xnu_vchroot_object_metadata"))
    end = source.index("\n\tadd_test(NAME xnu_ownership_inputs", start)
    project = Path(sys.argv[1]) / name
    project.mkdir()
    (project / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.13)\n"
        "project(vchroot_integrated_registration NONE)\nenable_testing()\n"
        'set(CMAKE_CURRENT_SOURCE_DIR "' + str(emulation) + '")\n'
        + source[start:end] + "\nendif()\n")
PY

for compiler_state in unset empty; do
    set --
    if [ "$compiler_state" = empty ]; then set -- -DHOST_CC:STRING=; fi
    cmake -S "$registration_work/before" -B "$registration_work/before-$compiler_state" "$@"
    registration_status=0
    env -u CC_FOR_BUILD ctest --test-dir "$registration_work/before-$compiler_state" \
        -R '^xnu_vchroot_object_metadata$' -V || registration_status=$?
    test "$registration_status" -eq 8
    cmake -S "$registration_work/after" -B "$registration_work/after-$compiler_state" "$@"
    env -u CC_FOR_BUILD ctest --test-dir "$registration_work/after-$compiler_state" \
        -R '^xnu_vchroot_object_metadata$' -V
done

cmake -S "$registration_work/after" -B "$registration_work/after-override" \
    '-DHOST_CC:STRING=/usr/bin/cc -DVCHROOT_HOST_CC_OVERRIDE=1'
CC_FOR_BUILD="$registration_work/must-not-run" \
    ctest --test-dir "$registration_work/after-override" \
        -R '^xnu_vchroot_object_metadata$' -V
rm -rf "$registration_work"
```

## Provenance

The behavior and controls follow the public [Darwin stat manual](../../../bsd/man/man2/stat.2),
the Linux [open](https://man7.org/linux/man-pages/man2/open.2.html),
[stat](https://man7.org/linux/man-pages/man2/stat.2.html) and
[getxattr](https://man7.org/linux/man-pages/man2/getxattr.2.html) manuals, and the
existing Darling resolver/adapter contracts. The implementation and added
controls were written independently from those contracts and repository code.
No external implementation or restricted source was copied or translated.
