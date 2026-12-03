# Held ancestors in owned pathname resolution

This ordinary-host fixture compiles the complete production
`vchroot_userspace.c` and name-equivalence sources. It calls
`vchroot_resolve()` against private native files and directories. The actual
native syscall runs before each scheduled rename/replacement; no successful
filesystem lookup or metadata result is fabricated. Two explicit `EIO`
injections exercise cleanup after selecting an object or link.

The prior compatibility walk inspected accumulated pathnames, read links by
pathname, and opened the completed pathname again. Its relative fast path
also converted the caller's directory descriptor or cwd into a pathname.
Renaming an already selected ancestor, base, link, or final object could
therefore redirect a later lookup to a replacement object.

## Implemented boundary

Owned resolution duplicates a relative directory descriptor, or opens the
current native directory, before deriving its diagnostic name. It retains an
operation-owned guest-root descriptor across fast-path fallback and absolute
guest-link expansion. The compatibility walk then selects each component with
`openat()` relative to the held parent and inspects that same selected object.
Case matching opens `.` relative to the held parent, and opens the matched
name before deciding how to treat it. A selected symlink is read with
`readlinkat(link_fd, "", ...)`; both reads of a long target use the same link.
The final descriptor is transferred to the caller. Its diagnostic pathname is
never reopened to obtain the result.

Existing explicit host exports and the native consuming follow for
`/.nofollow/` remain. Native proc descriptor links select their native object
directly. `.` and trailing slashes retain native directory/search checks;
`..` cannot erase an earlier missing component, non-directory, or search
denial. Guest-root parent clamping also recognizes the selected root's native
identity. A native directory whose name merely shares the configured prefix
text is outside that prefix; its absolute symlinks retain native semantics.

Only the existing-object API owns this walk. `vchroot_expand()` remains a
pathname-only interface, including its existing missing-path behavior for
creation callers. Existing open/create/access adapters have not been migrated
to a new authority service by this change.

## Controls

Run as an ordinary Linux x86_64 user:

```sh
python3 darling/tests/vchroot-ancestors/run-host.py
python3 darling/tests/vchroot-ancestors/run-host.py --sanitize
python3 darling/tests/vchroot-ancestors/run-host.py --baseline 25f43c3bf5ae3bbc837f00470883e3bafe9e48b1
```

`--baseline` reads the production source and supporting header/name-equivalence
files from that revision without changing any checkout or reference. The
fixture is unchanged between the before and after runs. Each execution has a
12-second process alarm and a 20-second driver timeout. Compilation is bounded
separately. The standalone CMake project and the normal emulation registration
expose the same `xnu_vchroot_ancestor_resolution` test with a 60-second limit.
The sanitizer option uses AddressSanitizer and UndefinedBehaviorSanitizer;
its default disables LeakSanitizer for executor compatibility. Descriptor
lifetime is checked directly.

The controls cover:

- Selected ancestor replacement, including case-insensitive child lookup.
- Relative directory and cwd replacement after reading the diagnostic name,
  including reuse of the caller's original directory-descriptor number.
- Symlink replacement before reading its target, final nofollow replacement,
  and replacement between the short and full reads of a long link target.
- Final-object replacement during component selection.
- Guest-root replacement after a successful native fast lookup whose
  diagnostic path is then rejected and falls back to compatibility resolution.
- A case-matched absolute guest symlink, guest-root parent clamping, missing
  and non-directory ancestors, `.`/trailing slash requirements, and native
  search denial by a directory owned by the ordinary fixture user.
- Prefix-name sibling classification for existing native link semantics.
- Explicit selected-object/readlink failures, descriptor release, close-on-exec
  and `O_PATH` flags, and unchanged native owner/group/mode identity.

These are host controls. They do not execute a Darling guest or qualify
installation provenance, guest permissions, credential transitions, sudo/PAM,
package delivery, or a full integration composition. Earlier failing guest
observations remain failing.

## Scope of the next filesystem authority step

This walk preserves selected objects across pathname replacement. It is not
an atomic namespace snapshot and is not a confinement boundary. Native `..`
follows the held directory's current parent; concurrent directory moves can
change that relationship. Diagnostic paths, native ownership, and the mere
possession of these descriptors are not sufficient proof that an object is
guest-managed or that a guest credential may access it.

The follow-on should place authority in the server's filesystem-object layer,
alongside the existing server-owned credential snapshot. It must resolve or
validate a held namespace relationship from a trusted installed root, apply
guest search permission at every applicable ancestor, and bind the resulting
decision to the same final object consumed by the operation. A caller-supplied
pathname or classification bit is not authority. The installed guest UID,
GID, and mode records remain explicit inputs protected by the existing
trusted-lower native-ownership precondition. Native checks remain constraints;
their ownership fields must not become a stat-only guest remapping.

Creation, rename, unlink, hard links, copy-up, and restart need the same object
metadata authority and transactional persistence before those operations can
share the decision. A migration must therefore preserve existing held-object
stat/mutation behavior and negative controls, add creation provenance and
alias persistence, then route open/access/metadata operations through that
common server contract. This resolver change supplies object continuity for
that work; it does not activate a partial guest authority model.

## Public contracts

The implementation uses public Linux interfaces, not external implementation
code:

- [open(2)](https://man7.org/linux/man-pages/man2/open.2.html): directory-relative
  lookup, `O_PATH`, `O_NOFOLLOW`, and descriptor identity across rename.
- [readlink(2)](https://man7.org/linux/man-pages/man2/readlink.2.html): empty-path
  `readlinkat()` on an `O_PATH | O_NOFOLLOW` link descriptor and truncation rules.
- [path_resolution(7)](https://man7.org/linux/man-pages/man7/path_resolution.7.html):
  relative starting directories, component search failures, `.`/`..`, and
  trailing-slash directory requirements.

The guest-root/host-export and nofollow-prefix semantics are the repository's
existing compatibility behavior, exercised by the unchanged held-object
metadata and pathname-equivalence controls. No new undocumented Apple quirk
or ownership translation is introduced.
