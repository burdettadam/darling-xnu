# Held metadata mutation controls

`xnu_metadata_mutations` compiles the actual chmod/chflags/setattrlist adapters,
their native metadata helper, and the actual virtual-root resolver. It makes
short, native operations in a private temporary directory as an ordinary Linux
caller. It neither builds Darling nor starts a guest or CI job.

```sh
python3 darling/tests/metadata-mutations/run-host.py --server ../darlingserver
ASAN_OPTIONS=detect_leaks=0 python3 darling/tests/metadata-mutations/run-host.py \
    --server ../darlingserver --sanitize
python3 darling/tests/metadata-mutations/run-host.py --server ../darlingserver \
    --baseline e39b5e105585acce056704e99ab84028bd4790b5
```

The baseline invocation is expected to fail. It compiles production code from
the named XNU revision against the current fixture and runs only the safe
regression subset. It does not execute guarded overlong inputs against the old
unbounded copies. The ordinary invocation requires every control to pass.
There is also a standalone CMake/CTest entry; configure this directory with
`DSERVER_SOURCE_DIR` pointing to the matching darlingserver source.

## Production behavior covered

Path operations prepare bounded inputs and retain `vchroot_resolve`'s object.
Descriptor requests duplicate their input once with close-on-exec. Native mode,
timestamp and BSD-flag operations continue using that owned descriptor. The
fixture replaces a pathname with a link to another real inode after binding,
after the mode classification, or after timestamp application; it also unlinks
the original and reuses a borrowed descriptor. Assertions examine both real
inodes, and descriptor counts cover success and injected failure cleanup.

`setattrlist` copies packed, potentially unaligned scalars into local storage,
checks all requested input fields before mutation, and applies access and
modification times in one native call. It still applies a requested mode in a
separate call. Unsupported symlink mode is rejected before timestamp mutation;
subsequent native permission or I/O failure can still leave a partial request.
There is no multi-attribute transaction or invented rollback.

`fchmod` and raw `utimensat(fd, NULL, ...)` handle ordinary descriptors. For
`O_PATH`, the helper tries the documented empty-path operations. On kernels
without those operations, a live proc-fd reference can update a held
non-symlink, including one renamed or unlinked after binding. It must not follow
a held symbolic link to another object. An unsupported symlink mode, or a
symlink timestamp update without native empty-path support, reports Darwin
`ENOTSUP`. The filesystem error translation deliberately distinguishes that
value from Darwin's socket `EOPNOTSUPP` value.

BSD flags keep the existing `user.darling.bsdflags` representation, set/clear
semantics and native user-xattr permission checks. The fixture tests native
write denial and refuses unsupported descriptor types. It does not claim BSD
immutable/append enforcement or complete guest flag privilege semantics.

The resolver controls use actual symlink targets longer than the old 511-byte
read and a 31-link chain. A target's truncated prefix names a different existing
object, so silently accepting truncated text fails the inode assertion. The
compatibility walk retains its small stack buffer for ordinary targets. A full
initial read uses one lazily mapped scratch area, bounded by the existing
symlink-depth limit and path capacity, for longer nested targets. The walk
releases that area on success and failure. It rejects a filled final readlink
buffer before terminating it. Controls inject allocation failure, read failure,
and a full readlink result and check cleanup. Expanded-path overflow reports
`ENAMETOOLONG`.

## Contract and provenance

This implementation was written from the existing Darling interfaces and these
public contracts; no external implementation was copied:

- Apple's [setattrlist manual](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/setattrlist.2.html)
  and the repository's `bsd/man/man2/setattrlist.2`: one named/open object,
  packed attributes, exact bitmap count, invalid buffers, valid descriptors,
  final-link policy and documented errors.
- Apple's [chflags manual](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/chflags.2.html)
  and `bsd/man/man2/chmod.2`: named/descriptor target identity, invalid descriptor,
  socket error, directory-relative chmod and final-link policy.
- Linux [chmod](https://man7.org/linux/man-pages/man2/chmod.2.html),
  [utimensat](https://man7.org/linux/man-pages/man2/utimensat.2.html),
  [open](https://man7.org/linux/man-pages/man2/open.2.html), and
  [proc_pid_fd](https://man7.org/linux/man-pages/man5/proc_pid_fd.5.html): native
  descriptor operations, `O_PATH`, permission checks, raw futimens ABI and
  proc-fd references. Chmod empty-path support requires Linux 6.6; utimensat
  empty-path support requires Linux 5.8. The fixture separately injects absence
  of each feature and verifies the older-kernel behavior with real inodes.
- Linux [readlink](https://man7.org/linux/man-pages/man2/readlink.2.html): the
  result is not NUL-terminated and a buffer-sized result may be truncated.

## Scope

These controls establish native target continuity and input/error handling.
They do not establish guest metadata admission, installation-origin provenance,
guest ownership or set-ID activation, saved-ID policy, or a filesystem-wide
credential decision. Existing native ownership restrictions remain in place.
The compatibility resolver's intermediate ancestors are still pathname-based;
holding its final object does not make the preceding walk atomic. Full held
ancestor capture and coherent guest search/access/open/mutation policy remain
separate work. ACL storage, ownership mutation, extended chmod semantics and
the paused libkqueue repair are outside this batch.

Native syscall fault injection is confined to the fixture boundary. Production
contains no test switch, runtime logging, diagnostics, or copied test policy.
