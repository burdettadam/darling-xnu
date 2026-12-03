# Shared pathname preparation and native access operations

The actual `openat`, `faccessat`/`access`, `fchmodat`, `fstatat`, and
`getattrlist` paths now prepare their pathname with `vchroot_prepare`. The
helper rejects NULL and a name that cannot fit the existing 4096-byte resolver
buffer before copying. Failed preparation leaves its output untouched. It
preserves empty names for the resolver to reject and stores the already
translated directory descriptor plus the operation's existing final-link
choice. It does not probe arbitrary pointer validity, change guest owners,
decide access, or replace the resolver's compatibility walk.

`faccessat` previously sent a fourth argument to the raw Linux `faccessat`
syscall. That ABI accepts only three arguments, and the generic AT converter
also discarded `AT_EACCESS`. The adapter now validates its own documented
mode/flag combinations. Flagless calls keep the old three-argument syscall;
`AT_EACCESS`, `AT_SYMLINK_NOFOLLOW`, and their combination use `faccessat2`.
When the required native syscall returns `ENOSYS`, the adapter reports Darwin
`ENOTSUP` instead of silently changing the requested operation.

The access operation retains a pathname, including native ancestor search
checks. It does not replace an access check with a final-descriptor-only check.
The real/effective distinction here is the **native backing** distinction;
server-authoritative guest credential authorization remains outstanding. No
guest groups, host-owner projection, installed guest values, or privileged
native access are inferred by this change. Unsupported restrictions such as
`AT_SYMLINK_NOFOLLOW_ANY`, `AT_RESOLVE_BENEATH`, and `AT_UNIQUE` are rejected
instead of silently discarded.

## Object metadata integration

The associated `getattrlist` change uses one held object for the inode fields,
birth time, BSD flags, native effective user access, directory entry count,
FinderInfo, resource-fork length, and descriptor path. A pathname request
resolves once; a descriptor request pins its borrowed descriptor once. It
retains the existing native owner/group/mode source. See the expanded
[metadata controls](../getattrlist-basic-metadata/README.md).

`guest_mount_statfs_fd` obtains native filesystem fields and the device part of
the reported filesystem ID from the held object. Mount names, mount options,
synthetic volume flags and the volume-name service still use the existing
path-based mount-description layer. This is not an atomic mount-table snapshot
or a new mount authority. The caller retains its descriptor throughout the
call. The ordinary `guest_mount_statfs(path)` API remains available.

These are production input and object-continuity improvements. They do not
implement the complete common guest ownership/access/open/creation/mutation
interface, atomic ancestor traversal, persistent identity, installation
admission, prefix migration, or set-ID activation.

## Contract sources

This independently written implementation uses the public contracts:

- [Darwin access/faccessat manual in this source](../../../bsd/man/man2/access.2):
  real IDs and supplementary groups, effective-ID selection, final no-follow,
  invalid modes and pathname errors.
- [Linux access(2)](https://man7.org/linux/man-pages/man2/access.2.html):
  the three-argument raw ABI, `faccessat2`, its flags and ancestor search checks.
- [Linux open(2)](https://man7.org/linux/man-pages/man2/open.2.html):
  descriptor identity, `O_PATH`, `O_CLOEXEC`, directory-relative opens and
  final symlink/exclusive creation behavior.
- [Linux xattr(7)](https://man7.org/linux/man-pages/man7/xattr.7.html):
  native user-xattr permissions and the regular-file/directory restriction.
- [Linux statfs(2)](https://man7.org/linux/man-pages/man2/statfs.2.html):
  descriptor-based filesystem observations.

No restricted Apple implementation or new undocumented Darwin behavior was
used. Existing final-link compatibility limitations remain in the common
resolver, except that unsupported faccessat restrictions are now rejected.

## Focused native controls

Run from this directory:

```sh
sh run-host.sh /absolute/path/to/matching/darlingserver [cc]
```

The driver compiles the complete production open/access/chmod adapters,
open-flag converter, AT converter, errno conversion, resolver and name
equivalence code. The native fixture supplies cancellation, descriptor-limit,
thread-cwd and non-BPF boundaries; unexpected console/BPF calls fail. The
described cancellation control covers entry-point selection, not the full
guest signal/cancellation runtime. Ordinary file syscalls execute in the real
kernel. Only explicit `faccessat2` unavailability is injected.

The native caller must be ordinary, so a missing search permission really
denies traversal. The 110 controls cover every documented access mode and
flag combination, exact native syscall/flag selection, dangling symlinks,
unsupported modes/restrictions, unavailable `faccessat2`, relative and absolute
directory-descriptor behavior, ancestor-search denial, ordinary open/create,
exclusive creation through a symlink, CLOEXEC, ordinary chmod, and the
cancelable entry point. Guard pages bound the unterminated 4096-byte pathname
cases; a separate 4095-byte input proves the preparation limit itself.

Six descriptor-statfs controls compile complete, unmodified production bodies
for `guest_mount_statfs_fd`, `statfs_linux_to_bsd64` and its flag converter. The
mount-description boundary is deliberately synthetic and does not supply mount
authority. The controls show that an unlinked native `O_PATH` reference still
supplies native filesystem/device fields, the invalid-descriptor error precedes
description, description errors propagate, and the borrowed descriptor stays
open. This is component evidence, not a full guest build or mounted-overlay
qualification.

`SHARED_PATH_SANITIZE=1` enables address/undefined-behavior sanitizers. The
fixture has a 15-second alarm; CTest has a 60-second limit. Its standalone
registration is `xnu_shared_path_operations`:

```sh
cmake -S . -B /tmp/darling-shared-path-build \
  -DDSERVER_SOURCE_DIR=/absolute/path/to/matching/darlingserver
ctest --test-dir /tmp/darling-shared-path-build --output-on-failure
```

Observed locally with GCC 14.2.0 on Linux x86_64: 110 pathname/access controls
and six held-statfs controls passed. The same controls passed with ASan/UBSan
and leak detection disabled. These results do not distinguish native real and
effective IDs by changing process identities; they verify the exact syscall
flag and compare all combinations against the real kernel under the available
ordinary identity.
