# Basic getattrlist metadata

The fixture checks the public `getattrlist(2)` attribute-buffer contract for
`ATTR_CMN_OWNERID`, `ATTR_CMN_GRPID`, and `ATTR_CMN_ACCESSMASK`, including the
descriptor form, field order, lengths, and combinations with existing fields.
Its source is `../getattrlist-basic-metadata.c`, which also builds directly
against Darling's source SDK for guest testing.

Contract sources: the matching [public getattrlist manual in the fork](https://github.com/burdettadam/darling-xnu/blob/0ad86bde13f5dad1e2f206be48f75a502f030c3a/bsd/man/man2/getattrlist.2),
[Apple's archived manual](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/getattrlist.2.html),
and the public `sys/attr.h` declarations. The implementation and fixture are
independently written from that contract; no restricted source was used.

Run the host test with `sh run-host.sh [cc]`. Set
`GETATTRLIST_METADATA_SANITIZE=1` to add address and undefined-behavior
sanitizers. A standalone CTest registration is also provided:

```sh
cmake -S . -B /tmp/darling-getattrlist-test
(cd /tmp/darling-getattrlist-test && ctest --output-on-failure)
```

The host test compiles the actual `getattrlist`, `getattrlistat`, and
`fgetattrlist` syscall adapters, the errno converter, and the existing native
test mode of the production path resolver. Linux syscalls run against real
temporary files; the host ABI shim supplies only public attribute types and
constants. The fixture checks both request forms against native owner, group,
and mode values. It does not replace the attribute implementation with a
behavioral model.

This host boundary does not exercise Mach-O syscall dispatch, guest libc,
server credentials, or volume services. Unexpected volume-service calls
abort. Guest runs compare ownership between the two attribute request forms;
Darling's existing `stat` ownership presentation differs from the native
metadata already used by `getattrlist`. Both forms must retain the same data
source. The guest compares the valid permission bits of the access mask with
`stat`; object type is checked independently. The host also checks the full
native mode value to pin the unchanged production metadata source.

A separate, labelled synthetic stat input supplies distinct UID, GID, and
mode values through the native syscall boundary. It exercises the same
production adapters and catches field swaps even when the host's UID and GID
are equal. This supplementary check does not modify file ownership or process
credentials; the ordinary file tests always use unmodified native stat data.

## Held-object queries

The path adapters now bind once through the existing `vchroot_resolve` API.
The descriptor adapter duplicates its borrowed descriptor with
`F_DUPFD_CLOEXEC` before reading fields. Both forms pack their record from that
held object and release it on success or failure. Rename, unlink, filename
replacement and reuse of the original caller descriptor cannot redirect later
fields. NULL/overlong paths go through the same checked preparation as
stat/open/access/chmod. Failure to obtain a descriptor is returned without a
pathname fallback.

Native stat, statx birth time, BSD flags, effective user access, directory
count, full path, FinderInfo and resource-fork length use the held reference.
`O_PATH` avoids opening pipes/devices for I/O or adding a read requirement just
to retrieve metadata. Linux rejects `fgetxattr` on `O_PATH`, so regular files
and directories use their live `/proc/self/fd` reference after that rejection.
This retains native xattr permission checks. Linux user xattrs do not apply to
symlinks or special files, and their proc-fd reference is never followed to
substitute another object's user xattrs. Descriptor-statfs observations are
also bound; mount-name/options/volume-name lookup remains path based as
described in [shared pathname operations](../shared-path-operations/README.md).

The existing owner/group/mode values are unchanged. Metadata values may change
between reads; this is one **object**, not one atomic metadata/credential
snapshot. The compatibility resolver's intermediate pathname walk and its
cwd/dirfd-to-path conversion remain unpinned. This fixture establishes neither
guest ownership authority nor guest access/open/mutation policy, installation
admission, persistent object identity, or privileged exec.

The host fixture adds 54 controls over actual query bodies. It interleaves
rename or unlink plus replacement both immediately after binding and after the
native stat call, with fast resolution allowed and with the compatibility walk
forced. A separate control replaces the caller's descriptor immediately after
its duplicate is obtained. The records retain the original object's native
metadata, birth time when available, user-access result, BSD flags, FinderInfo
and resource length; an independent later lookup observes the replacement.
Further controls cover held-directory counting, full-path identity, symlink
xattrs, untouched borrowed flags/offset, guarded path bounds, metadata/packing
errors, injected pin/resolver allocation errors, one release, no pathname
fallback and unchanged native descriptor count.

The existing 42 labelled scalar-input checks and 2,779 native metadata checks
remain intact. The held-object controls compare the full requested record
against a native reference to the original object, rather than supplying a
mock metadata implementation. Native `EIO` and descriptor-allocation failures
are injected only at their named boundaries. These controls do not execute
volume services, guest Process snapshots, Mach-O dispatch or mounted overlays.

In the selected read-only profile, `ATTR_FILE_LINKCOUNT` comes from the
same checked stat record as ownership and file ID. The public
[`getattrlist(2)` contract](../../../bsd/man/man2/getattrlist.2) defines
this as the file's `st_nlink`. The packing test uses a count of two and
checks both path and descriptor results. A request that also needs a native
resource fork must still fail without touching the output.
