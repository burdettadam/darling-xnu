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
