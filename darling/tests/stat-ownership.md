# Stat ownership contract regression

This is an opt-in, currently failing guest integration regression. It is not a
completed production fix. The native-ownership implementation was withdrawn
after full guest testing exposed a fresh-prefix startup regression.

## Reproduced behavior

The source-built baseline at Darling `bfd3cae463fd45a4cfd1b164d438e68b73e35ab6`
starts successfully and passes all 89 registered CTests. The independent
ownership matrix runs this source with both x86_64 stat ABIs, three caller
identities, and files owned by `0:0` and `12345:23456`. All 12 cases complete
14 checks. Ten cases expose six incorrect stat ownership fields each; the two
guest-root/root-file controls pass. The returned-attributes form of `getattrlist`
reports the native file owner correctly throughout.

The candidate at `0bcc35a4c73d270c88be2c044a35a9fb21f9a5e0` replaced caller IDs
with native inode IDs in both stat conversions. Both full core builds, normal
installations and 89-test CTest suites passed. The patched fresh prefix then
failed to reach shellspawn, so the patched ownership matrix never ran.

Evidence: [full before/after job](https://github.com/burdettadam/darling/actions/runs/46611806618/job/142518672803).
The failed candidate is retained on `experiment/stat-native-ownership` for
reproduction. The experiment harness lives in the Darling fork's
`experiment/sudo-upstream-integration` branch under `tools/upstream-sudo`.

The [final diagnostic run](https://github.com/burdettadam/darling/actions/runs/46615492111/job/142531372675)
confirmed the startup cause. Identical logging-only instrumentation in both
cores left the original launchctl guard and rejection intact. The baseline
booted without an ownership rejection. The candidate rejected
`/System/Library/LaunchDaemons`, `/Library/LaunchDaemons`, and both corresponding
LaunchAgents directories: reported owner `1001:1001`, mode `040755`, caller real
and effective UID `0`. Native snapshots showed installed lower directories
owned by `0:0` and mirrored upper directories owned by `1001:1001` in both phases.
Both core builds and 89/89 CTest runs passed; only the candidate failed startup.
Both shutdowns and surviving-process checks passed.

## Why the simple substitution is insufficient

Darling intentionally mirrors system directories into a writable overlay as the
host user. Native inode ownership is therefore not always the logical owner
that the guest system needs. A correct fix requires stable guest file ownership,
initialized from system-image metadata and maintained across creation, copy-up
and ownership changes. All stat variants and `getattrlist` must use the same
model. Native host permissions and `/Volumes/SystemRoot` semantics must remain
intact.

The test retains the documented ownership assertions. Do not turn the observed
failures into success expectations or disable startup ownership checks to make
the discarded candidate pass.

## Invocation

Compile `stat-ownership.c` against the public Darling SDK and installed guest
libraries, then ad-hoc sign it. On x86_64, build once normally and once with
`-D_DARWIN_NO_64_BIT_INODE`. Run each variant in the guest as ordinary user, guest
root, and another selected guest identity:

```text
stat-ownership REGULAR_FILE EXPECTED_UID EXPECTED_GID
```

The fixture must be readable with searchable parents and known native ownership.
Use different nonzero UID and GID values in addition to a root-owned control.
Exit 0 means all assertions passed; exit 1 reports an API/ownership failure;
exit 2 reports invalid fixture setup. A complete case performs 14 checks.

Public contracts are cited in the test. It requests `ATTR_CMN_RETURNED_ATTRS` and
verifies response length and ownership support bits before reading the values.
The owner/group-only legacy request also returned `ENOTSUP` in the first run;
that remains a separate compatibility gap.
