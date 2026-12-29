# vchroot: openat2 fast path against the component walk

`vchroot-fastpath-equiv.c` is a host test of `vchroot_expand()` in `vchroot_userspace.c`. The function resolves a
guest path to a Linux path in one of two ways: the fast path (one `openat2(RESOLVE_IN_ROOT)` on a descriptor of the
prefix, or `RESOLVE_NO_SYMLINKS` for paths below `/Volumes/SystemRoot`) and the component walk (an `lstat` per
component, which also does the case-insensitive lookup). The test runs the same inputs through both and requires the
same result. It includes `vchroot_userspace.c` and `name_equivalence.c` directly, so it runs on the host, with
`vchroot_expand_ex(args, false, ...)` forcing the walk. Build it with the SDK-less include shim and run it in a
private user namespace (the mounts need one):

    T=$(mktemp -d) && mkdir -p $T/inc/darling && ln -s $PWD/darling/src/libsystem_kernel/emulation/include $T/inc/darling/emulation
    cc -g -O1 -Wall -I$T/inc -o $T/equiv darling/tests/vchroot-fastpath-equiv.c
    mkdir $T/work && unshare -Urmpf $T/equiv --overlay --proc --dev $T/work   # procfs mounted on the prefix's /proc
    mkdir $T/work2 && unshare -Urm $T/equiv --overlay --proc-link $T/work2    # /proc a link to the host's (no PID namespace)
    mkdir $T/work3 && $T/equiv $T/work3                                       # a plain directory as the prefix

The prefix is a tree built in a scratch directory, optionally an overlay mount of a lower and an upper layer (upper
entries over lower ones, a whiteout, another spelling of a lower name), with a procfs, a link to `/proc` or a bind
mount of `/dev` below it. About 1200 cases are resolved: each path with and without following the last link, from absolute
paths and from relative paths with the working directory and with a descriptor inside and outside the prefix. They
cover:
- symbolic links inside the prefix (relative, absolute, chains, loops, dangling, to a directory with a trailing
  slash), absolute links that must stay inside the prefix, and links that climb above its root;
- `..` and `.` at and below the root, `//`, trailing slashes, paths of 3900 and 4200 bytes, 255-byte names, 300-byte
  names;
- missing components (last, middle, several, below links, below another spelling), a file used as a directory;
- another spelling of a name (ASCII case, the walk's case-insensitive lookup) at every depth, and of `/Volumes/SystemRoot`;
- `/Volumes/SystemRoot/...` into a tree outside the prefix: plain, through relative and absolute links, `..`, and a
  nested `/Volumes/SystemRoot`;
- `/proc` and `/dev`: `/proc/self/...`, `/proc/<pid>/<file>` for stat, cmdline, status, statm, comm, environ and auxv
  with the file of the procfs mounted on the prefix, or the host's file when the prefix's `/proc` is a link,
  `/dev/null`, `/dev/stdin`;
- the `/.nofollow/` prefix;
- relative paths through links into `/proc` and `/Volumes/SystemRoot`, where the fast path resolves the path and then
  leaves it to the walk, which must start from the unchanged directory.

It also requires the fast path to answer the common cases (an existing deep path, a path through a link, a path
outside the prefix, a missing file in an existing directory, a missing directory); otherwise the comparison would prove nothing.

The one difference allowed is the number of symbolic links followed in a row: the walk gives up on the 33rd, as macOS
does (`MAXSYMLINKS` is 32, a chain of 32 resolves; observed on macOS 26.7.3 and Mac OS X 10.14.4), the kernel follows 40, so a chain of 33
to 40 resolves through the fast path. The test lists such cases as notes.

Expected output: `PASS vchroot fast path equivalence [<layout>]` for each layout.

## Directory descriptor contract

The suite also makes 52 assertions with explicit expected results, independently
of the fast/walk comparison. Both paths must report `EBADF` for a negative or
closed relative directory descriptor and `ENOTDIR` for regular files, pipes and
an `O_PATH` descriptor to a symbolic link. A regular file followed by `..` is
still not a directory. Valid directory descriptors, including `O_PATH`, and the
current-working-directory sentinel keep working. Absolute paths ignore the
directory descriptor, even when it is invalid or refers to a regular file.

These cases follow the public [Darwin open/openat manual][openat] shipped in this
checkout. The Linux [open manual][linux-open] describes the host `O_PATH`
descriptors used by the resolver and fixture. The test exercises the actual
resolver using real host descriptors. No syscall result is mocked.
The existing plain-directory matrix and these assertions are registered as
`xnu_vchroot_paths` in the full Darling build. Standalone discovery is available:

```sh
cmake -S darling/tests/vchroot -B build-vchroot-paths
(cd build-vchroot-paths && ctest --output-on-failure)
```

Set `VCHROOT_TEST_SANITIZE=1` for ASan/UBSan. A constrained executor can use
`ASAN_OPTIONS=detect_leaks=0`; that does not qualify leak behavior. The CTest
runner uses a plain private fixture directory and performs no mounts.

Before directory-descriptor validation, 28 of the 52 assertions failed: closed
descriptors became `ENOENT`, while non-directory descriptors were accepted by
the textual resolver. After the change, all 52 passed, alongside the existing
1,105 plain-directory comparisons, with ASan/UBSan on December 1, 2026. The
three preexisting symlink-depth differences remain reported. These are host
resolver tests, not guest filesystem or sudo replacement qualification.

The added `fstat` checks validate the current input descriptor before its procfs
name is read. They do not pin the descriptor across concurrent close/reuse, the
resolved pathname, or a managed filesystem domain. No atomic authorization or
ownership guarantee follows from them. Ownership-changing syscall stubs and
their failing guest assertions are unchanged; they still require the separate
filesystem authority work.

[openat]: ../../bsd/man/man2/open.2
[linux-open]: https://man7.org/linux/man-pages/man2/open.2.html

## Fortified fixture setup

Fork [integration run 46746692399][fortify-run] failed this host fixture with a
glibc buffer-overflow abort before any resolver assertion ran. The setup passed
its 512-byte fixture-root buffer directly to `realpath`. The public
[POSIX.1-2017 realpath contract][realpath] requires a caller-supplied destination
to accommodate `PATH_MAX`; alternatively, a NULL destination requests allocated
storage. A short input pathname does not make the undersized destination valid.

Setup now uses allocated resolution, checks the result against the existing
fixture-root capacity, copies only a fitting result, and frees the allocation.
An oversized root remains an explicit setup failure with `ENAMETOOLONG`; it is
not truncated or treated as a passed test. No production resolver code,
comparison case, assertion, or symlink-depth allowance changes.

The unchanged parent `bc58cffb9997de77076583f8a00b94192ca0ac16` reproduced the
same abort locally with `-O2 -D_FORTIFY_SOURCE=3`, exiting 134. With this repair,
fortification level 3 plus ASan/UBSan completed all 52 directory-descriptor
assertions and 1,105 comparisons, exiting 0. The three existing symlink-depth
differences remained reported. The original full-build CTest registration and
runner also passed under CMake/CTest 3.13.2 with fortification enabled through a
native compiler wrapper. The oversized-root rejection control exited 2 with its
setup diagnostic, without a fortify or sanitizer abort.

These are host fixture results, not guest runtime or replacement qualification.
Fortification was retained throughout the corrected runs; LeakSanitizer alone
was disabled in this executor. The repair follows the public allocation contract
and existing fixture code; no external implementation was copied.

[fortify-run]: https://github.com/burdettadam/darling/actions/runs/46746692399/job/142998290428
[realpath]: https://man7.org/linux/man-pages/man3/realpath.3p.html
