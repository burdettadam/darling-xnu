#!/usr/bin/env python3
"""Build actual metadata mutation adapters against short native controls."""
import argparse
import os
from pathlib import Path
import platform
import shlex
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", required=True, type=Path)
    parser.add_argument("--cc", default=os.environ.get("CC_FOR_BUILD", "cc"))
    parser.add_argument("--sanitize", action="store_true")
    parser.add_argument("--baseline", help="run safe regression controls with production sources from this revision")
    args = parser.parse_args()
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        print("BLOCKED: metadata mutation controls require Linux x86_64", flush=True)
        return 2
    here = Path(__file__).resolve().parent
    checkout = here.parents[2]
    prefix = "darling/src/libsystem_kernel/emulation/"
    emulation = checkout / prefix
    server = args.server.resolve()

    def read(relative):
        if args.baseline:
            return subprocess.run(["git", "show", args.baseline + ":" + relative],
                                  cwd=checkout, check=True, capture_output=True,
                                  text=True, timeout=20).stdout
        return (checkout / relative).read_text()

    with tempfile.TemporaryDirectory(prefix="darling-metadata-mutations-") as temporary:
        work = Path(temporary)
        (work / "fixture").mkdir()
        (work / "include/darling").mkdir(parents=True)
        (work / "include/darling/emulation").symlink_to(emulation / "include")
        override = work / "override/darling/emulation"
        (override / "xnu_syscall/bsd/helper/xattr").mkdir(parents=True)
        (override / "xnu_syscall/bsd/helper/xattr/setattrlist_generic.c").write_text(
            read(prefix + "include/xnu_syscall/bsd/helper/xattr/setattrlist_generic.c"))
        (override / "xnu_syscall/bsd/helper/misc").mkdir(parents=True)
        (override / "xnu_syscall/bsd/helper/misc/bsdflags.h").write_text(
            read(prefix + "include/xnu_syscall/bsd/helper/misc/bsdflags.h"))
        (work / "darwin-errno/sys").mkdir(parents=True)
        (work / "darwin-errno/sys/errno.h").write_text(read("bsd/sys/errno.h"))
        (work / "generated/darlingserver").mkdir(parents=True)
        subprocess.run(["python3", str(server / "scripts/generate-rpc-wrappers.py"),
                        str(work / "generated/darlingserver/rpc.h"), str(work / "rpc-internal.h"),
                        str(work / "rpc.c"), "darlingserver/rpc.h"], check=True, timeout=20)
        for name in ("vchroot_userspace.c", "name_equivalence.c", "name_equivalence.h", "unicode_decomposition.h"):
            (work / name).write_text(read(prefix + "src/linux_premigration/" + name))
        (work / "resolver.c").write_text('''
#undef _GNU_SOURCE
#define _GNU_SOURCE
#include <unistd.h>
#include <darling/emulation/common/base.h>
extern long mutation_resolver_native(long, long, long, long, long, long, int);
#undef LINUX_SYSCALL
#define linux_syscall mutation_resolver_native
#define syscall(...) __SYSCALL_CONCAT(LINUX_SYSCALL, __SYSCALL_NARGS(__VA_ARGS__))(__VA_ARGS__)
#define TEST 1
#include "name_equivalence.c"
#define main mutation_unused_resolver_main
#include "vchroot_userspace.c"
#undef main
void mutation_force_walk(int force) { vch_fast_off = force; }
void mutation_release_root(void) { vch_prefix_fd_reset(); }
''')
        compiler = shlex.split(args.cc or os.environ.get("CC_FOR_BUILD", "cc"))
        flags = ["-DENOTCAPABLE=107", "-D_GNU_SOURCE", "-std=gnu11", "-Wall", "-Wextra", "-g", "-O1",
                 "-I" + str(work / "override"), "-I" + str(work / "include"),
                 "-I" + str(here.parent / "ownership-inputs/include"),
                 "-isystem", str(work / "generated"), "-isystem", str(server / "include")]
        if args.sanitize:
            flags += ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
        objects = []

        def compile_file(source, extra=()):
            output = work / (source.stem + ".o")
            subprocess.run(compiler + flags + list(extra) + ["-c", str(source), "-o", str(output)],
                           check=True, timeout=30)
            objects.append(output)

        darwin = ["-U_GNU_SOURCE", "-D_DEFAULT_SOURCE", "-isystem", str(work / "darwin-errno"),
                  "-D__DARWIN_UNIX03=1", "-D__DARWIN_C_LEVEL=200809L"]
        sources = ["impl/unistd/" + name for name in ("chmod", "fchmodat", "chflags", "fchflags")]
        sources += ["impl/xattr/" + name for name in ("setattrlist", "setattrlistat", "fsetattrlist")]
        if not args.baseline or "file_metadata.h" in read(prefix + "src/xnu_syscall/bsd/impl/unistd/fchmodat.c"):
            sources.append("helper/misc/file_metadata")
        for name in sources:
            source = work / (Path(name).name + ".c")
            source.write_text(read(prefix + "src/xnu_syscall/bsd/" + name + ".c"))
            compile_file(source, darwin + ["-include", "string.h", "-Dvchroot_resolve=mutation_resolve"] +
                         (["-Wno-unused-variable"] if args.baseline else ["-Werror"]))
        for name, relative, extra in (
            ("errno", "src/conversion/errno.c", darwin + ["-Wno-override-init", "-Wno-sign-compare"]),
            ("common-at", "src/xnu_syscall/bsd/helper/misc/common_at.c", ["-Werror"])):
            source = work / (name + ".c")
            source.write_text(read(prefix + relative))
            compile_file(source, extra)
        compile_file(work / "resolver.c", ["-Wno-unused-parameter", "-Wno-sign-compare", "-Wno-cpp"])
        compile_file(here / "host.c", ["-Werror"])
        subprocess.run(compiler + flags + [str(path) for path in objects] + ["-o", str(work / "test")],
                       check=True, timeout=30)
        command = [str(work / "test"), str(work / "fixture")]
        if args.baseline:
            command.append("--regression-only")
        return subprocess.run(command, timeout=25).returncode


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print("FAIL: metadata mutation driver: " + str(error), flush=True)
        raise SystemExit(2)
