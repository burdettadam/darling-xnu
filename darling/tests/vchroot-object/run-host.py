#!/usr/bin/env python3
"""Compile actual XNU resolver/metadata sources against bounded native controls."""
import argparse
import os
from pathlib import Path
import platform
import re
import shlex
import subprocess
import tempfile


def function(source, name):
    match = re.search(r"^(?:static )?void\s+" + re.escape(name) + r"\s*\(", source, re.M)
    if not match:
        raise ValueError("Missing production function: " + name)
    opening = source.index("{", match.start())
    depth = 1
    end = opening + 1
    while depth:
        if source[end] == "{":
            depth += 1
        elif source[end] == "}":
            depth -= 1
        end += 1
    return source[match.start():end] + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", help="read production bodies from this git revision")
    parser.add_argument("--sanitize", action="store_true")
    parser.add_argument("--cc", default=os.environ.get("CC_FOR_BUILD", "cc"))
    args = parser.parse_args()
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        print("BLOCKED: native metadata controls require Linux x86_64", flush=True)
        return 2
    for managed in ([False] if args.baseline else [False, True]):
        status = run_profile(args, managed)
        if status:
            return status
    return 0


def run_profile(args, managed):
    print("Metadata profile:", "managed" if managed else "legacy", flush=True)
    here = Path(__file__).resolve().parent
    checkout = here.parents[2]
    emulation = checkout / "darling/src/libsystem_kernel/emulation"

    def read(relative):
        if args.baseline:
            return subprocess.run(["git", "show", args.baseline + ":" + relative],
                                  cwd=checkout, check=True, capture_output=True,
                                  text=True, timeout=20).stdout
        return (checkout / relative).read_text()

    source_prefix = "darling/src/libsystem_kernel/emulation/"
    with tempfile.TemporaryDirectory(prefix="darling-vchroot-object-") as temporary:
        work = Path(temporary)
        (work / "fixture").mkdir()
        (work / "include/darling").mkdir(parents=True)
        (work / "include/darling/emulation").symlink_to(emulation / "include")
        override = work / "override/darling/emulation/linux_premigration"
        override.mkdir(parents=True)
        (override / "vchroot_expand.h").write_text(read(source_prefix + "include/linux_premigration/vchroot_expand.h"))
        (work / "darwin-errno/sys").mkdir(parents=True)
        (work / "darwin-errno/sys/errno.h").write_text(read("bsd/sys/errno.h"))
        resolver = read(source_prefix + "src/linux_premigration/vchroot_userspace.c")
        has_owned = bool(re.search(r"^int vchroot_resolve\(", resolver, re.M))
        (work / "resolver-body.c").write_text(resolver)
        for name in ("name_equivalence.c", "name_equivalence.h", "unicode_decomposition.h"):
            (work / name).write_text(read(source_prefix + "src/linux_premigration/" + name))
        wrapper = r'''
#undef _GNU_SOURCE
#define TEST 1
#include "name_equivalence.c"
#define main fixture_resolver_cli
#include "resolver-body.c"
#undef main
int fixture_set_root(int fd) { return __darling_vchroot(fd); }
void fixture_force_walk(int force) { vch_fast_off = force; }
void fixture_release_root(void) { vch_prefix_fd_reset(); }
int fixture_legacy_expand(struct vchroot_expand_args* args) { return vchroot_expand(args); }
'''
        if has_owned:
            wrapper += r'''
int fixture_has_owned(void) { return 1; }
int fixture_owned_resolve(struct vchroot_expand_args* args, unsigned int flags) {
    return vchroot_resolve(args, flags);
}
int fixture_owned_detail(struct vchroot_expand_args* args, unsigned int flags, int* used) {
    bool fast = false;
    int fd = -1;
    int result = vchroot_expand_internal(args, true, &fast, flags, &fd);
    *used = fast;
    return result < 0 ? result : fd;
}
'''
        else:
            wrapper += r'''
int fixture_has_owned(void) { return 0; }
int fixture_owned_resolve(struct vchroot_expand_args* args, unsigned int flags) {
    (void)args; (void)flags; return -ENOSYS;
}
int fixture_owned_detail(struct vchroot_expand_args* args, unsigned int flags, int* used) {
    (void)args; (void)flags; *used = 0; return -ENOSYS;
}
'''
        (work / "resolver.c").write_text(wrapper)
        adapters = []
        for name in ("stat", "lstat", "fstatat", "fstat"):
            destination = work / (name + ".c")
            destination.write_text(read(source_prefix + "src/xnu_syscall/bsd/impl/stat/" + name + ".c"))
            adapters.append(destination)
        for name, relative in (("errno", "src/conversion/errno.c"),
                               ("common-at", "src/xnu_syscall/bsd/helper/misc/common_at.c")):
            (work / (name + ".c")).write_text(read(source_prefix + relative))
        conversion = read(source_prefix + "src/conversion/stat/common.c")
        converter = '''#include "guest-stat.h"
#include <sys/syscall.h>
extern long syscall(long, ...);
#define LINUX_SYSCALL0(number) syscall(number)
#define stat vch_guest_stat
#define stat64 vch_guest_stat64
#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getuid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getgid.h>
static unsigned long long dev_linux_to_bsd(unsigned long long value) { return value; }
#define S_ISCHR(mode) (((mode) & 0170000) == 0020000)
#define S_ISBLK(mode) (((mode) & 0170000) == 0060000)
unsigned int stat_uid_linux_to_bsd(unsigned int uid) { return uid; }
unsigned int stat_gid_linux_to_bsd(unsigned int gid) { return gid; }
'''
        if "static void stat_legacy_owner(" in conversion:
            converter += function(conversion, "stat_legacy_owner") + "\n"
        if "static void stat_native_owner(" in conversion:
            owner = function(conversion, "stat_native_owner")
            # The fixture's guest-stat.h supplies fixed-width types that the
            # platform stat header may omit. Compile the helper without that
            # implicit dependency before testing both layouts below.
            if not args.baseline:
                headers = re.findall(r"^#include <stdint\.h>$", conversion.split(owner)[0], re.M)
                probe = "\n".join(headers) + """
#include <sys/syscall.h>
extern long syscall(long, ...);
#define LINUX_SYSCALL0(number) syscall(number)
struct linux_stat { unsigned int st_uid, st_gid; };
void __getrealuidgid(int32_t*, int32_t*);
unsigned int stat_uid_linux_to_bsd(unsigned int);
unsigned int stat_gid_linux_to_bsd(unsigned int);
""" + owner
                subprocess.run(shlex.split(args.cc) + ["-std=gnu11", "-ffreestanding",
                               "-x", "c", "-fsyntax-only", "-"], input=probe,
                               text=True, check=True, timeout=30)
            converter += owner + "\n"
        converter += "\n".join(function(conversion, name) for name in (
            "stat_linux_to_bsd", "stat_linux_to_bsd64", "stat_set_flags", "stat_set_flags64"))
        converter += '''
int fixture_convert_owner(uint32_t native_uid, uint32_t native_gid, int wide,
                          uint32_t* uid, uint32_t* gid) {
    struct linux_stat native = {.st_uid = native_uid, .st_gid = native_gid};
    struct vch_guest_stat result = {0};
    if (wide) stat_linux_to_bsd64(&native, (darling_stat64_t*)&result);
    else stat_linux_to_bsd(&native, &result);
    *uid = result.st_uid;
    *gid = result.st_gid;
    return 0;
}
'''
        if "void stat_set_guest_owner(" in conversion:
            for name in ("stat_set_guest_owner", "stat_set_guest_owner64"):
                converter += function(conversion, name) + "\n"
        if "void stat_set_birthtime64(" in conversion:
            converter += function(conversion, "stat_set_birthtime64")
        (work / "conversion.c").write_text(converter)
        compiler = shlex.split(args.cc)
        flags = ["-D_GNU_SOURCE", "-std=gnu11", "-Wall", "-Wextra", "-g", "-O1",
                 "-I" + str(work / "override"), "-I" + str(work / "include"),
                 "-I" + str(here), "-I" + str(here.parent / "ownership-inputs/include")]
        if args.sanitize:
            flags += ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
        objects = []

        def compile_file(source, extra=()):
            output = work / (source.stem + ".o")
            subprocess.run(compiler + flags + list(extra) + ["-c", str(source), "-o", str(output)],
                           check=True, timeout=30)
            objects.append(output)

        darwin = ["-isystem", str(work / "darwin-errno"), "-D__DARWIN_UNIX03=1", "-D__DARWIN_C_LEVEL=200809L"]
        compile_file(work / "errno.c", darwin + ["-Wno-override-init", "-Wno-sign-compare"])
        if managed:
            rpc = work / "override/darlingserver/rpc.h"
            rpc.parent.mkdir(exist_ok=True)
            rpc.write_text("int dserver_rpc_legacy_held_owner(int, uint32_t*, uint32_t*, uint32_t*, uint32_t*);\n")
            flags += ["-DOWNER_CONTROL"]
        for source in adapters:
            owner = ["-DDARLING_HELD_PATH_METADATA"] if managed and source.name in ("fstatat.c", "fstat.c") else []
            # The historical lstat body uses strcpy without including its
            # declaration; supply the host prototype, without changing it.
            compile_file(source, darwin + owner + ["-include", "string.h", "-Dvchroot_expand=observed_expand",
                         "-Dvchroot_resolve=observed_resolve"])
        compile_file(work / "common-at.c", darwin + ["-Werror"])
        compile_file(emulation / "src/xnu_syscall/bsd/helper/stat/id_paths.c", ["-include", "string.h"])
        compile_file(work / "conversion.c", ["-Werror"] + (["-DDARLING_MANAGED_PATH_STAT"] if managed else []))
        # These warnings predate this increment in the complete TEST-mode resolver.
        compile_file(work / "resolver.c", ["-Wno-unused-parameter", "-Wno-sign-compare", "-Wno-cpp"])
        compile_file(here / "host.c", ["-Werror", "-DENOTCAPABLE=107"])  # Darwin-only errno in common_at.h
        subprocess.run(compiler + flags + [str(path) for path in objects] + ["-o", str(work / "test")],
                       check=True, timeout=30)
        result = subprocess.run([str(work / "test"), str(work / "fixture")], timeout=20)
        return result.returncode


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print("FAIL: vchroot metadata driver: " + str(error), flush=True)
        raise SystemExit(2)
