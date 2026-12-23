#!/usr/bin/env python3
"""Compile the production projector against selected public stat declarations.
The host uses mapped primitive types, not a full Mach-O SDK/guest execution.
"""
import os
import pathlib
import platform
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
here = pathlib.Path(__file__).resolve().parent
xnu = here.parents[2]
emulation = here.parent.parent / "src/libsystem_kernel/emulation"
server = pathlib.Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else xnu.parent / "darlingserver"
if not (server / "include/darlingserver/recorded-regular-stat.h").is_file():
    sys.exit("BLOCKED: matching Server projection header is required")
if platform.system() != "Linux" or platform.machine() != "x86_64":
    sys.exit("BLOCKED: recorded stat fixture requires Linux x86_64")

from layout import fixture_linux_stat_header, fixture_stat_declarations
declarations, mode = fixture_stat_declarations(xnu)
with tempfile.TemporaryDirectory(prefix="darling-recorded-stat-") as temp:
    work = pathlib.Path(temp)
    (work / "include/darling").mkdir(parents=True)
    (work / "include/darling/emulation").symlink_to(emulation / "include")
    (work / "include/sys").mkdir()
    (work / "include/sys/stat.h").write_text(
        "#ifndef FIXTURE_PUBLIC_STAT_H\n#define FIXTURE_PUBLIC_STAT_H\n"
        "#include <stdint.h>\n#include <time.h>\n#define _DARWIN_C_SOURCE 1\n"
        + mode + "\n" + declarations + "\n#endif\n")
    stat_override = work / "override/darling/emulation/conversion/stat"
    stat_override.mkdir(parents=True)
    (stat_override / "common.h").write_text(fixture_linux_stat_header(xnu))
    override = work / "override/darling/emulation/linux_premigration"
    override.mkdir(parents=True)
    # The native libc bridge is controlled here; compile the actual public
    # wrapper bodies and separately qualify their real bridge in Mach-O.
    (override / "elfcalls_wrapper.h").write_text("long native_sysconf(int name);\n")
    (work / "darwin-errno/sys").mkdir(parents=True)
    (work / "darwin-errno/sys/errno.h").write_text((xnu / "bsd/sys/errno.h").read_text())
    compiler = (sys.argv[1] if len(sys.argv) > 1 else None) or os.environ.get("CC_FOR_BUILD") or "cc"
    flags = ["-std=gnu11", "-Wall", "-Wextra", "-Werror", "-O1",
             "-I" + str(work / "override"), "-I" + str(work / "include"),
             "-I" + str(server / "include"), "-I" + str(here.parent / "ownership-inputs/include")]
    errno_object = work / "errno.o"
    subprocess.run([compiler] + flags + ["-isystem", str(work / "darwin-errno"),
                   "-D__DARWIN_UNIX03=1", "-D__DARWIN_C_LEVEL=200809L", "-Wno-override-init", "-Wno-sign-compare",
                   "-c", str(emulation / "src/conversion/errno.c"), "-o", str(errno_object)], check=True)
    (work / "generated/darlingserver").mkdir(parents=True)
    subprocess.run([sys.executable, str(server / "scripts/generate-rpc-wrappers.py"),
                    str(work / "generated/darlingserver/rpc.h"), str(work / "rpc-internal.h"),
                    str(work / "rpc.c"), "darlingserver/rpc.h"], check=True)
    subprocess.run([compiler] + flags + ["-isystem", str(work / "generated"),
                    "-DDARLING_TEST_PATH_STAT_DISPATCH=1", "-fsyntax-only",
                    str(here / "macho-probe.c")], check=True)
    subprocess.run([compiler] + flags + ["-isystem", str(work / "generated"),
                    "-DDARLING_TEST_PATH_STAT_DISPATCH=1", "-DDARLING_TEST_CWD_DISPATCH=1",
                    "-fsyntax-only", str(here / "macho-probe.c"),
                    str(emulation / "src/xnu_syscall/bsd/helper/stat/readonly_guest_stat.c")], check=True)
    attached = work / "attached"
    (attached / "darlingserver").mkdir(parents=True)
    subprocess.run([sys.executable, str(server / "scripts/generate-rpc-wrappers.py"),
                    str(attached / "darlingserver/rpc.h"), str(attached / "rpc-internal.h"),
                    str(attached / "rpc.c"), "darlingserver/rpc.h", "--test-attached-stat"], check=True)
    subprocess.run([compiler] + flags + ["-isystem", str(attached),
                    "-DDARLING_TEST_PATH_STAT_DISPATCH=1", "-DDARLING_TEST_WRITABLE_PUBLIC_STAT=1",
                    "-fsyntax-only", str(here / "macho-probe.c"),
                    str(emulation / "src/xnu_syscall/bsd/helper/stat/readonly_guest_stat.c"),
                    str(emulation / "src/xnu_syscall/bsd/helper/misc/readonly_descriptor.c"),
                    str(emulation / "src/xnu_syscall/bsd/impl/stat/fstat.c")], check=True)
    sources = [str(emulation / "src/conversion/stat/recorded.c"),
                    str(emulation / "src/common/user_memory.c"),
                    str(emulation / "src/xnu_syscall/bsd/helper/stat/readonly_guest_stat.c"),
                    str(emulation / "src/xnu_syscall/bsd/impl/stat/stat.c"),
                    str(emulation / "src/xnu_syscall/bsd/impl/stat/lstat.c"),
                    str(here / "host.c"), str(errno_object)]
    wrappers = [str(emulation / "src/xnu_syscall/bsd/impl/stat/" / name)
                for name in ("stat.c", "lstat.c")]
    native_binary = work / "native-test"
    for variant in ([], ["-DVARIANT_DYLD=1", "-DDARLING_TEST_PATH_STAT_DISPATCH=1"],
                    ["-DVARIANT_DYLD=1", "-DDARLING_MANAGED_PATH_STAT=1"]):
        print("public stat wrapper variant: " + ("dyld" if variant else "default"), flush=True)
        subprocess.run([compiler] + flags + variant + wrappers +
                       [str(here / "public-native.c"), "-o", str(native_binary)], check=True)
        subprocess.run([str(native_binary)], check=True)
    for define in ("DARLING_MANAGED_PATH_STAT", "DARLING_TEST_PATH_STAT_DISPATCH"):
        print("public stat wrapper variant: " + define, flush=True)
        binary = work / define
        subprocess.run([compiler] + flags + ["-D" + define + "=1"] + sources +
                       ["-o", str(binary)], check=True)
        subprocess.run([str(binary)], check=True)
