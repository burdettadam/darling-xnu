#!/usr/bin/env python3
"""Compile the production projector against selected public stat declarations.
The host uses mapped primitive types, not a full Mach-O SDK/guest execution.
"""
import pathlib
import platform
import re
import subprocess
import sys
import tempfile

here = pathlib.Path(__file__).resolve().parent
xnu = here.parents[2]
emulation = here.parent.parent / "src/libsystem_kernel/emulation"
server = pathlib.Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else xnu.parent / "darlingserver"
if not (server / "include/darlingserver/recorded-regular-stat.h").is_file():
    sys.exit("BLOCKED: matching Server projection header is required")
if platform.system() != "Linux" or platform.machine() != "x86_64":
    sys.exit("BLOCKED: recorded stat fixture requires Linux x86_64")

stat = (xnu / "bsd/sys/stat.h").read_text()
types = (xnu / "bsd/sys/_types.h").read_text()
nlink = (xnu / "bsd/sys/_types/_nlink_t.h").read_text()
time_type = (xnu / "bsd/i386/_types.h").read_text()
assert re.search(r"typedef\s+__uint16_t\s+nlink_t;", nlink)
assert re.search(r"typedef\s+long\s+__darwin_time_t;", time_type)
# Map only primitive typedefs explicitly declared by the pinned public headers.
mapping = {
    "dev_t": ("__int32_t", "__darwin_dev_t", "int32_t"),
    "ino_t": ("__uint32_t", "__darwin_ino_t", "uint32_t"),
    "__darwin_ino64_t": ("__uint64_t", "__darwin_ino64_t", "uint64_t"),
    "mode_t": ("__uint16_t", "__darwin_mode_t", "uint16_t"),
    "uid_t": ("__uint32_t", "__darwin_uid_t", "uint32_t"),
    "gid_t": ("__uint32_t", "__darwin_gid_t", "uint32_t"),
    "off_t": ("__int64_t", "__darwin_off_t", "int64_t"),
    "blkcnt_t": ("__int64_t", "__darwin_blkcnt_t", "int64_t"),
    "blksize_t": ("__int32_t", "__darwin_blksize_t", "int32_t"),
}
for native, declared, _ in mapping.values():
    assert re.search(r"typedef\s+" + native + r"\s+" + declared + r";", types)

def macro(name):
    lines = stat.splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith("#define " + name + " "))
    end = start
    while lines[end].endswith("\\"):
        end += 1
    return "\n".join(lines[start:end + 1])

legacy = re.search(r"^struct stat \{\n.*?^\};", stat, re.M | re.S).group(0)
declarations = "\n".join([macro("__DARWIN_STRUCT_STAT64_TIMES"),
                          macro("__DARWIN_STRUCT_STAT64"), legacy,
                          "struct stat64 __DARWIN_STRUCT_STAT64;"])
substitutions = {k: v[2] for k, v in mapping.items()}
substitutions.update(nlink_t="uint16_t", __uint32_t="uint32_t",
                     __int32_t="int32_t", __int64_t="int64_t")
declarations = re.sub(r"\b(" + "|".join(substitutions) + r")\b",
                      lambda m: substitutions[m.group()], declarations)
mode_header = (xnu / "bsd/sys/_types/_s_ifmt.h").read_text()
mode = "\n".join(re.search(r"^#define " + name + r"\s+[0-7]+", mode_header, re.M).group(0)
                 for name in ("S_IFREG", "S_IFDIR", "S_IFLNK", "S_IFIFO", "S_IFMT"))
mode += "\n" + "\n".join("#define S_IS" + kind + "(m) (((m) & S_IFMT) == " + bit + ")"
                            for kind, bit in (("REG", "S_IFREG"), ("DIR", "S_IFDIR"),
                                              ("LNK", "S_IFLNK"), ("FIFO", "S_IFIFO")))
with tempfile.TemporaryDirectory(prefix="darling-recorded-stat-") as temp:
    work = pathlib.Path(temp)
    (work / "include/darling").mkdir(parents=True)
    (work / "include/darling/emulation").symlink_to(emulation / "include")
    (work / "include/sys").mkdir()
    (work / "include/sys/stat.h").write_text(
        "#ifndef FIXTURE_PUBLIC_STAT_H\n#define FIXTURE_PUBLIC_STAT_H\n"
        "#include <stdint.h>\n#include <time.h>\n#define _DARWIN_C_SOURCE 1\n"
        + mode + "\n" + declarations + "\n#endif\n")
    override = work / "override/darling/emulation/linux_premigration"
    override.mkdir(parents=True)
    # The native libc bridge is controlled here; compile the actual public
    # wrapper bodies and separately qualify their real bridge in Mach-O.
    (override / "elfcalls_wrapper.h").write_text("long native_sysconf(int name);\n")
    (work / "darwin-errno/sys").mkdir(parents=True)
    (work / "darwin-errno/sys/errno.h").write_text((xnu / "bsd/sys/errno.h").read_text())
    compiler = sys.argv[1] if len(sys.argv) > 1 else "cc"
    flags = ["-std=gnu11", "-Wall", "-Wextra", "-Werror", "-O1",
             "-I" + str(work / "override"), "-I" + str(work / "include"),
             "-I" + str(server / "include"), "-I" + str(here.parent / "ownership-inputs/include")]
    errno_object = work / "errno.o"
    subprocess.run([compiler] + flags + ["-isystem", str(work / "darwin-errno"),
                   "-D__DARWIN_UNIX03=1", "-Wno-override-init", "-Wno-sign-compare",
                   "-c", str(emulation / "src/conversion/errno.c"), "-o", str(errno_object)], check=True)
    (work / "generated/darlingserver").mkdir(parents=True)
    subprocess.run([sys.executable, str(server / "scripts/generate-rpc-wrappers.py"),
                    str(work / "generated/darlingserver/rpc.h"), str(work / "rpc-internal.h"),
                    str(work / "rpc.c"), "darlingserver/rpc.h"], check=True)
    subprocess.run([compiler] + flags + ["-I" + str(work / "generated"),
                    "-DDARLING_TEST_PATH_STAT_DISPATCH=1", "-fsyntax-only",
                    str(here / "macho-probe.c")], check=True)
    subprocess.run([compiler] + flags + ["-I" + str(work / "generated"),
                    "-DDARLING_TEST_PATH_STAT_DISPATCH=1", "-DDARLING_TEST_CWD_DISPATCH=1",
                    "-fsyntax-only", str(here / "macho-probe.c"),
                    str(emulation / "src/xnu_syscall/bsd/helper/stat/readonly_guest_stat.c")], check=True)
    binary = work / "test"
    subprocess.run([compiler] + flags + ["-DDARLING_TEST_PATH_STAT_DISPATCH=1",
                    str(emulation / "src/conversion/stat/recorded.c"),
                    str(emulation / "src/common/user_memory.c"),
                    str(emulation / "src/xnu_syscall/bsd/helper/stat/readonly_guest_stat.c"),
                    str(emulation / "src/xnu_syscall/bsd/impl/stat/stat.c"),
                    str(emulation / "src/xnu_syscall/bsd/impl/stat/lstat.c"),
                    str(here / "host.c"), str(errno_object),
                    "-o", str(binary)], check=True)
    wrappers = [str(emulation / "src/xnu_syscall/bsd/impl/stat/" / name)
                for name in ("stat.c", "lstat.c")]
    native_binary = work / "native-test"
    for variant in ([], ["-DVARIANT_DYLD=1", "-DDARLING_TEST_PATH_STAT_DISPATCH=1"]):
        print("public stat wrapper variant: " + ("dyld" if variant else "default"), flush=True)
        subprocess.run([compiler] + flags + variant + wrappers +
                       [str(here / "public-native.c"), "-o", str(native_binary)], check=True)
        subprocess.run([str(native_binary)], check=True)
    subprocess.run([str(binary)], check=True)
