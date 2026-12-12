#!/usr/bin/env python3
"""Run only the new pathname-query wrappers and transport adapter controls."""
import pathlib
import platform
import subprocess
import sys
import tempfile

if platform.system() != "Linux" or platform.machine() != "x86_64":
    raise SystemExit("BLOCKED: pathname-query controls require Linux x86_64")
here = pathlib.Path(__file__).resolve().parent
xnu = here.parents[2]
emulation = xnu / "darling/src/libsystem_kernel/emulation"
server = pathlib.Path(sys.argv[1]).resolve()
compiler = sys.argv[2] if len(sys.argv) > 2 else "cc"
with tempfile.TemporaryDirectory(prefix="darling-path-queries-") as name:
    work = pathlib.Path(name)
    (work / "include/darling").mkdir(parents=True)
    (work / "include/darling/emulation").symlink_to(emulation / "include")
    override = work / "override/darling/emulation/linux_premigration"
    override.mkdir(parents=True)
    (override / "elfcalls_wrapper.h").write_text("long native_sysconf(int name);\n")
    (work / "darwin-errno/sys").mkdir(parents=True)
    (work / "darwin-errno/sys/errno.h").write_text((xnu / "bsd/sys/errno.h").read_text())
    (work / "generated/darlingserver").mkdir(parents=True)
    subprocess.run([sys.executable, "-B", str(server / "scripts/generate-rpc-wrappers.py"),
        str(work / "generated/darlingserver/rpc.h"), str(work / "rpc-internal.h"),
        str(work / "rpc.c"), "darlingserver/rpc.h"], check=True)
    flags = ["-D_GNU_SOURCE", "-Ulinux", "-std=gnu11", "-Wall", "-Wextra", "-Werror",
             "-Wno-unused-parameter", "-Wno-attributes", "-ffunction-sections", "-fdata-sections",
             "-O1", "-g", "-I" + str(work / "override"), "-I" + str(work / "include"),
             "-isystem", str(work / "generated"), "-isystem", str(server / "include"),
             "-I" + str(here.parent / "ownership-inputs/include")]
    subprocess.run([compiler] + flags + ["-fsyntax-only", str(here / "abi.c")], check=True)
    errno_object = work / "errno.o"
    subprocess.run([compiler] + flags + ["-isystem", str(work / "darwin-errno"),
        "-D__DARWIN_UNIX03=1", "-D__DARWIN_C_LEVEL=200809L", "-Wno-override-init", "-Wno-sign-compare", "-c",
        str(emulation / "src/conversion/errno.c"), "-o", str(errno_object)], check=True)
    sources = [emulation / ("src/" + path) for path in (
        "common/user_memory.c", "xnu_syscall/bsd/helper/misc/readonly_descriptor.c",
        "xnu_syscall/bsd/helper/misc/readonly_guest_path.c", "xnu_syscall/bsd/helper/misc/common_at.c",
        "xnu_syscall/bsd/impl/unistd/readlink.c", "xnu_syscall/bsd/impl/unistd/readlinkat.c",
        "xnu_syscall/bsd/impl/unistd/access.c", "xnu_syscall/bsd/impl/unistd/faccessat.c")]
    selected = ["-DDARLING_TEST_PUBLIC_PATH_QUERIES=1"]
    for profile, defines in (("default", []), ("dyld", selected + ["-DVARIANT_DYLD=1"]),
                             ("selected", selected)):
        binary = work / profile
        objects = []
        for index, source in enumerate(sources):
            output = work / (profile + "-" + str(index) + ".o")
            # Native faccessat uses public Darwin errno constants; the host
            # peer and process_vm controls retain their native Linux errno.
            extra = ["-isystem", str(work / "darwin-errno")] if source.name == "faccessat.c" else []
            subprocess.run([compiler] + flags + defines + extra + ["-c", str(source), "-o", str(output)], check=True)
            objects.append(str(output))
        subprocess.run([compiler] + flags + defines + objects +
            [str(here / "host.c"), str(errno_object), "-Wl,--gc-sections", "-o", str(binary)], check=True)
        print("pathname query profile: " + profile, flush=True)
        subprocess.run([str(binary)], check=True)
