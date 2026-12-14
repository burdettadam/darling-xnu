#!/usr/bin/env python3
"""Compile the actual cwd/stat Mach-O probe with controlled syscall results."""
import pathlib
import platform
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
here = pathlib.Path(__file__).resolve().parent
xnu = here.parents[2]
emulation = xnu / "darling/src/libsystem_kernel/emulation"
compiler = sys.argv[1] if len(sys.argv) > 1 else "cc"
server = pathlib.Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else xnu.parent / "darlingserver"
if platform.system() != "Linux" or platform.machine() != "x86_64":
    sys.exit("BLOCKED: cwd/stat probe control requires Linux x86_64")

from layout import fixture_stat_declarations
declarations, mode = fixture_stat_declarations(xnu)
with tempfile.TemporaryDirectory(prefix="darling-cwd-probe-") as temporary:
    work = pathlib.Path(temporary)
    (work / "include/darling").mkdir(parents=True)
    (work / "include/darling/emulation").symlink_to(emulation / "include")
    (work / "include/sys").mkdir()
    (work / "include/sys/stat.h").write_text(
        "#ifndef FIXTURE_PUBLIC_STAT_H\n#define FIXTURE_PUBLIC_STAT_H\n"
        "#include <stdint.h>\n#include <time.h>\n#define _DARWIN_C_SOURCE 1\n"
        + mode + "\n" + declarations + "\n#endif\n")
    (work / "darwin-errno/sys").mkdir(parents=True)
    (work / "darwin-errno/sys/errno.h").write_text((xnu / "bsd/sys/errno.h").read_text())
    flags = ["-std=gnu11", "-Wall", "-Wextra", "-Werror", "-O1", "-ffunction-sections", "-fdata-sections",
             "-I" + str(work / "include"), "-I" + str(server / "include"),
             "-I" + str(here.parent / "ownership-inputs/include")]
    errno_object = work / "errno.o"
    subprocess.run([compiler] + flags + ["-isystem", str(work / "darwin-errno"),
                   "-D__DARWIN_UNIX03=1", "-D__DARWIN_C_LEVEL=200809L", "-Wno-override-init", "-Wno-sign-compare",
                   "-c", str(emulation / "src/conversion/errno.c"), "-o", str(errno_object)], check=True)
    (work / "generated/darlingserver").mkdir(parents=True)
    subprocess.run([sys.executable, str(server / "scripts/generate-rpc-wrappers.py"),
                    str(work / "generated/darlingserver/rpc.h"), str(work / "rpc-internal.h"),
                    str(work / "rpc.c"), "darlingserver/rpc.h"], check=True)
    definitions = ["-DDARLING_TEST_PATH_STAT_DISPATCH=1", "-DDARLING_TEST_CWD_DISPATCH=1"]
    profiles = (("cwd", []), ("public-open", ["-DDARLING_TEST_PUBLIC_FILE_OPEN=1"]),
                ("startup-streams", ["-DDARLING_TEST_STARTUP_PIPE_STREAMS=1"]),
                ("public-file-read", ["-DDARLING_TEST_PUBLIC_FILE_OPEN=1",
                                      "-DDARLING_TEST_STARTUP_PIPE_STREAMS=1",
                                      "-DDARLING_TEST_PUBLIC_FILE_READ=1"]),
                ("directories", ["-DDARLING_TEST_PUBLIC_FILE_OPEN=1", "-DDARLING_TEST_STARTUP_PIPE_STREAMS=1",
                                  "-DDARLING_TEST_PUBLIC_FILE_READ=1", "-DDARLING_TEST_PUBLIC_DIRECTORY=1"]),
                ("enumeration", ["-DDARLING_TEST_PUBLIC_FILE_OPEN=1", "-DDARLING_TEST_STARTUP_PIPE_STREAMS=1",
                                  "-DDARLING_TEST_PUBLIC_FILE_READ=1", "-DDARLING_TEST_PUBLIC_DIRECTORY=1",
                                  "-DDARLING_TEST_PUBLIC_ENUMERATION=1"]))
    failed = False
    for name, profile in profiles:
        binary = work / name
        print("cwd/stat probe variant: " + name, flush=True)
        subprocess.run([compiler] + flags + definitions + profile + ["-isystem", str(work / "generated"),
                        str(here / "macho-probe.c"), str(here / "cwd-probe-host.c"), str(errno_object),
                        "-Wl,--gc-sections", "-o", str(binary)], check=True)
        failed = subprocess.run([str(binary)]).returncode != 0 or failed
    sys.exit(1 if failed else 0)
