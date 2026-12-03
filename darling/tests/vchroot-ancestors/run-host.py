#!/usr/bin/env python3
"""Exercise the actual resolver with bounded ordinary-native lookup interleavings."""
import argparse
import os
from pathlib import Path
import platform
import shlex
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", help="read production sources from this git revision")
    parser.add_argument("--sanitize", action="store_true")
    parser.add_argument("--cc", default=os.environ.get("CC_FOR_BUILD", "cc"))
    args = parser.parse_args()
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        print("BLOCKED: ancestor controls require Linux x86_64", flush=True)
        return 2
    here = Path(__file__).resolve().parent
    checkout = here.parents[2]
    source = "darling/src/libsystem_kernel/emulation/"

    def read(relative):
        if args.baseline:
            return subprocess.run(["git", "show", args.baseline + ":" + relative],
                                  cwd=checkout, check=True, capture_output=True,
                                  text=True, timeout=20).stdout
        return (checkout / relative).read_text()

    with tempfile.TemporaryDirectory(prefix="darling-vchroot-ancestors-") as temporary:
        work = Path(temporary)
        (work / "fixture").mkdir()
        include = work / "include/darling/emulation/linux_premigration"
        include.mkdir(parents=True)
        (include / "vchroot_expand.h").write_text(read(source + "include/linux_premigration/vchroot_expand.h"))
        (work / "resolver-body.c").write_text(read(source + "src/linux_premigration/vchroot_userspace.c"))
        for name in ("name_equivalence.c", "name_equivalence.h", "unicode_decomposition.h"):
            (work / name).write_text(read(source + "src/linux_premigration/" + name))
        compiler = shlex.split(args.cc)
        flags = ["-std=gnu11", "-Wall", "-Wextra", "-g", "-O1",
                 "-Wno-unused-parameter", "-Wno-sign-compare", "-Wno-cpp",
                 "-I" + str(work / "include"), "-I" + str(work)]
        if args.sanitize:
            flags += ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
        subprocess.run(compiler + flags + [str(here / "host.c"), "-o", str(work / "test")],
                       check=True, timeout=30)
        environment = os.environ.copy()
        if args.sanitize:
            environment.setdefault("ASAN_OPTIONS", "detect_leaks=0")
        return subprocess.run([str(work / "test"), str(work / "fixture")],
                              env=environment, timeout=20).returncode


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print("FAIL: ancestor driver: " + str(error), flush=True)
        raise SystemExit(2)
