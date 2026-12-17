#!/usr/bin/env python3
"""Compile the ordinary fork wrapper against matching loader and Server headers."""
import argparse
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True, help="Darling source root")
    parser.add_argument("--server", type=Path, help="override the Server source path")
    parser.add_argument("--cc", default="cc")
    args = parser.parse_args()
    here = Path(__file__).resolve().parent
    server = args.server or args.root / "src/external/darlingserver"
    emulation = here.parents[1] / "src/libsystem_kernel/emulation/src"
    fork = (emulation / "xnu_syscall/bsd/impl/process/fork.c").read_text()
    loader = (emulation / "linux_premigration/elfcalls_wrapper.c").read_text()
    with tempfile.TemporaryDirectory(prefix="fork-operation-") as tmp:
        work = Path(tmp)
        (work / "darlingserver").mkdir()
        subprocess.run(["python3", str(server / "scripts/generate-rpc-wrappers.py"),
                        str(work / "darlingserver/rpc.h"), str(work / "rpc.internal.h"),
                        str(work / "rpc.c"), "darlingserver/rpc.h"], check=True, timeout=20)
        # Keep the actual size check, accessor, parent wait and entire fork body.
        macro = loader[loader.index("#define ELFCALLS_HAS_FIELD"):loader.index("struct elf_calls* elfcalls(")]
        start = loader.index("const struct elf_calls* native_fork_operations(void)")
        accessor = loader[start:loader.index("\n}", start) + 2]
        (work / "fork.inc").write_text(macro + accessor + "\n" +
            fork[fork.index("extern _libkernel_functions_t _libkernel_functions;"):])
        for variant, flags in (("ordinary", ["-DDARLING_TEST_ORDINARY_FORK_OPERATIONS=1"]),
                               ("legacy", [])):
            print("fork client:", variant, flush=True)
            subprocess.run([args.cc, "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-O1",
                            "-isystem", str(work), "-I" + str(server / "include"),
                            "-I" + str(args.root / "src/startup/mldr/elfcalls"),
                            "-DDARLING_TEST_PUBLIC_PATH_QUERIES=1", *flags,
                            str(here / "host.c"), "-o", str(work / variant)], check=True, timeout=30)
            subprocess.run([str(work / variant)], check=True, timeout=15)


if __name__ == "__main__":
    main()
