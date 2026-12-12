#!/usr/bin/env python3
"""Check the actual selected-root accessor against the matching loader header."""
import argparse
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--baseline", help="read the accessor from this XNU revision")
    parser.add_argument("--cc", default="cc")
    args = parser.parse_args()
    here = Path(__file__).resolve().parent
    checkout = here.parents[2]
    relative = "darling/src/libsystem_kernel/emulation/src/other/mach/lkm.c"
    if args.baseline:
        source = subprocess.run(["git", "show", args.baseline + ":" + relative],
                                cwd=checkout, check=True, text=True,
                                capture_output=True).stdout
    else:
        source = (checkout / relative).read_text()
    start = source.index("const char* elfcalls_get_selected_runtime_root(void)")
    end = source.index("\n}", start) + 2
    with tempfile.TemporaryDirectory(prefix="darling-elfcalls-selected-root-") as directory:
        work = Path(directory)
        accessor = work / "accessor.inc"
        accessor.write_text(source[start:end] + "\n")
        header = args.root.resolve() / "src/startup/mldr/elfcalls"
        command = [args.cc, "-std=c11", "-D_GNU_SOURCE", "-Wall", "-Wextra", "-Werror",
                   "-O1", "-g", "-I" + str(header),
                   '-DACCESSOR_INC="' + str(accessor) + '"',
                   str(here / "host.c"), "-o", str(work / "test")]
        subprocess.run(command, check=True, timeout=30)
        return subprocess.run([str(work / "test")], timeout=15).returncode


if __name__ == "__main__":
    raise SystemExit(main())
