#!/usr/bin/env python3
"""Extract complete production helper/converter bodies for the native boundary.

The unrelated guest mount-description service is supplied by the fixture; the
descriptor statfs operations and their conversion remain production code.
"""
from pathlib import Path
import re
import sys


def function(source, name):
    match = re.search(r"^(?:static\s+)?(?:long|void|unsigned int|unsigned long long)\s+" +
                      re.escape(name) + r"\s*\(", source, re.M)
    if not match:
        raise ValueError("Missing complete production function: " + name)
    opening = source.index("{", match.start())
    depth, end = 1, opening + 1
    while depth:
        if source[end] == "{":
            depth += 1
        elif source[end] == "}":
            depth -= 1
        end += 1
    return source[match.start():end] + "\n"


emulation, output = map(Path, sys.argv[1:])
mount = (emulation / "src/xnu_syscall/bsd/helper/stat/guest_mount.c").read_text()
conversion = (emulation / "src/conversion/stat/common.c").read_text()
text = """#include <darling/emulation/xnu_syscall/bsd/helper/stat/guest_mount.h>
#include <darling/emulation/xnu_syscall/bsd/helper/stat/linux_statfs.h>
#include <darling/emulation/conversion/errno.h>
"""
text += function(conversion, "statfs_flags_linux_to_bsd")
text += function(conversion, "statfs_linux_to_bsd64")
text += function(mount, "guest_mount_fsid")
text += function(mount, "guest_mount_statfs_fd")
output.write_text(text)
