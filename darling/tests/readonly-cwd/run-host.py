#!/usr/bin/env python3
"""Exercise actual cwd wrappers and native resolver with explicit boundary seams."""
import os
import pathlib
import subprocess
import sys
import tempfile

here = pathlib.Path(__file__).resolve().parent
xnu = here.parents[2]
emulation = xnu / "darling/src/libsystem_kernel/emulation"
server = pathlib.Path(sys.argv[1]).resolve()
compiler = (sys.argv[2] if len(sys.argv) > 2 else None) or os.environ.get("CC_FOR_BUILD") or "cc"
with tempfile.TemporaryDirectory(prefix="darling-readonly-cwd-") as temporary:
    work = pathlib.Path(temporary)
    (work / "include/darling").mkdir(parents=True)
    (work / "include/darling/emulation").symlink_to(emulation / "include")
    (work / "override/darling/emulation/linux_premigration").mkdir(parents=True)
    (work / "override/darling/emulation/linux_premigration/elfcalls_wrapper.h").write_text(
        "long native_sysconf(int name);\n")
    (work / "darwin-errno/sys").mkdir(parents=True)
    (work / "darwin-errno/sys/errno.h").write_text((xnu / "bsd/sys/errno.h").read_text())
    (work / "fixture/private").mkdir(parents=True)
    resolver = emulation / "src/linux_premigration"
    (work / "resolver.c").write_text(
        '#define TEST 1\n#define main fixture_resolver_cli\n'
        '#include "' + str(resolver / "name_equivalence.c") + '"\n'
        '#include "' + str(resolver / "vchroot_userspace.c") + '"\n'
        '#undef main\n'
        'int fixture_set_root(int fd) { return __darling_vchroot(fd); }\n'
        'void fixture_release_root(void) { vch_prefix_fd_reset(); }\n')
    flags = ["-std=gnu11", "-Wall", "-Wextra", "-O1", "-g",
             "-I" + str(work / "override"), "-I" + str(work / "include"),
             "-I" + str(server / "include"), "-I" + str(here.parent / "ownership-inputs/include")]
    errno_object = work / "errno.o"
    subprocess.run([compiler] + flags + ["-isystem", str(work / "darwin-errno"),
        "-D__DARWIN_UNIX03=1", "-D__DARWIN_C_LEVEL=200809L", "-Wno-override-init", "-Wno-sign-compare", "-c",
        str(emulation / "src/conversion/errno.c"), "-o", str(errno_object)], check=True)
    sources = [emulation / ("src/xnu_syscall/bsd/" + path) for path in (
        "helper/misc/readonly_guest_cwd.c", "impl/unistd/chdir.c", "impl/unistd/fchdir.c",
        "impl/bsdthread/pthread_chdir.c", "impl/bsdthread/pthread_fchdir.c")]
    for name, defines in (("default", []), ("dyld", ["-DVARIANT_DYLD=1", "-DDARLING_TEST_CWD_DISPATCH=1"]),
                          ("managed", ["-DDARLING_TEST_CWD_DISPATCH=1"])):
        binary = work / name
        print("cwd wrapper variant: " + name, flush=True)
        subprocess.run([compiler] + flags + defines + [str(source) for source in sources] +
                       [str(work / "resolver.c"), str(here / "host.c"), str(errno_object),
                        "-o", str(binary)], check=True)
        subprocess.run([str(binary), str(work / "fixture")], check=True)
