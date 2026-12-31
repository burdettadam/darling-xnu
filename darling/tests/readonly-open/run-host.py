#!/usr/bin/env python3
"""Compile the opt-in wrappers with explicit transport and pathname seams."""
import os
import pathlib
import importlib.util
import platform
import re
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
if platform.system() != "Linux" or platform.machine() != "x86_64":
    sys.exit("BLOCKED: public open wrapper fixture requires Linux x86_64")
here = pathlib.Path(__file__).resolve().parent
xnu = here.parents[2]
emulation = xnu / "darling/src/libsystem_kernel/emulation"
server = pathlib.Path(sys.argv[1]).resolve()
compiler = (sys.argv[2] if len(sys.argv) > 2 else None) or os.environ.get("CC_FOR_BUILD") or "cc"
with tempfile.TemporaryDirectory(prefix="darling-readonly-open-") as temporary:
    work = pathlib.Path(temporary)
    (work / "include/darling").mkdir(parents=True)
    (work / "include/darling/emulation").symlink_to(emulation / "include")
    (work / "include/fcntl.h").write_text(
        # Exercise the UAPI dependency also on hosts with older glibc headers.
        "#include <linux/openat2.h>\n"
        "#define stat fixture_host_stat\n#define stat64 fixture_host_stat64\n"
        "#include_next <fcntl.h>\n#undef stat\n#undef stat64\n")
    spec = importlib.util.spec_from_file_location("readonly_open_stat_layout", here.parent / "recorded-stat/layout.py")
    layout = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(layout)
    declarations, mode = layout.fixture_stat_declarations(xnu)
    stat_override = work / "override/darling/emulation/conversion/stat"
    stat_override.mkdir(parents=True)
    (stat_override / "common.h").write_text(layout.fixture_linux_stat_header(xnu))
    (work / "include/sys").mkdir()
    (work / "include/sys/stat.h").write_text(
        "#ifndef FIXTURE_PUBLIC_STAT_H\n#define FIXTURE_PUBLIC_STAT_H\n"
        "#include <stdint.h>\n#include <time.h>\n#define _DARWIN_C_SOURCE 1\n" +
        "".join("#undef " + name + "\n" for name in re.findall(r"^#define (S_[A-Z]+)", mode, re.M)) +
        mode + "\n" + declarations + "\n#endif\n")
    # Bind the shared emitter to the pinned public directory layouts, rather
    # than restating its private offset constants in this wrapper fixture.
    dirent = (xnu / "bsd/sys/dirent.h").read_text()
    lines = dirent.splitlines()
    first = next(i for i, line in enumerate(lines) if line.startswith("#define __DARWIN_STRUCT_DIRENTRY "))
    last = first
    while lines[last].endswith("\\"):
        last += 1
    wide_dirent = "\n".join(lines[first:last + 1])
    legacy_dirent = re.search(r"^struct dirent \{\n.*?^\};", dirent, re.M | re.S).group(0)
    legacy_dirent = legacy_dirent.replace("struct dirent", "struct fixture_legacy_dirent")
    public_dirent = wide_dirent + "\n" + legacy_dirent
    for source, target in (("__uint64_t", "uint64_t"), ("__uint16_t", "uint16_t"),
                           ("__uint8_t", "uint8_t"), ("ino_t", "uint32_t")):
        public_dirent = re.sub(r"\b" + source + r"\b", target, public_dirent)
    (work / "include/sys/dirent.h").write_text(
        "#ifndef FIXTURE_DIRENT_H\n#define FIXTURE_DIRENT_H\n#include <stdint.h>\n"
        "#define __DARWIN_MAXNAMLEN 255\n#define __DARWIN_MAXPATHLEN 1024\n" + public_dirent +
        "\nstruct fixture_wide_dirent __DARWIN_STRUCT_DIRENTRY;\n#endif\n")
    fcntl_header = (xnu / "bsd/sys/fcntl.h").read_text()
    fcntl_values = re.findall(r"^#define\s+(F_[A-Z0-9_]+)\s+(0x[0-9a-fA-F]+|[0-9]+)\b", fcntl_header, re.M)
    (work / "include/sys/fcntl.h").write_text(
        "#ifndef FIXTURE_FCNTL_H\n#define FIXTURE_FCNTL_H\n#include <fcntl.h>\n" +
        "".join("#undef " + name + "\n#define " + name + " " + value + "\n" for name, value in fcntl_values) +
        "#ifndef EBADEXEC\n#define EBADEXEC 85\n#endif\n"
        "typedef struct { long long fs_file_start; void* fs_blob_start; unsigned long fs_blob_size; } fsignatures_t;\n"
        "typedef struct { long long lv_file_start; unsigned long lv_error_message_size; void* lv_error_message; } fchecklv_t;\n"
        "#endif\n")
    (work / "include/_libkernel_init.h").write_text(
        "typedef struct { int (*kqueue_close)(int); void (*kqueue_closed_fd)(int); } "
        "*_libkernel_functions_t;\n")
    override = work / "override/darling/emulation/linux_premigration"
    override.mkdir(parents=True)
    (override / "elfcalls_wrapper.h").write_text("long native_sysconf(int name);\n")
    (override / "signal").mkdir()
    (override / "signal/sigexc.h").write_text(
        "#include <stdint.h>\n#include <stdbool.h>\n"
        "static inline uintptr_t sigexc_interruptions(void) { return 0; }\n"
        "static inline bool sigexc_only_unseen_since(uintptr_t count) { return false; }\n")
    # fcntl uses the private monotonic clock, without calling Mach traps.
    mach = work / "include/mach"
    mach.mkdir()
    (mach / "mach_time.h").write_text("typedef struct mach_timebase_info *mach_timebase_info_t;\n")
    (mach / "kern_return.h").write_text("typedef int kern_return_t;\n")
    csops = work / "override/darling/emulation/xnu_syscall/bsd/impl/misc"
    csops.mkdir(parents=True)
    (csops / "csops.h").write_text("#include <stdint.h>\n#include <darlingserver/rpc-supplement.h>\nuint32_t cs_own_policy(void);\n")
    (work / "darwin-errno/sys").mkdir(parents=True)
    (work / "darwin-errno/sys/errno.h").write_text((xnu / "bsd/sys/errno.h").read_text())
    (work / "generated/darlingserver").mkdir(parents=True)
    subprocess.run([sys.executable, str(server / "scripts/generate-rpc-wrappers.py"),
        str(work / "generated/darlingserver/rpc.h"), str(work / "rpc-internal.h"),
        str(work / "rpc.c"), "darlingserver/rpc.h"], check=True)
    # Import the actual Darwin definitions absent from the native fixture's headers.
    # Load the host sigset_t before duct_signals.h suppresses its declaration.
    extra = ["#include <signal.h>", "#undef __sigset_t_defined",
             "#include <darling/emulation/conversion/signal/duct_signals.h>"]
    for relative, names in (("bsd/sys/fcntl.h", {"O_DP_AUTHENTICATE", "AUTH_OPEN_NOAUTHFD",
                                                "F_GETPATH", "F_GETPATH_NOFIRMLINK"}),
                            ("bsd/sys/errno.h", {"EAUTH", "ENOTCAPABLE"})):
        for line in (xnu / relative).read_text().splitlines():
            fields = line.split()
            if len(fields) >= 3 and fields[0] == "#define" and fields[1] in names:
                extra.append(line)
    # Keep Linux's flags available for independent host readback.
    for name in ("O_SYNC", "O_DSYNC", "O_ASYNC"):
        header = fcntl_header if name == "O_ASYNC" else (
            xnu / "bsd/sys/_types" / ("_" + name.lower() + ".h")).read_text()
        value, = re.findall(r"^#define\s+" + name + r"\s+(0x[0-9a-fA-F]+|[0-9]+)\b", header, re.M)
        extra.append("#define GUEST_" + name + " " + value)
    extra_header = work / "darwin-open-extra.h"
    extra_header.write_text("\n".join(extra) + "\n")
    flags = ["-include", str(extra_header), "-D_GNU_SOURCE", "-Ulinux", "-std=gnu11", "-fstack-protector-strong",
             "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
             "-Wno-attributes", "-ffunction-sections", "-fdata-sections", "-O1", "-g", "-I" + str(work / "override"),
             "-I" + str(work / "include"), "-isystem", str(work / "generated"),
             "-isystem", str(server / "include"),
             "-I" + str(here.parent / "ownership-inputs/include")]
    for name, defines in (("before", ["-DFIXTURE_UAPI_FIRST=1"]), ("after", [])):
        print("public open wrapper Linux UAPI include order: " + name, flush=True)
        subprocess.run([compiler] + flags + defines +
            ["-fsyntax-only", str(here / "include-order.c")], check=True)
    errno_object = work / "errno.o"
    subprocess.run([compiler] + flags + ["-isystem", str(work / "darwin-errno"),
        "-D__DARWIN_UNIX03=1", "-D__DARWIN_C_LEVEL=200809L", "-Wno-override-init", "-Wno-sign-compare", "-c",
        str(emulation / "src/conversion/errno.c"), "-o", str(errno_object)], check=True)
    sources = [emulation / ("src/xnu_syscall/bsd/" + name) for name in (
        "helper/misc/readonly_guest_file.c", "helper/misc/owned_pipe.c", "impl/fcntl/open.c", "impl/fcntl/openat.c",
        "helper/stat/readonly_guest_stat.c", "impl/stat/fstat.c", "impl/stat/fstatat.c", "impl/fcntl/fcntl.c",
        "helper/stat/readonly_guest_statfs.c", "impl/stat/statfs.c", "impl/stat/fstatfs.c", "impl/dirent/getdirentries.c",
        "helper/misc/readonly_guest_cwd.c", "helper/misc/common_at.c", "impl/misc/fsctl.c",
        "impl/unistd/fchdir.c", "impl/bsdthread/pthread_fchdir.c",
        "impl/unistd/read.c", "impl/unistd/pread.c", "impl/unistd/readv.c", "impl/unistd/preadv.c",
        "impl/unistd/write.c", "impl/unistd/pwrite.c", "impl/unistd/writev.c", "impl/unistd/pwritev.c",
        "impl/unistd/dup.c", "impl/unistd/dup2.c", "impl/unistd/close.c", "impl/unistd/lseek.c",
        "impl/unistd/pipe.c", "impl/network/socketpair.c")]
    mount_source = (emulation / "src/xnu_syscall/bsd/helper/stat/guest_mount.c").read_text()
    mount_fsid = re.search(r"^unsigned long long guest_mount_fsid\([^\n]+\n\{.*?^\}",
                           mount_source, re.M | re.S).group(0)
    mount_fsid_source = work / "mount-fsid.c"
    mount_fsid_source.write_text(mount_fsid + "\n")
    sources.append(mount_fsid_source)
    sources.append(emulation / "src/conversion/fcntl/open.c")
    sources += [emulation / ("src/conversion/stat/" + name) for name in ("common.c", "recorded.c")]
    candidate = ["-DDARLING_TEST_PUBLIC_FILE_OPEN=1", "-DDARLING_TEST_CWD_DISPATCH=1",
                 "-DDARLING_TEST_PATH_STAT_DISPATCH=1"]
    pipes = ["-DDARLING_TEST_STARTUP_PIPE_STREAMS=1", "-DDARLING_TEST_CWD_DISPATCH=1",
             "-DDARLING_TEST_PATH_STAT_DISPATCH=1"]
    # Exercise the real pipe adapter, keeping the other admission seams in
    # host.c. Localize the adapter's other entry points before section GC.
    pipe_adapter = work / "pipe-adapter.o"
    subprocess.run([compiler] + flags + pipes + ["-c",
        str(emulation / "src/xnu_syscall/bsd/helper/misc/readonly_descriptor.c"),
        "-o", str(pipe_adapter)], check=True)
    subprocess.run(["objcopy", "--keep-global-symbol=darling_readonly_create_pipe",
        str(pipe_adapter)], check=True)
    files = candidate + pipes + ["-DDARLING_TEST_PUBLIC_FILE_READ=1"]
    directories = files + ["-DDARLING_TEST_PUBLIC_DIRECTORY=1"]
    enumeration = directories + ["-DDARLING_TEST_PUBLIC_ENUMERATION=1"]
    for compile_profile, defines in (("default", []),
            ("dyld", ["-DVARIANT_DYLD=1"] + enumeration), ("enumeration", enumeration)):
        for wrapper, extra in (("statfs", []), ("fstatfs", ["-DFIXTURE_DESCRIPTOR_STATFS=1"])):
            print("fortified string compile: " + compile_profile + "/" + wrapper, flush=True)
            subprocess.run([compiler] + flags + defines + extra +
                ["-fsyntax-only", str(here / "fortified-statfs.c")], check=True)
    for name, defines in (("default", []),
            ("dyld", ["-DVARIANT_DYLD=1"] + enumeration), ("candidate", candidate),
            ("owned-pipes", pipes), ("regular-files", files), ("directories", directories),
            ("enumeration", enumeration), ("paths", enumeration + ["-DDARLING_TEST_PUBLIC_PATH_QUERIES=1"])):
        binary = work / name
        print("public open wrapper variant: " + name, flush=True)
        extra = [str(pipe_adapter)] if pipes[0] in defines and "-DVARIANT_DYLD=1" not in defines else []
        subprocess.run([compiler] + flags + defines + extra + [str(source) for source in sources] +
            [str(here / "host.c"), str(errno_object), "-Wl,--gc-sections", "-o", str(binary)], check=True)
        subprocess.run([str(binary)], check=True)
