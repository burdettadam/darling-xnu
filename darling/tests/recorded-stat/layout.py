"""Map pinned Darwin and Linux stat primitives for Linux host controls."""
import re


def fixture_linux_stat_header(xnu):
    """Keep production layouts while using the host's canonical Linux UAPI types.

    The production conversion header supplies these types for Darwin builds.
    Linux host headers may already declare them, so the host-only override must
    import the UAPI declarations instead of redeclaring their names. Both host
    runners require Linux x86_64; the include-order control checks its layout.
    """
    common = (xnu / "darling/src/libsystem_kernel/emulation/include/conversion/stat/common.h").read_text()
    kernel_types = ("typedef unsigned long long __kernel_ulong_t;\n"
                    "typedef long long __kernel_long_t;\n")
    assert common.count(kernel_types) == 2, "production Linux stat primitive declarations changed"
    return "#include <asm/posix_types.h>\n" + common.replace(kernel_types, "")


def fixture_stat_declarations(xnu):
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
                     for name in ("S_IFREG", "S_IFDIR", "S_IFLNK", "S_IFIFO", "S_IFCHR", "S_IFBLK", "S_IFMT"))
    mode += "\n" + "\n".join("#define S_IS" + kind + "(m) (((m) & S_IFMT) == " + bit + ")"
                                for kind, bit in (("REG", "S_IFREG"), ("DIR", "S_IFDIR"),
                                                  ("LNK", "S_IFLNK"), ("FIFO", "S_IFIFO"),
                                                  ("CHR", "S_IFCHR"), ("BLK", "S_IFBLK")))
    return declarations, mode
