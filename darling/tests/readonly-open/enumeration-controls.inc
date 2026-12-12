/* Public wrappers use controlled authority/owner results. Record layout is
 * checked against declarations extracted from the pinned public dirent.h. */
#include <darlingserver/recorded-dirent.h>

_Static_assert(offsetof(struct fixture_legacy_dirent, d_name) == 8, "legacy public name offset");
_Static_assert(offsetof(struct fixture_wide_dirent, d_name) == 21, "wide public name offset");
_Static_assert(sizeof(((struct fixture_legacy_dirent*)0)->d_ino) == 4, "legacy inode width");
_Static_assert(sizeof(((struct fixture_wide_dirent*)0)->d_ino) == 8, "wide inode width");
_Static_assert(sizeof(((struct fixture_wide_dirent*)0)->d_seekoff) == 8, "wide cookie width");

long guest_mount_describe(const char* path, unsigned long long fsid, struct bsd_statfs64* output)
{
    output->f_fsid = fsid;
    memcpy(output->f_fstypename, "native", 7);
    memcpy(output->f_mntonname, "/native", 8);
    memcpy(output->f_mntfromname, "native-fixture", 15);
    return 0;
}

long guest_mount_statfs(const char* path, struct bsd_statfs64* output)
{
    memset(output, 0, sizeof(*output)); output->f_bsize = 4096;
    return guest_mount_describe(path, 91, output);
}

static void native_enumeration_controls(int native)
{
    struct bsd_statfs legacy;
    struct bsd_statfs64 wide;
    unsigned retained = acquisitions;
    struct linux_stat native_status;
    if (syscall(SYS_fstat, native, &native_status)) abort();
    check(sys_fstatfs(native, &legacy) == 0 && sys_fstatfs64(native, &wide) == 0 &&
        legacy.f_fsid == (unsigned int)native_status.st_dev &&
        wide.f_fsid == (unsigned int)native_status.st_dev && acquisitions == retained,
        "Legacy descriptor statfs layouts retain the original native callback without capture");
    check(sys_statfs("/native", &legacy) == 0 && sys_statfs64("/native", &wide) == 0 &&
        !strcmp(legacy.f_mntonname, "/native") && !strcmp(wide.f_mntonname, "/native"),
        "Legacy pathname statfs layouts retain the original mount projection");
    char path[] = "/tmp/darling-enumeration-native.XXXXXX";
    if (!mkdtemp(path)) abort();
    int directory = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (directory < 0) abort();
    unsigned char bytes[2048];
    int64_t base = -1;
    size_t large_request = (size_t)UINT32_MAX + 1;
    check(sys_getdirentries64(directory, (char*)bytes, large_request, &base) > 0 &&
        acquisitions == retained, "native wide enumeration preserves a count above the legacy32-bit width");
    if (lseek(directory, 0, SEEK_SET) < 0) abort();
    long legacy_base = -1;
    check(sys_getdirentries(directory, (char*)bytes, sizeof(bytes), &legacy_base) > 0,
        "native legacy enumeration remains available in every wrapper profile");
    close(directory);
    if (rmdir(path)) abort();
}

#if defined(DARLING_TEST_PUBLIC_ENUMERATION) && !defined(VARIANT_DYLD)
static unsigned directory_reads, directory_seeks, filesystem_paths, filesystem_descriptors;
static size_t directory_requested;
static uint32_t directory_layout;
static int directory_error, filesystem_error, filesystem_case;

static void fixture_volume(struct darling_recorded_statfs* value)
{
    memset(value, 0, sizeof(*value));
    value->present = DARLING_RECORDED_STATFS_REQUIRED | DARLING_RECORDED_STATFS_FILES;
    value->files = 101; value->fsid0 = 301; value->flags = DARLING_RECORDED_STATFS_READONLY;
    value->type_name_length = 9; memcpy(value->type_name, "recorded", 9);
    value->mount_name_length = 2; memcpy(value->mount_name, "/", 2);
    value->source_name_length = 42; memcpy(value->source_name, "recorded:0123456789abcdef0123456789abcdef", 42);
    if (filesystem_case == 1) value->flags = 3;
    if (filesystem_case == 2) {
        value->present |= DARLING_RECORDED_STATFS_TYPE;
        value->filesystem_type = (uint32_t)INT16_MAX + 1;
    }
    if (filesystem_case == 3) value->files = UINT64_MAX;
}

int darling_readonly_statfs_path(const char* path, size_t length, struct darling_recorded_statfs* value)
{
    ++filesystem_paths;
    if (length != strlen(path) || length >= sizeof(captured_path)) abort();
    memcpy(captured_path, path, length + 1); fixture_volume(value);
    return filesystem_error;
}

int darling_readonly_statfs_descriptor(const struct darling_readonly_operand* operand,
    struct darling_recorded_statfs* value)
{
    ++filesystem_descriptors;
    if (regular_index(operand->fd) < 0) return -EBADF;
    fixture_volume(value); return filesystem_error;
}

long darling_readonly_directory_read_guest(const struct darling_readonly_operand* operand,
    void* output, size_t count, void* basep, uint32_t layout)
{
    ++directory_reads; directory_requested = count; directory_layout = layout;
    if (directory_error) return directory_error;
    int index = regular_index(operand->fd);
    if (index < 0) return -EBADF;
    if (!count) return -EINVAL;
    if (!basep) return -EFAULT;
    uint64_t start = reader_positions[index];
    if (start) { memcpy(basep, &start, 8); return 0; }
    const struct darling_recorded_dirent entry = {42, 1, DARLING_RECORDED_KIND_REGULAR, 5, (const uint8_t*)"entry"};
    size_t written;
    if (!output) return -EFAULT;
    int result = darling_recorded_dirent_encode(layout, &entry, output, count, &written);
    if (result) return -EINVAL;
    memcpy(basep, &start, 8); reader_positions[index] = 1;
    return (long)written;
}

int darling_readonly_directory_seek(const struct darling_readonly_operand* operand,
    int64_t offset, int origin, uint64_t* position)
{
    ++directory_seeks;
    if (directory_error) return directory_error;
    int index = regular_index(operand->fd);
    if (index < 0) return -EBADF;
    if ((origin != SEEK_SET && origin != SEEK_CUR) || offset < 0 ||
        (origin == SEEK_CUR && offset) || (origin == SEEK_SET && offset > 1)) return -EINVAL;
    if (origin == SEEK_SET) reader_positions[index] = (uint64_t)offset;
    *position = reader_positions[index]; return 0;
}

static void enumeration_controls(void)
{
    int directory = (int)sys_open_nocancel("/directory", BSD_O_RDONLY, 0);
    int separate = (int)sys_open_nocancel("/directory", BSD_O_RDONLY, 0);
    int file = (int)sys_open_nocancel("/object", BSD_O_RDONLY, 0);
    if (directory < 0 || separate < 0 || file < 0) abort();
    int alias = (int)sys_dup(directory);
    if (alias < 0) abort();
    struct bsd_statfs legacy;
    struct bsd_statfs64 wide, from_path;
    unsigned before = native_calls;
    check(sys_fstatfs(directory, &legacy) == 0 && sys_fstatfs64(alias, &wide) == 0 &&
        legacy.f_fsid == 301 && wide.f_fsid == 301 && legacy.f_files == 101 && wide.f_files == 101 &&
        legacy.f_bsize == -1 && legacy.f_iosize == -1 && wide.f_bsize == UINT32_MAX && wide.f_iosize == -1 &&
        legacy.f_blocks == -1 && wide.f_blocks == -1 && legacy.f_bfree == -1 && wide.f_bavail == -1 &&
        legacy.f_owner == UINT32_MAX && legacy.f_type == -1 && wide.f_type == UINT32_MAX &&
        wide.f_fssubtype == UINT32_MAX && legacy.f_flags == 1 && wide.f_flags == 1 && native_calls == before,
        "selected statfs layouts expose logical identity and explicit unavailable fields without backing metadata");
    check(!strcmp(wide.f_fstypename, "recorded") && !strcmp(wide.f_mntonname, "/") &&
        !strcmp(wide.f_mntfromname, "recorded:0123456789abcdef0123456789abcdef") &&
        !memcmp(wide.f_reserved4, (long long[4]){0}, sizeof(wide.f_reserved4)) &&
        !memcmp(legacy.f_reserved4, (long[4]){0}, sizeof(legacy.f_reserved4)),
        "volume names are NUL-terminated and reserved fields remain zero");
    char path[32] = "relative/object"; mutate_path = path;
    check(sys_statfs64(path, &from_path) == 0 && !strcmp(path, "changed") &&
        !strcmp(captured_path, "relative/object") && !memcmp(&wide, &from_path, sizeof(wide)) &&
        sys_fstatfs64(file, &from_path) == 0 && !memcmp(&wide, &from_path, sizeof(wide)),
        "captured relative paths regular files and directory aliases project the same selected volume");
    before = filesystem_paths;
    check(sys_statfs64(NULL, &wide) == bsd(-EFAULT) && sys_statfs("", &legacy) == bsd(-ENOENT) &&
        filesystem_paths == before, "invalid statfs paths fail before the authority call");
    unsigned char output[sizeof(wide)]; memset(output, 0x5a, sizeof(output));
    filesystem_case = 1;
    check(sys_fstatfs64(directory, (struct bsd_statfs64*)output) == bsd(-EBADMSG) &&
        output[0] == 0x5a && output[sizeof(output) - 1] == 0x5a,
        "malformed volume metadata leaves the public output untouched");
    filesystem_case = 2;
    check(sys_fstatfs(directory, &legacy) == bsd(-EOVERFLOW) && sys_fstatfs64(directory, &wide) == 0 &&
        wide.f_type == (uint32_t)INT16_MAX + 1, "legacy numeric type narrowing is checked before publication");
    filesystem_case = 3;
    check(sys_fstatfs(directory, &legacy) == bsd(-EOVERFLOW) && sys_fstatfs64(directory, &wide) == 0 &&
        (uint64_t)wide.f_files == UINT64_MAX, "wide counts retain their bits while unrepresentable legacy counts fail");
    filesystem_case = 0; copy_limit = 32;
    check(sys_fstatfs64(directory, (struct bsd_statfs64*)output) == bsd(-EFAULT) && output[32] == 0x5a,
        "short counted statfs output reports EFAULT without claiming to roll back its written prefix");
    copy_limit = -1;
    check(sys_fstatfs64(directory, NULL) == bsd(-EFAULT), "statfs rejects an inaccessible output through counted delivery");
    int pipe_ends[2]; if (pipe2(pipe_ends, O_CLOEXEC)) abort(); register_pipe(pipe_ends[0]);
    before = filesystem_descriptors;
    check(sys_fstatfs64(pipe_ends[0], &wide) == bsd(-EOPNOTSUPP) && filesystem_descriptors == before &&
        sys_fstatfs64(-1, &wide) == bsd(-EBADF), "owned pipes and invalid slots never disclose native filesystem metadata");
    unsigned char records[8192]; memset(records, 0x5a, sizeof(records));
    int64_t base = -1;
    long count = sys_getdirentries64(alias, (char*)records, sizeof(records), &base);
    uint16_t record_length, name_length;
    uint64_t inode, cookie;
    memcpy(&inode, records + offsetof(struct fixture_wide_dirent, d_ino), sizeof(inode));
    memcpy(&cookie, records + offsetof(struct fixture_wide_dirent, d_seekoff), sizeof(cookie));
    memcpy(&record_length, records + offsetof(struct fixture_wide_dirent, d_reclen), sizeof(record_length));
    memcpy(&name_length, records + offsetof(struct fixture_wide_dirent, d_namlen), sizeof(name_length));
    check(count == 32 && base == 0 && directory_requested == 8192 && directory_layout == 2 &&
        inode == 42 && cookie == 1 && record_length == 32 && name_length == 5 &&
        records[offsetof(struct fixture_wide_dirent, d_type)] == 8 &&
        !memcmp(records + offsetof(struct fixture_wide_dirent, d_name), "entry", 6) && records[8191] == 0x5a &&
        !memcmp(records + 27, (unsigned char[5]){0}, 5) &&
        sys_lseek(directory, 0, SEEK_CUR) == 1 && sys_lseek(separate, 0, SEEK_CUR) == 0,
        "wide public records use the pinned layout preserve the optional footer and share only alias positions");
    long legacy_base = -1;
    count = sys_getdirentries(separate, (char*)records, sizeof(records), &legacy_base);
    uint32_t legacy_inode;
    memcpy(&legacy_inode, records + offsetof(struct fixture_legacy_dirent, d_ino), sizeof(legacy_inode));
    memcpy(&record_length, records + offsetof(struct fixture_legacy_dirent, d_reclen), sizeof(record_length));
    check(count == 16 && legacy_base == 0 && legacy_inode == 42 && record_length == 16 &&
        directory_layout == 1 && records[offsetof(struct fixture_legacy_dirent, d_namlen)] == 5 &&
        records[offsetof(struct fixture_legacy_dirent, d_type)] == 8 &&
        !memcmp(records + offsetof(struct fixture_legacy_dirent, d_name), "entry", 6) && records[14] == 0 && records[15] == 0,
        "legacy public records use their separate inode and name layout");
    check(sys_getdirentries64(directory, NULL, sizeof(records), &base) == 0 && base == 1,
        "successful EOF can return its cookie without accessing the record buffer");
    check(sys_lseek(directory, 0, SEEK_SET) == 0 &&
        sys_getdirentries64(directory, (char*)records, (size_t)UINT32_MAX + 1, &base) == 32 &&
        directory_requested == (size_t)UINT32_MAX + 1,
        "the selected wide syscall forwards the full public size_t argument");
    before = directory_reads;
    check(sys_getdirentries64(file, (char*)records, sizeof(records), &base) == bsd(-ENOTDIR) &&
        sys_getdirentries(pipe_ends[0], (char*)records, sizeof(records), &legacy_base) == bsd(-ENOTDIR) &&
        sys_getdirentries64(-1, (char*)records, sizeof(records), &base) == bsd(-EBADF) && directory_reads == before,
        "typed enumeration rejects nondirectories and invalid descriptors before its owner call");
    directory_error = -EFAULT; before = releases;
    check(sys_getdirentries64(directory, (char*)records, sizeof(records), &base) == bsd(-EFAULT) &&
        releases == before + 1, "failed owner publication releases the retained operand exactly once");
    directory_error = 0; filesystem_error = -ESTALE; before = native_calls;
    check(sys_fstatfs64(directory, &wide) == bsd(-ESTALE) && sys_statfs64("/directory", &wide) == bsd(-ESTALE) &&
        native_calls == before, "selected filesystem refusal never falls back to native metadata");
    filesystem_error = 0;
    sys_close_nocancel(directory); sys_close_nocancel(alias); sys_close_nocancel(separate); sys_close_nocancel(file);
    close(pipe_ends[0]); close(pipe_ends[1]);
}
#endif
