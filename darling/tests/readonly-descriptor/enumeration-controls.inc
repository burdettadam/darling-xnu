/* The actual adapter with controlled generated-call results. Server-owned
 * record encoding, guest-memory publication and shared cursor commits are
 * covered by its separate owner/description controls, not simulated here. */
static unsigned enumeration_reads, enumeration_seeks, volume_paths, volume_descriptors;
static uint64_t enumeration_actual, enumeration_requested, enumeration_destination, enumeration_base;
static uint64_t enumeration_position;
static uint32_t enumeration_layout;
static int enumeration_error, volume_error, volume_case;

int dserver_rpc_readonly_filesystem_directory_read(int descriptor, uint64_t destination,
    uint64_t requested, uint64_t base, uint32_t layout, uint64_t* actual)
{
    ++enumeration_reads;
    if (!lookup(descriptor)) return -EBADF;
    enumeration_requested = requested; enumeration_destination = destination;
    enumeration_base = base; enumeration_layout = layout;
    *actual = enumeration_actual;
    return enumeration_error;
}

int dserver_rpc_readonly_filesystem_directory_seek(int descriptor, int64_t offset,
    uint32_t origin, uint64_t* position)
{
    ++enumeration_seeks;
    if (!lookup(descriptor)) return -EBADF;
    check(offset >= 0 && (origin == 0 || (origin == 1 && !offset)),
        "only supported directory cookie operations reach transport");
    *position = enumeration_position;
    return enumeration_error;
}

#define VOLUME_OUTPUTS uint32_t* present, uint32_t* block_size, int32_t* io_size, \
    uint64_t* blocks, uint64_t* free_blocks, uint64_t* available_blocks, uint64_t* files, \
    uint64_t* free_files, int32_t* fsid0, int32_t* fsid1, uint32_t* owner, \
    uint32_t* filesystem_type, uint32_t* flags, uint32_t* subtype, \
    uint32_t* type_name_length, uint8_t* type_name, uint32_t* mount_name_length, \
    uint8_t* mount_name, uint32_t* source_name_length, uint8_t* source_name
#define VOLUME_FIELDS present, block_size, io_size, blocks, free_blocks, available_blocks, \
    files, free_files, fsid0, fsid1, owner, filesystem_type, flags, subtype, \
    type_name_length, type_name, mount_name_length, mount_name, source_name_length, source_name

static int volume_reply(uint32_t type_capacity, uint32_t mount_capacity,
    uint32_t source_capacity, VOLUME_OUTPUTS)
{
    check(type_capacity == 16 && mount_capacity == 1024 && source_capacity == 1024,
        "statfs requests all three exact bounded string capacities");
    *present = DARLING_RECORDED_STATFS_REQUIRED | DARLING_RECORDED_STATFS_FILES;
    *block_size = 0; *io_size = 0; *blocks = 0; *free_blocks = 0; *available_blocks = 0;
    *files = 101; *free_files = 0; *fsid0 = 71; *fsid1 = 0; *owner = 0;
    *filesystem_type = 0; *flags = DARLING_RECORDED_STATFS_READONLY; *subtype = 0;
    *type_name_length = 9; memcpy(type_name, "recorded", 9);
    *mount_name_length = 2; memcpy(mount_name, "/", 2);
    *source_name_length = 42; memcpy(source_name, "recorded:0123456789abcdef0123456789abcdef", 42);
    switch (volume_case) {
        case 1: *present |= UINT32_C(32768); break;
        case 2: *present &= ~DARLING_RECORDED_STATFS_FSID; break;
        case 3: *block_size = 4096; break;
        case 4: *flags = 3; break;
        case 5: *fsid0 = 0; break;
        case 6: *type_name_length = 0; break;
        case 7: *type_name_length = 17; break;
        case 8: type_name[8] = 'x'; break;
        case 9: type_name[2] = 0; break;
        case 10: type_name[15] = 1; break;
        case 11: mount_name[0] = 'x'; break;
        case 12: *source_name_length = 1025; break;
        case 13: *present |= DARLING_RECORDED_STATFS_BLOCK_SIZE; break;
        case 14: *present |= DARLING_RECORDED_STATFS_IO_SIZE; *io_size = -1; break;
    }
    return volume_error;
}

int dserver_rpc_readonly_filesystem_statfs_path(uint32_t length, const uint8_t* path,
    uint32_t type_capacity, uint32_t mount_capacity, uint32_t source_capacity, VOLUME_OUTPUTS)
{
    ++volume_paths;
    check(length == strlen(expected_path) && !memcmp(path, expected_path, length),
        "statfs transports the whole captured path including authenticated relative spelling");
    return volume_reply(type_capacity, mount_capacity, source_capacity, VOLUME_FIELDS);
}

int dserver_rpc_readonly_filesystem_statfs_descriptor(int descriptor, uint32_t type_capacity,
    uint32_t mount_capacity, uint32_t source_capacity, VOLUME_OUTPUTS)
{
    ++volume_descriptors;
    if (!lookup(descriptor)) return -EBADF;
    return volume_reply(type_capacity, mount_capacity, source_capacity, VOLUME_FIELDS);
}
#undef VOLUME_OUTPUTS
#undef VOLUME_FIELDS

static void enumeration_controls(void)
{
    capabilities |= DSERVER_READONLY_FILESYSTEM_CAP_DIRECTORY_DESCRIPTORS;
    struct darling_readonly_operand directory = DARLING_READONLY_OPERAND_INITIALIZER;
    struct darling_readonly_metadata metadata;
    check(darling_readonly_open_node_path("/object", 7, DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW,
        DSERVER_READONLY_FILESYSTEM_OPEN_DIRECTORY, &directory, &metadata) == 0,
        "enumeration controls retain an ordinary admitted directory lease");
    struct darling_recorded_statfs value, original;
    memset(&value, 0x5a, sizeof(value)); original = value;
    uint64_t position = 97;
    int64_t base = -1;
    unsigned char buffer[8192];
    const uint32_t legacy = DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_LEGACY;
    const uint32_t wide = DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_WIDE;
    check(darling_readonly_directory_read_guest(&directory, buffer, sizeof(buffer), &base, wide) == -EOPNOTSUPP &&
        darling_readonly_directory_seek(&directory, 0, 0, &position) == -EOPNOTSUPP &&
        darling_readonly_statfs_descriptor(&directory, &value) == -EOPNOTSUPP &&
        darling_readonly_statfs_path("/object", 7, &value) == -EOPNOTSUPP &&
        !enumeration_reads && !enumeration_seeks && !volume_paths && !volume_descriptors && position == 97 &&
        !memcmp(&value, &original, sizeof(value)), "older directory capabilities activate none of the new calls");
    capabilities |= DSERVER_READONLY_FILESYSTEM_CAP_DIRECTORY_ENUMERATION;
    unsigned before = status_calls;
    check(darling_readonly_directory_read_guest(&directory, buffer, 0, &base, wide) == -EINVAL &&
        darling_readonly_directory_read_guest(&directory, buffer, sizeof(buffer), &base, 3) == -EINVAL &&
        darling_readonly_directory_read_guest(&directory, buffer, (size_t)LONG_MAX + 1, &base, wide) == -EINVAL &&
        darling_readonly_directory_read_guest(&directory, buffer, 24, (void*)UINTPTR_MAX, wide) == -EFAULT &&
        status_calls == before && !enumeration_reads,
        "invalid layout count and base range fail before negotiation or delivery");
    enumeration_actual = 32;
    unsigned copies = memory_calls;
    check(darling_readonly_directory_read_guest(&directory, buffer, sizeof(buffer), &base, wide) == 32 &&
        enumeration_requested == 8192 && enumeration_destination == (uintptr_t)buffer &&
        enumeration_base == (uintptr_t)&base && enumeration_layout == wide && memory_calls == copies,
        "an8192-byte wide request uses one owner RPC and no local output copy");
    enumeration_actual = 12;
    check(darling_readonly_directory_read_guest(&directory, buffer, sizeof(buffer), &base, legacy) == 12 &&
        enumeration_layout == legacy, "legacy record layout remains a distinct wire selector");
    enumeration_actual = 24;
    size_t large = (size_t)UINT32_MAX + 8193;
    check(darling_readonly_directory_read_guest(&directory, buffer, large, &base, wide) == 24 &&
        enumeration_requested == large, "wide request size is not narrowed to the legacy32-bit count");
    enumeration_actual = 0;
    check(darling_readonly_directory_read_guest(&directory, (void*)UINTPTR_MAX, 8192, &base, wide) == 0 &&
        enumeration_destination == UINTPTR_MAX, "EOF record-buffer validity belongs to actual owner delivery");
    const uint64_t bad_counts[] = {1, 8, 8193, UINT64_MAX};
    for (unsigned i = 0; i < sizeof(bad_counts) / sizeof(bad_counts[0]); ++i) {
        enumeration_actual = bad_counts[i];
        check(darling_readonly_directory_read_guest(&directory, buffer, sizeof(buffer), &base, wide) == -EBADMSG,
            "misaligned undersized or oversized successful record counts are terminal malformed replies");
    }
    enumeration_actual = DSERVER_READONLY_FILESYSTEM_DIRECTORY_BATCH_LIMIT + 8;
    check(darling_readonly_directory_read_guest(&directory, buffer, large, &base, wide) == -EBADMSG,
        "the internal batch bound also constrains a large public request reply");
    enumeration_actual = 24; enumeration_error = -EFAULT; before = enumeration_reads;
    check(darling_readonly_directory_read_guest(&directory, buffer, sizeof(buffer), NULL, wide) == -EFAULT &&
        enumeration_reads == before + 1 && !enumeration_base,
        "basep memory refusal is passed through once without client replay or count publication");
    enumeration_error = 1;
    check(darling_readonly_directory_read_guest(&directory, buffer, sizeof(buffer), &base, wide) == -EBADMSG,
        "positive transport statuses cannot publish a directory byte count");
    enumeration_error = 0; before = status_calls;
    check(darling_readonly_directory_seek(&directory, -1, 0, &position) == -EINVAL &&
        darling_readonly_directory_seek(&directory, 1, 1, &position) == -EINVAL &&
        darling_readonly_directory_seek(&directory, 0, 2, &position) == -EINVAL &&
        darling_readonly_directory_seek(&directory, 0, 99, &position) == -EINVAL &&
        darling_readonly_directory_seek(&directory, 0, 0, NULL) == -EFAULT && before == status_calls,
        "unsupported directory byte arithmetic never reaches transport");
    enumeration_position = 17;
    check(darling_readonly_directory_seek(&directory, 17, 0, &position) == 0 && position == 17 &&
        darling_readonly_directory_seek(&directory, 0, 1, &position) == 0 && position == 17,
        "issued-cookie restore and current-position replies preserve their full width");
    enumeration_position = 18; position = 97;
    check(darling_readonly_directory_seek(&directory, 17, 0, &position) == -EBADMSG && position == 97,
        "a successful restore must return the selected cookie");
    enumeration_position = UINT64_MAX;
    check(darling_readonly_directory_seek(&directory, 0, 1, &position) == -EBADMSG && position == 97,
        "unrepresentable position replies preserve trusted caller output");
    enumeration_error = -EINVAL; before = enumeration_seeks;
    check(darling_readonly_directory_seek(&directory, 19, 0, &position) == -EINVAL &&
        position == 97 && enumeration_seeks == before + 1,
        "unissued-cookie refusal is terminal and not reinterpreted as native seek");
    enumeration_error = 0;
    check(darling_readonly_statfs_descriptor(&directory, &value) == 0 && value.fsid0 == 71 &&
        value.files == 101 && value.blocks == 0 && !strcmp((char*)value.type_name, "recorded"),
        "typed volume values preserve explicit unknown capacity and selected identity");
    expected_path = "nested/path";
    check(darling_readonly_statfs_path(expected_path, strlen(expected_path), &value) == 0,
        "relative statfs paths use the new captured-path contract");
    original = value;
    for (volume_case = 1; volume_case <= 14; ++volume_case)
        check(darling_readonly_statfs_descriptor(&directory, &value) == -EBADMSG &&
            !memcmp(&value, &original, sizeof(value)), "invalid volume metadata publishes no trusted output");
    volume_case = 0;
    before = status_calls;
    check(darling_readonly_statfs_path(NULL, 1, &value) == -EFAULT &&
        darling_readonly_statfs_path("", 0, &value) == -ENOENT &&
        darling_readonly_statfs_path("a\0b", 3, &value) == -EINVAL &&
        darling_readonly_statfs_descriptor(&directory, NULL) == -EFAULT && status_calls == before,
        "invalid volume adapter inputs precede negotiation");
    volume_error = -ESTALE; before = volume_descriptors;
    check(darling_readonly_statfs_descriptor(&directory, &value) == -ESTALE &&
        volume_descriptors == before + 1 && !memcmp(&value, &original, sizeof(value)),
        "volume lookup refusal is terminal and preserves output");
    volume_error = 1;
    check(darling_readonly_statfs_descriptor(&directory, &value) == -EBADMSG,
        "positive metadata status is not success");
    volume_error = 0; expected_path = "/object";
    darling_readonly_release(&directory);
    capabilities = DSERVER_READONLY_FILESYSTEM_CAPABILITIES;
}
