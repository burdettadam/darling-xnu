/* Included by the existing adapter fixture to reuse its actual native lease
 * identities and declared RPC/copy seams. This peer validates transport and
 * ownership contracts; it does not model the Server filesystem authority. */
static unsigned node_classify_calls, node_open_calls, node_open_at_calls;
static unsigned node_stat_calls, node_stat_at_calls, node_cwd_calls, node_path_calls, node_flags_calls;
static uint32_t node_route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
static uint32_t node_kind = DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY;
static uint32_t node_access = DSERVER_READONLY_FILESYSTEM_ACCESS_READ;
static uint32_t node_options, node_operation;
static int node_descriptor = -1, node_path_case, node_flags_case;

int dserver_rpc_readonly_filesystem_classify_node(int descriptor, uint32_t* route,
    uint32_t* kind, uint32_t* access)
{
    ++node_classify_calls;
    if (!lookup(descriptor)) return -EBADF;
    if (classify_error) return classify_error;
    *route = node_route; *kind = node_kind; *access = node_access;
    return 0;
}

static int node_open_reply(uint32_t length, const uint8_t* path, uint32_t policy,
    uint32_t options, int* writer, uint32_t* kind, uint32_t* uid, uint32_t* gid,
    uint32_t* mode, uint64_t* size, uint64_t* links, uint64_t* revision)
{
    node_options = options; observed_policy = policy;
    int result = open_reply(length, path, writer, kind, uid, gid, mode, size, links, revision);
    if (!result) {
        if (!malformed_metadata) *kind = node_kind;
        lookup(*writer)->flags = options & DSERVER_READONLY_FILESYSTEM_OPEN_NONBLOCK ?
            DSERVER_READONLY_FILESYSTEM_FLAG_NONBLOCK : 0;
    }
    return result;
}

int dserver_rpc_readonly_filesystem_open_path(uint32_t length, const uint8_t* path,
    uint32_t policy, uint32_t options, int* writer, uint32_t* kind, uint32_t* uid,
    uint32_t* gid, uint32_t* mode, uint64_t* size, uint64_t* links, uint64_t* revision)
{
    ++node_open_calls;
    return node_open_reply(length, path, policy, options, writer, kind, uid, gid, mode, size, links, revision);
}

int dserver_rpc_readonly_filesystem_open_at(int descriptor, uint32_t length, const uint8_t* path,
    uint32_t policy, uint32_t options, int* writer, uint32_t* kind, uint32_t* uid,
    uint32_t* gid, uint32_t* mode, uint64_t* size, uint64_t* links, uint64_t* revision)
{
    ++node_open_at_calls; node_descriptor = descriptor;
    return node_open_reply(length, path, policy, options, writer, kind, uid, gid, mode, size, links, revision);
}

#define NODE_STAT_OUTPUTS uint32_t* kind, uint32_t* present, int32_t* device, uint64_t* inode, \
    uint64_t* links, uint64_t* size, uint64_t* blocks512, uint64_t* block_size, uint32_t* uid, \
    uint32_t* gid, uint32_t* permissions, uint32_t* flags, uint32_t* generation, \
    int64_t* access_seconds, int32_t* access_nanoseconds, int64_t* modification_seconds, \
    int32_t* modification_nanoseconds, int64_t* change_seconds, int32_t* change_nanoseconds, \
    int64_t* birth_seconds, int32_t* birth_nanoseconds
#define NODE_STAT_FIELDS present, device, inode, links, size, blocks512, block_size, uid, gid, \
    permissions, flags, generation, access_seconds, access_nanoseconds, modification_seconds, \
    modification_nanoseconds, change_seconds, change_nanoseconds, birth_seconds, birth_nanoseconds

int dserver_rpc_readonly_filesystem_descriptor_stat(int descriptor, NODE_STAT_OUTPUTS)
{
    ++node_stat_calls; node_descriptor = descriptor; *kind = node_kind;
    return stat_values(NODE_STAT_FIELDS);
}

int dserver_rpc_readonly_filesystem_stat_at(int descriptor, uint32_t length,
    const uint8_t* path, uint32_t policy, NODE_STAT_OUTPUTS)
{
    ++node_stat_at_calls; node_descriptor = descriptor; observed_policy = policy; *kind = node_kind;
    check(length == strlen(expected_path) && !memcmp(path, expected_path, length),
        "relative stat transports the complete captured pathname");
    return stat_values(NODE_STAT_FIELDS);
}
#undef NODE_STAT_OUTPUTS
#undef NODE_STAT_FIELDS

int dserver_rpc_readonly_filesystem_descriptor_cwd(int descriptor, uint32_t operation)
{
    ++node_cwd_calls; node_descriptor = descriptor; node_operation = operation;
    return operation_error;
}

int dserver_rpc_readonly_filesystem_descriptor_path(int descriptor, uint32_t capacity,
    uint32_t* count, uint8_t* path)
{
    ++node_path_calls; node_descriptor = descriptor;
    check(capacity == DSERVER_READONLY_FILESYSTEM_DESCRIPTOR_PATH_CAPACITY,
        "pathname query requests the public MAXPATHLEN capacity");
    memcpy(path, "/private", 9); *count = 9;
    switch (node_path_case) {
        case 1: *count = 0; break;
        case 2: *count = capacity + 1; break;
        case 3: path[0] = 'r'; break;
        case 4: path[8] = 'x'; break;
        case 5: path[3] = 0; break;
        case 6: memset(path, 'a', capacity); path[0] = '/'; path[capacity - 1] = 0; *count = capacity; break;
    }
    return operation_error;
}

int dserver_rpc_readonly_filesystem_descriptor_flags(int descriptor, uint32_t operation,
    uint32_t requested, uint32_t* kind, uint32_t* access, uint32_t* flags)
{
    ++node_flags_calls;
    struct lease* lease = lookup(descriptor);
    if (!lease) return -EBADF;
    if (operation == DSERVER_READONLY_FILESYSTEM_FLAGS_SET) lease->flags = requested;
    else check(operation == DSERVER_READONLY_FILESYSTEM_FLAGS_GET && !requested,
        "status query carries no requested mutation");
    *kind = node_kind; *access = node_access; *flags = lease->flags;
    if (node_flags_case == 1) *flags |= 4;
    if (node_flags_case == 2) *flags ^= DSERVER_READONLY_FILESYSTEM_FLAG_NONBLOCK;
    return operation_error;
}

static void directory_controls(void)
{
    const uint32_t follow = DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW;
    const uint32_t reject = DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT;
    const uint32_t retain = DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN;
    struct darling_readonly_operand directory = DARLING_READONLY_OPERAND_INITIALIZER;
    struct darling_readonly_operand alias = DARLING_READONLY_OPERAND_INITIALIZER;
    struct darling_readonly_operand opened = DARLING_READONLY_OPERAND_INITIALIZER;
    struct darling_readonly_metadata recorded, prior;
    memset(&recorded, 0x5d, sizeof(recorded)); prior = recorded;
    unsigned before = status_calls;
    check(darling_readonly_open_node_path(NULL, 1, follow, 0, &directory, &recorded) == -EFAULT &&
        darling_readonly_open_node_path("", 0, follow, 0, &directory, &recorded) == -ENOENT &&
        darling_readonly_open_node_path("/a\0b", 4, follow, 0, &directory, &recorded) == -EINVAL &&
        darling_readonly_open_node_path("/object", SIZE_MAX, follow, 0, &directory, &recorded) == -ENAMETOOLONG &&
        darling_readonly_open_node_path("/object", 7, retain, 0, &directory, &recorded) == -EINVAL &&
        darling_readonly_open_node_path("/object", 7, follow, 4, &directory, &recorded) == -EINVAL &&
        darling_readonly_open_node_at(-1, "object", 6, follow, 0, &directory, &recorded) == -EBADF &&
        before == status_calls && !memcmp(&recorded, &prior, sizeof(prior)),
        "invalid directory-open inputs are refused before transport without output publication");
    check(darling_readonly_open_node_path("/object", 7, follow, 0, &directory, &recorded) == -EOPNOTSUPP &&
        !node_open_calls && !node_classify_calls, "base capabilities do not admit new directory RPCs");
    capabilities |= DSERVER_READONLY_FILESYSTEM_CAP_DIRECTORY_DESCRIPTORS;
    check(darling_readonly_open_node_path("/object", 7, follow,
        DSERVER_READONLY_FILESYSTEM_OPEN_DIRECTORY | DSERVER_READONLY_FILESYSTEM_OPEN_NONBLOCK,
        &directory, &recorded) == 0 && recorded.kind == DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY &&
        recorded.uid == 701 && recorded.links == 2 && fcntl(directory.fd, F_GETFD) == FD_CLOEXEC &&
        node_options == 3 && observed_policy == follow,
        "typed directory open adopts its classified atomically CLOEXEC lease and requested options");
    uint32_t kind = UINT32_MAX;
    check(darling_readonly_acquire_node(directory.fd, 32, &alias, &kind) == 0 && alias.fd >= 32 &&
        kind == DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY && lookup(alias.fd) == lookup(directory.fd),
        "typed acquisition retains the same description and returns its directory kind");
    int flags = -1;
    check(darling_readonly_get_node_status_flags(&alias, &flags) == 0 && flags == BSD_O_NONBLOCK &&
        darling_readonly_set_node_status_flags(&directory, BSD_O_APPEND) == 0 &&
        darling_readonly_get_node_status_flags(&alias, &flags) == 0 && flags == BSD_O_APPEND,
        "new status API preserves shared NONBLOCK and APPEND independently of alias slot flags");
    before = node_flags_calls;
    check(darling_readonly_set_node_status_flags(&directory, BSD_O_CLOEXEC) == -EOPNOTSUPP &&
        darling_readonly_get_node_status_flags(&directory, NULL) == -EFAULT && before == node_flags_calls,
        "slot flags and missing trusted outputs never reach status mutation");
    flags = 99; node_flags_case = 1;
    check(darling_readonly_get_node_status_flags(&directory, &flags) == -EBADMSG && flags == 99,
        "unknown status bits preserve the caller's output");
    node_flags_case = 2;
    check(darling_readonly_set_node_status_flags(&directory, 0) == -EBADMSG,
        "a status mutation reply must match the requested logical flags");
    node_flags_case = 0;
    uint32_t route = 99, access = 99; kind = 99;
    const struct { uint32_t route, kind, access; } bad[] = {
        {99, 2, 1}, {1, 0, 1}, {1, 2, 2}, {2, 2, 1}, {2, 0, 3}, {0, 2, 0}, {0, 0, 1}
    };
    for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        node_route = bad[i].route; node_kind = bad[i].kind; node_access = bad[i].access;
        check(darling_readonly_classify_node(directory.fd, &route, &kind, &access) == -EBADMSG &&
            route == 99 && kind == 99 && access == 99, "malformed typed route/kind/access does not authorize any dispatch");
    }
    node_route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
    node_kind = DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY; node_access = DSERVER_READONLY_FILESYSTEM_ACCESS_READ;
    unsigned closed = close_calls; classify_error = -ESTALE;
    check(darling_readonly_acquire_node(directory.fd, 0, &opened, &kind) == -ESTALE &&
        opened.fd == -1 && close_calls == closed + 1 && kind == 99,
        "failed typed acquisition releases its unpublished capture without changing kind output");
    classify_error = 0;
    expected_path = "object";
    before = node_classify_calls;
    check(darling_readonly_open_node_at(directory.fd, "object", 6, reject, 0, &opened, &recorded) == 0 &&
        node_descriptor == directory.fd && node_open_at_calls == 1 && observed_policy == reject &&
        node_classify_calls == before + 1,
        "relative open passes the original SCM_RIGHTS anchor without an extra client capture");
    darling_readonly_release(&opened); expected_path = "/object";
    before = node_open_at_calls;
    check(darling_readonly_open_node_at(-1, "/object", 7, follow, 0, &opened, &recorded) == 0 &&
        node_open_at_calls == before, "absolute open ignores an invalid caller anchor and uses the no-FD RPC");
    darling_readonly_release(&opened);
    recorded = prior; flagless_open = 1;
    check(darling_readonly_open_node_path("/object", 7, follow, 0, &opened, &recorded) == -EBADMSG &&
        opened.fd == -1 && fcntl(last_received, F_GETFD) < 0 && !memcmp(&recorded, &prior, sizeof(prior)),
        "a non-CLOEXEC directory reply is closed without publishing metadata");
    flagless_open = 0; malformed_metadata = 1;
    check(darling_readonly_open_node_path("/object", 7, follow, 0, &opened, &recorded) == -EBADMSG &&
        opened.fd == -1 && fcntl(last_received, F_GETFD) < 0,
        "unsupported typed metadata closes the received lease");
    malformed_metadata = 0; node_kind = DSERVER_READONLY_FILESYSTEM_KIND_REGULAR;
    check(darling_readonly_open_node_path("/object", 7, follow, DSERVER_READONLY_FILESYSTEM_OPEN_DIRECTORY,
        &opened, &recorded) == -EBADMSG && opened.fd == -1 && fcntl(last_received, F_GETFD) < 0,
        "a regular reply cannot satisfy a required directory open");
    check(darling_readonly_open_node_path("/object", 7, follow, DSERVER_READONLY_FILESYSTEM_OPEN_NONBLOCK,
        &opened, &recorded) == 0 && recorded.kind == DSERVER_READONLY_FILESYSTEM_KIND_REGULAR &&
        darling_readonly_get_node_status_flags(&opened, &flags) == 0 && flags == BSD_O_NONBLOCK,
        "new typed open and NONBLOCK also preserve ordinary regular-file admission");
    darling_readonly_release(&opened); node_kind = DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY;
    struct darling_recorded_path_stat values = {0}, original;
    check(darling_readonly_node_stat(&directory, &values) == 0 && values.kind == node_kind &&
        values.fields.inode == 77 && values.fields.uid == 31 && node_descriptor == directory.fd,
        "descriptor stat carries authoritative directory type and recorded fields");
    original = values;
    for (int field = 2; field <= 8; ++field) {
        stat_case = field;
        check(darling_readonly_node_stat(&directory, &values) == -EBADMSG &&
            !memcmp(&values, &original, sizeof(values)), "malformed recorded stat fields do not publish output");
    }
    stat_case = 0; node_kind = DARLING_RECORDED_KIND_SYMLINK;
    check(darling_readonly_node_stat(&directory, &values) == -EBADMSG && !memcmp(&values, &original, sizeof(values)),
        "descriptor stat cannot report an unadmitted symlink description");
    expected_path = "object";
    check(darling_readonly_stat_at(directory.fd, "object", 6, retain, &values) == 0 &&
        values.kind == DARLING_RECORDED_KIND_SYMLINK && observed_policy == retain && node_descriptor == directory.fd,
        "relative no-follow stat may report the final symlink without opening it");
    before = node_stat_at_calls;
    check(darling_readonly_stat_at(-1, "object", 6, follow, &values) == -EBADF &&
        darling_readonly_stat_at(directory.fd, "", 0, follow, &values) == -ENOENT &&
        darling_readonly_stat_at(directory.fd, "object", 6, reject, &values) == -EINVAL && before == node_stat_at_calls,
        "invalid relative stat inputs precede the new transport");
    expected_path = "/object"; node_kind = DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY;
    check(darling_readonly_descriptor_cwd(directory.fd, DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR) == 0 &&
        node_descriptor == directory.fd && node_operation == DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR &&
        darling_readonly_descriptor_cwd(alias.fd, DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CHDIR) == 0 &&
        node_descriptor == alias.fd && node_operation == DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CHDIR,
        "process and thread cwd changes pass their original captured-by-transport descriptor");
    before = node_cwd_calls;
    check(darling_readonly_descriptor_cwd(-1, 1) == -EBADF &&
        darling_readonly_descriptor_cwd(directory.fd, DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CLEAR) == -EINVAL &&
        node_cwd_calls == before, "thread clear and invalid descriptors do not enter the descriptor cwd RPC");
    operation_error = -EACCES;
    check(darling_readonly_descriptor_cwd(directory.fd, 1) == -EACCES && node_cwd_calls == before + 1,
        "search refusal is propagated once without native fallback");
    operation_error = 1;
    check(darling_readonly_descriptor_cwd(directory.fd, 1) == -EBADMSG,
        "positive cwd status cannot be treated as successful publication");
    operation_error = 0;
    char output[DSERVER_READONLY_FILESYSTEM_DESCRIPTOR_PATH_CAPACITY];
    memset(output, 0x5a, sizeof(output));
    directory_output_control = 1; directory_output_start = output; directory_output_size = sizeof(output);
    check(darling_readonly_descriptor_path_guest(&directory, output) == 0 && !strcmp(output, "/private") && output[9] == 0x5a,
        "a complete absolute pathname copies exactly its counted bytes including NUL");
    for (int malformed = 1; malformed <= 5; ++malformed) {
        node_path_case = malformed; memset(output, 0x5a, sizeof(output)); before = memory_calls;
        check(darling_readonly_descriptor_path_guest(&directory, output) == -EBADMSG &&
            memory_calls == before && output[0] == 0x5a && output[sizeof(output) - 1] == 0x5a,
            "invalid pathname count, root or terminator fails before guest copyout");
    }
    node_path_case = 6;
    check(darling_readonly_descriptor_path_guest(&directory, output) == 0 && output[0] == '/' &&
        output[sizeof(output) - 1] == 0, "the MAXPATHLEN boundary includes exactly one terminator");
    node_path_case = 0; directory_output_limit = 4; memset(output, 0x5a, sizeof(output));
    check(darling_readonly_descriptor_path_guest(&directory, output) == -EFAULT &&
        !memcmp(output, "/pri", 4) && output[4] == 0x5a,
        "counted output faults report EFAULT while preserving the actual written prefix");
    directory_output_limit = -1;
    check(darling_readonly_descriptor_path_guest(&directory, NULL) == -EFAULT,
        "a missing guest pathname destination is never reported as success");
    operation_error = -ENAMETOOLONG; before = memory_calls;
    check(darling_readonly_descriptor_path_guest(&directory, output) == -ENAMETOOLONG && memory_calls == before,
        "authority path refusal does not touch guest output");
    operation_error = 0; directory_output_control = 0;
    darling_readonly_release(&directory);
    check(darling_readonly_node_stat(&alias, &values) == 0,
        "a retained directory alias remains valid after the original slot is closed");
    darling_readonly_release(&alias);
}
