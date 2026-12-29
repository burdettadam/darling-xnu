/*
 * Legacy and returned-set forms of the public getattrlist metadata contract:
 * https://github.com/burdettadam/darling-xnu/blob/0ad86bde13f5dad1e2f206be48f75a502f030c3a/bsd/man/man2/getattrlist.2
 * https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/getattrlist.2.html
 * The native harness compiles this same fixture against the production adapters.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>
#ifdef GETATTRLIST_HOST
#include "getattrlist-basic-metadata/host.h"
#else
#include <sys/attr.h>
#define ATTRIBUTE_ERRNO(error) (error)
#define ATTRIBUTE_FSETXATTR(fd, name, data, length) fsetxattr(fd, name, data, length, 0, 0)
#endif

#define METADATA (ATTR_CMN_OWNERID | ATTR_CMN_GRPID | ATTR_CMN_ACCESSMASK)
static unsigned checks, failures;
static const unsigned char finder[32] = { 'T', 'E', 'S', 'T', 'D', 'A', 'R', 'L' };
static const char resource[] = "resource fork bytes";

struct metadata {
	uint32_t owner, group, mode, tag, type;
};

static void check(int condition, const char* label)
{
	++checks;
	if (!condition) {
		++failures;
		printf("FAIL: %s (errno %d)\n", label, errno);
	}
}

static uint32_t word(const unsigned char** cursor)
{
	uint32_t result;
	memcpy(&result, *cursor, sizeof(result));
	*cursor += sizeof(result);
	return result;
}

static int query(int descriptor, const char* path, int fd, struct attrlist* list,
	void* buffer, size_t size, unsigned long options)
{
	return descriptor ? fgetattrlist(fd, list, buffer, size, options) :
		getattrlist(path, list, buffer, size, options);
}

static struct attrlist attributes(uint32_t common, uint32_t file)
{
	struct attrlist list;
	memset(&list, 0, sizeof(list));
	list.bitmapcount = ATTR_BIT_MAP_COUNT;
	list.commonattr = common;
	list.fileattr = file;
	return list;
}

static int reference(const char* path, int fd, unsigned long options,
	const struct stat* st, struct metadata* result)
{
	unsigned char buffer[40];
	struct attrlist list = attributes(METADATA | ATTR_CMN_OBJTAG | ATTR_CMN_RETURNED_ATTRS, 0);
	int rc = query(fd >= 0, path, fd, &list, buffer, sizeof(buffer), options);
	check(rc == 0, "returned-set metadata reference succeeds");
	if (rc != 0)
		return 0;
	const unsigned char* p = buffer;
	check(word(&p) == sizeof(buffer), "returned-set reference length");
	check(word(&p) == list.commonattr, "returned-set reference common mask");
	for (unsigned group = 0; group < 4; ++group)
		check(word(&p) == 0, "returned-set reference other masks");
	result->tag = word(&p);
	result->owner = word(&p);
	result->group = word(&p);
	result->mode = word(&p);
	result->type = S_ISLNK(st->st_mode) ? 5U : S_ISDIR(st->st_mode) ? 2U : 1U;
	/* ACCESSMASK only promises permission bits; OBJTYPE has its own field. */
	check((result->mode & ~S_IFMT) == ((uint32_t)st->st_mode & ~S_IFMT),
		"access mask permissions agree with stat");
	/* Guest stat presents virtual ownership; the paired requests must return the
	 * same object's ownership. The host run also checks the native metadata source. */
#ifdef ATTRIBUTE_CHECK_NATIVE_METADATA
	check(result->owner == (uint32_t)st->st_uid, "owner agrees with native stat");
	check(result->group == (uint32_t)st->st_gid, "group agrees with native stat");
	check(result->mode == (uint32_t)st->st_mode, "access mask preserves native stat value");
#endif
	return 1;
}

static void record(int descriptor, const char* path, int fd, uint32_t common,
	uint32_t file, unsigned long options, const struct metadata* expected, const char* name)
{
	unsigned char buffer[256];
	memset(buffer, 0xa5, sizeof(buffer));
	struct attrlist list = attributes(common, file);
	int rc = query(descriptor, path, fd, &list, buffer, sizeof(buffer), options);
	++checks;
	if (rc != 0) {
		++failures;
		printf("FAIL: %s common 0x%08x file 0x%08x options 0x%lx (errno %d)\n",
			descriptor ? "fgetattrlist" : "getattrlist", common, file, options, errno);
		return;
	}
	const unsigned char* p = buffer;
	uint32_t length = word(&p);
	if (common & ATTR_CMN_RETURNED_ATTRS) {
		check(word(&p) == common, "returned common mask");
		check(word(&p) == 0, "returned volume mask");
		check(word(&p) == 0, "returned directory mask");
		check(word(&p) == file, "returned file mask");
		check(word(&p) == 0, "returned fork mask");
	}
	const unsigned char* name_ref = NULL;
	int32_t name_offset = 0;
	uint32_t name_length = 0;
	if (common & ATTR_CMN_NAME) {
		name_ref = p;
		memcpy(&name_offset, p, sizeof(name_offset));
		p += sizeof(name_offset);
		name_length = word(&p);
	}
	if (common & ATTR_CMN_OBJTYPE)
		check(word(&p) == expected->type, "object type precedes metadata");
	if (common & ATTR_CMN_OBJTAG)
		check(word(&p) == expected->tag, "object tag precedes metadata");
	if (common & ATTR_CMN_FNDRINFO) {
		check(memcmp(p, finder, sizeof(finder)) == 0, "FinderInfo precedes metadata");
		p += sizeof(finder);
	}
	if (common & ATTR_CMN_OWNERID)
		check(word(&p) == expected->owner, "owner position and value");
	if (common & ATTR_CMN_GRPID)
		check(word(&p) == expected->group, "group position and value");
	if (common & ATTR_CMN_ACCESSMASK) {
		uint32_t mode = word(&p);
#ifdef ATTRIBUTE_CHECK_NATIVE_METADATA
		check(mode == expected->mode, "access-mask position and native value");
#else
		check((mode & ~S_IFMT) == (expected->mode & ~S_IFMT),
			"access-mask position and permission bits");
#endif
	}
	if (file & ATTR_FILE_RSRCLENGTH) {
		int64_t size;
		memcpy(&size, p, sizeof(size));
		check(size == sizeof(resource), "resource size follows metadata without extra alignment");
		p += sizeof(size);
	}
	size_t expected_length = (size_t)(p - buffer);
	if (name_ref) {
		size_t n = strlen(name) + 1;
		check(name_length == n, "name length includes terminating NUL");
		check(name_offset == p - name_ref, "name offset follows all fixed attributes");
		check(memcmp(p, name, n) == 0, "name data follows metadata");
		expected_length += (n + 3) & ~(size_t)3;
	}
	check(length == expected_length, "exact packed result length");
	check(buffer[expected_length] == 0xa5, "result stops at its reported end");
}

static void rejected(int descriptor, const char* path, int fd, struct attrlist list,
	unsigned long options, int error, const char* label)
{
	unsigned char buffer[128];
	errno = 0;
	int result = query(descriptor, path, fd, &list, buffer, sizeof(buffer), options);
	check(result == -1 && errno == ATTRIBUTE_ERRNO(error), label);
}

int main(void)
{
	char directory[] = "/tmp/darling-getattrlist-metadata.XXXXXX";
	char path[256], link[256], missing[256];
	if (!mkdtemp(directory)) {
		perror("FAIL: create fixture directory");
		return 2;
	}
	snprintf(path, sizeof(path), "%s/item", directory);
	snprintf(link, sizeof(link), "%s/link", directory);
	snprintf(missing, sizeof(missing), "%s/missing", directory);
	int fd = open(path, O_CREAT | O_EXCL | O_RDWR, 0640);
	if (fd < 0) {
		perror("FAIL: create fixture file");
		rmdir(directory);
		return 2;
	}
	check(fchmod(fd, 0640) == 0, "set fixture mode");
	check(ATTRIBUTE_FSETXATTR(fd, "com.apple.FinderInfo", finder, sizeof(finder)) == 0,
		"set fixture FinderInfo");
	check(ATTRIBUTE_FSETXATTR(fd, "com.apple.ResourceFork", resource, sizeof(resource)) == 0,
		"set fixture resource fork");
	check(symlink("item", link) == 0, "create fixture symlink");
	struct stat st, lst;
	check(fstat(fd, &st) == 0, "stat fixture file");
	check(lstat(link, &lst) == 0, "stat fixture symlink");
	struct metadata file_value, link_value;
	if (!failures && reference(path, fd, 0, &st, &file_value) &&
		reference(link, -1, FSOPT_NOFOLLOW, &lst, &link_value)) {
		const uint32_t fields[] = { ATTR_CMN_OWNERID, ATTR_CMN_GRPID, ATTR_CMN_ACCESSMASK };
		const struct { uint32_t common, file; } layouts[] = {
			{ 0, 0 }, { ATTR_CMN_NAME, 0 }, { ATTR_CMN_FNDRINFO, 0 },
			{ ATTR_CMN_OBJTYPE | ATTR_CMN_OBJTAG, 0 }, { 0, ATTR_FILE_RSRCLENGTH },
			{ ATTR_CMN_NAME | ATTR_CMN_FNDRINFO | ATTR_CMN_OBJTYPE | ATTR_CMN_OBJTAG,
				ATTR_FILE_RSRCLENGTH },
		};
		for (int descriptor = 0; descriptor != 2; ++descriptor) {
			for (unsigned combination = 1; combination != 8; ++combination) {
				uint32_t selected = 0;
				for (unsigned field = 0; field != 3; ++field)
					if (combination & (1U << field)) selected |= fields[field];
				for (size_t layout = 0; layout < sizeof(layouts) / sizeof(layouts[0]); ++layout) {
					for (unsigned form = 0; form != 3; ++form)
						record(descriptor, path, fd, selected | layouts[layout].common |
							(form ? ATTR_CMN_RETURNED_ATTRS : 0), layouts[layout].file,
							form == 2 ? FSOPT_PACK_INVAL_ATTRS : 0, &file_value, "item");
				}
			}
			/* Existing legacy combinations remain valid with no new metadata bits. */
			for (size_t layout = 0; layout < sizeof(layouts) / sizeof(layouts[0]); ++layout)
				record(descriptor, path, fd, layouts[layout].common, layouts[layout].file, 0,
					&file_value, "item");
			for (unsigned form = 0; form != 2; ++form)
				record(descriptor, link, fd, METADATA | ATTR_CMN_OBJTYPE |
					(form ? ATTR_CMN_RETURNED_ATTRS : 0), 0, FSOPT_NOFOLLOW,
					descriptor ? &file_value : &link_value, NULL);
		}
		for (unsigned form = 0; form != 2; ++form)
			record(0, link, fd, METADATA | ATTR_CMN_OBJTYPE |
				(form ? ATTR_CMN_RETURNED_ATTRS : 0), 0, 0, &file_value, NULL);
	}
	for (int descriptor = 0; descriptor != 2; ++descriptor) {
		struct attrlist list = attributes(ATTR_CMN_OBJTYPE, 0);
		list.bitmapcount = ATTR_BIT_MAP_COUNT - 1;
		rejected(descriptor, path, fd, list, 0, EINVAL, "invalid bitmap count stays rejected");
		// Upstream now supports these fields in the legacy layout too. Verify
		// concrete native values and packing rather than retaining old refusals.
		list = attributes(ATTR_CMN_DEVID | ATTR_CMN_OBJID | METADATA, 0);
		uint32_t identifiers[7] = {0};
		check(query(descriptor, path, fd, &list, identifiers, sizeof(identifiers), 0) == 0,
			"legacy device/object identifiers and metadata succeed");
		check(identifiers[0] == sizeof(identifiers) && identifiers[1] == (uint32_t)st.st_dev,
			"legacy device ID has the expected position and value");
		check(identifiers[2] == (uint32_t)st.st_ino && identifiers[3] == 0,
			"legacy object ID preserves the low file ID and zero generation");
		check(identifiers[4] == file_value.owner && identifiers[5] == file_value.group &&
			identifiers[6] == file_value.mode, "legacy metadata follows object IDs");
		for (unsigned with_metadata = 0; with_metadata < 2; ++with_metadata) {
			list = attributes(0x00000040U /* ATTR_CMN_OBJPERMANENTID */ |
				(with_metadata ? METADATA : 0), 0);
			uint32_t permanent[6] = {0};
			size_t size = with_metadata ? sizeof(permanent) : 3 * sizeof(uint32_t);
			check(query(descriptor, path, fd, &list, permanent, size, 0) == 0,
				"permanent object ID is supported");
			check(permanent[0] == size && permanent[1] == (uint32_t)st.st_ino &&
				permanent[2] == 0, "permanent ID preserves inode and zero generation");
			if (with_metadata)
				check(permanent[3] == file_value.owner && permanent[4] == file_value.group &&
					permanent[5] == file_value.mode, "metadata follows the permanent ID");
		}
		list = attributes(METADATA, 0);
		rejected(descriptor, path, fd, list, FSOPT_PACK_INVAL_ATTRS, EINVAL,
			"PACK_INVAL requires returned attributes");
	}
	rejected(0, missing, fd, attributes(ATTR_CMN_OBJTYPE, 0), 0, ENOENT, "missing path stays rejected");
	rejected(1, path, -1, attributes(ATTR_CMN_OBJTYPE, 0), 0, EBADF, "invalid descriptor stays rejected");
	check(close(fd) == 0, "close fixture descriptor");
	check(unlink(link) == 0, "remove fixture symlink");
	check(unlink(path) == 0, "remove fixture file");
	check(rmdir(directory) == 0, "remove fixture directory");
	printf("getattrlist basic metadata: %u checks, %u failures\n", checks, failures);
	if (failures)
		return 1;
	puts("PASS: getattrlist basic metadata");
	return 0;
}
