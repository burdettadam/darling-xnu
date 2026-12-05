/* Dormant managed-open admission. Reuse the existing path-copy, lease
 * adoption and guest descriptor-limit mechanisms; no public wrapper calls
 * this helper. See tests/readonly-descriptor/README.md for scope. */
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_descriptor.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/nofile_limit.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/conversion/fcntl/open.h>

int darling_readonly_open_absolute_flags_guest(const char* path, size_t native_page_size,
	int flags, struct darling_readonly_operand* operand, struct darling_readonly_metadata* metadata)
{
	const int supported = BSD_O_CLOEXEC | BSD_O_NOFOLLOW;
	if (!(flags & BSD_O_CLOEXEC) || (flags & ~supported))
		return -LINUX_EOPNOTSUPP;
	if (!operand || !metadata)
		return -LINUX_EFAULT;
	if (operand->fd != -1)
		return -LINUX_EINVAL;

	uint32_t policy = (flags & BSD_O_NOFOLLOW) ?
		DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT :
		DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW;
	struct darling_readonly_operand pending = DARLING_READONLY_OPERAND_INITIALIZER;
	struct darling_readonly_metadata recorded;
	int result = darling_readonly_open_absolute_policy_guest(path, native_page_size,
		policy, &pending, &recorded);
	if (result < 0)
		return result;
	/* This fd is owned but not yet published. Close only that native alias
	 * on refusal; it never entered any guest descriptor subsystem. */
	if (nofile_limit_exceeded(pending.fd)) {
		darling_readonly_release(&pending);
		return -LINUX_EMFILE;
	}
	*metadata = recorded;
	*operand = pending;
	return 0;
}
