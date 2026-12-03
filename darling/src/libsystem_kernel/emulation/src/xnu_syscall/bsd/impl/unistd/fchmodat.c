#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fchmodat.h>

#include <sys/errno.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/file_metadata.h>

extern long close_internal(int fd);

long sys_fchmodat(int fd, const char* path, int mode, int flag)
{
	if (flag & ~BSD_AT_SYMLINK_NOFOLLOW)
		return -EINVAL;
	unsigned int follow = (flag & BSD_AT_SYMLINK_NOFOLLOW) ? 0 : VCHROOT_FOLLOW;
	struct vchroot_expand_args vc;
	int object = vchroot_prepare(&vc, atfd(fd), path, follow);
	if (object >= 0)
		object = vchroot_resolve(&vc, follow);
	if (object < 0)
		return darling_metadata_result_to_bsd(object);
	long result = darling_metadata_chmod(object, mode);
	close_internal(object);
	return darling_metadata_result_to_bsd(result);
}
