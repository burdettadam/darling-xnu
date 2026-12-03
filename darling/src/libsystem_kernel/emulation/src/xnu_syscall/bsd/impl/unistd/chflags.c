#include <darling/emulation/xnu_syscall/bsd/impl/unistd/chflags.h>

#include <sys/errno.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/common/bsdthread/per_thread_wd.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/file_metadata.h>

extern long close_internal(int fd);

// The flags are kept in an extended attribute (helper/misc/bsdflags.h); this used to fail with ENOTSUP.
long sys_chflags(const char* file, int flags)
{
	struct vchroot_expand_args vc;
	int object = vchroot_prepare(&vc, get_perthread_wd(), file, VCHROOT_FOLLOW);
	if (object >= 0)
		object = vchroot_resolve(&vc, VCHROOT_FOLLOW);
	if (object < 0)
		return darling_metadata_result_to_bsd(object);
	long r = darling_metadata_flags(object, (uint32_t) flags);
	close_internal(object);
	return darling_metadata_result_to_bsd(r);
}
