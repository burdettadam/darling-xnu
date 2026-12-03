#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fchflags.h>

#include <sys/errno.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/file_metadata.h>

extern long close_internal(int fd);

// The flags are kept in an extended attribute (helper/misc/bsdflags.h); this used to fail with ENOTSUP.
long sys_fchflags(int fd, int flags)
{
	int object = darling_metadata_pin(fd);
	if (object < 0)
		return darling_metadata_result_to_bsd(object);
	long r = darling_metadata_flags(object, (uint32_t) flags);
	close_internal(object);
	return darling_metadata_result_to_bsd(r);
}
