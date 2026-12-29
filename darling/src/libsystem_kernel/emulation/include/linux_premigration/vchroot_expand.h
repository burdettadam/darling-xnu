#ifndef _VCHROOT_EXPAND_H
#define _VCHROOT_EXPAND_H

#define VCHROOT_FOLLOW	1
// fail with -LINUX_ELOOP on any symlink that would have to be followed (O_NOFOLLOW_ANY)
#define VCHROOT_NOFOLLOW_ANY	2
// refuse a path that leaves the starting directory: absolute, "..", or an absolute symlink (O_RESOLVE_BENEATH).
// The refusal is -LINUX_EXDEV, as from openat2(), which callers report as ENOTCAPABLE.
#define VCHROOT_RESOLVE_BENEATH	4
#define VCHROOT_STRICT	(VCHROOT_NOFOLLOW_ANY | VCHROOT_RESOLVE_BENEATH)
struct vchroot_expand_args
{
	char path[4096]; // contains evaluated path on return
	unsigned int flags;
	int dfd; // base directory when path is relative
	int start_len; // set on return: length of dfd's path at the head of path, -1 if the lookup did not stay on it
};

struct vchroot_fdpath_args
{
	int fd;
	char* path;
	unsigned int maxlen;
};

struct vchroot_unexpand_args
{
	char path[4096];
};

int vchroot_expand(struct vchroot_expand_args* args);

// Prepare a pathname operation without an unbounded copy into args->path.
// dfd is already a native descriptor (convert the guest AT_FDCWD first).
// Returns 0 or a negative Linux errno; a failed preparation leaves args alone.
// This checks NULL and the path capacity, not arbitrary guest pointer validity.
int vchroot_prepare(struct vchroot_expand_args* args, int dfd,
	const char* path, unsigned int flags);

// Resolve an existing object and return an owned O_PATH | O_CLOEXEC descriptor,
// or a negative Linux errno. final_flags is 0 or VCHROOT_FOLLOW and describes
// the consuming operation's final-link policy, independently of expansion
// (notably the existing /.nofollow/ compatibility path). args->path remains a
// diagnostic path; do not reopen it after a descriptor is returned. The caller
// must close the descriptor, including after a later metadata failure.
//
// The admitted fast path retains its openat2 object. The compatibility walk
// duplicates a relative base, selects each component relative to its held
// parent and reads selected links through their descriptors. It returns the
// selected final object without reopening the diagnostic path. The walk is
// not an atomic namespace snapshot; native '..', proc links and the existing
// virtual host export retain their compatibility semantics. This interface
// provides neither ownership authority nor a guest-managed/host classification.
int vchroot_resolve(struct vchroot_expand_args* args, unsigned int final_flags);

// After a VCHROOT_RESOLVE_BENEATH lookup: makes the path relative to dfd again, so that renaming the starting
// directory cannot redirect the caller's system call. A path that went through a mount stays absolute.
static inline void vchroot_rebase_beneath(struct vchroot_expand_args* args)
{
	if (!(args->flags & VCHROOT_RESOLVE_BENEATH) || args->start_len < 0)
		return;
	const char* rest = args->path + args->start_len;
	while (*rest == '/')
		rest++;
	if (!*rest)
		rest = ".";
	char* out = args->path;
	do
		*out++ = *rest;
	while (*rest++);
}
int vchroot_unexpand(struct vchroot_unexpand_args* args);
int vchroot_fdpath(struct vchroot_fdpath_args* args);

#endif // _VCHROOT_EXPAND_H
