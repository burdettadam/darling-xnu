/* Linux x86_64 host fixture: either UAPI include order must retain the raw ABI. */
#include <stddef.h>

#ifdef FIXTURE_UAPI_FIRST
#include <linux/openat2.h>
#endif
#include <darling/emulation/conversion/stat/common.h>
#ifndef FIXTURE_UAPI_FIRST
#include <linux/openat2.h>
#endif

/* Compare against the installed UAPI without colliding with Darwin's tag. */
#define stat fixture_uapi_stat
#include <asm/stat.h>
#undef stat

_Static_assert(__builtin_types_compatible_p(__kernel_long_t, long), "canonical signed kernel long");
_Static_assert(__builtin_types_compatible_p(__kernel_ulong_t, unsigned long), "canonical unsigned kernel long");
_Static_assert(sizeof(__kernel_long_t) == 8 && _Alignof(__kernel_long_t) == 8, "signed x86_64 primitive layout");
_Static_assert(sizeof(__kernel_ulong_t) == 8 && _Alignof(__kernel_ulong_t) == 8, "unsigned x86_64 primitive layout");
_Static_assert(sizeof(struct linux_stat) == 144 && _Alignof(struct linux_stat) == 8, "x86_64 raw stat layout");
_Static_assert(sizeof(struct linux_stat) == sizeof(struct fixture_uapi_stat), "UAPI stat size");
_Static_assert(_Alignof(struct linux_stat) == _Alignof(struct fixture_uapi_stat), "UAPI stat alignment");

#define CHECK_OFFSET(field, expected) \
    _Static_assert(offsetof(struct linux_stat, field) == (expected), "x86_64 " #field " offset"); \
    _Static_assert(offsetof(struct linux_stat, field) == offsetof(struct fixture_uapi_stat, field), "UAPI " #field " offset")
CHECK_OFFSET(st_mode, 24);
CHECK_OFFSET(st_rdev, 40);
CHECK_OFFSET(st_size, 48);
CHECK_OFFSET(st_blocks, 64);
CHECK_OFFSET(st_atime, 72);
CHECK_OFFSET(st_mtime, 88);
CHECK_OFFSET(st_ctime, 104);
