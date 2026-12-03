#ifndef DARLING_SETREUID_H
#define DARLING_SETREUID_H

#include <stdint.h>

long sys_setreuid(uint32_t real, uint32_t effective);

#endif
