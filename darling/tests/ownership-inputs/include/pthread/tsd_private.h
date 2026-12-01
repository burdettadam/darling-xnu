#ifndef OWNERSHIP_TEST_TSD_PRIVATE_H
#define OWNERSHIP_TEST_TSD_PRIVATE_H
#include <stdint.h>
#define __PTK_DARLING_KEY2 2
void* _pthread_getspecific_direct(unsigned long key);
void _pthread_setspecific_direct(unsigned long key, void* value);
#endif
