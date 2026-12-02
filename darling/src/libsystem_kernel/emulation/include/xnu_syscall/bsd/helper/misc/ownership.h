#ifndef DARLING_OWNERSHIP_REQUEST_H
#define DARLING_OWNERSHIP_REQUEST_H

#include <stdint.h>

/* Reject owner requests forbidden independently of the target's ownership.
 * Zero only means this necessary check did not reject the request; it does
 * not authorize a mutation or establish the target's guest owner. */
int ownership_check_owner_request(uint32_t owner);

#endif
