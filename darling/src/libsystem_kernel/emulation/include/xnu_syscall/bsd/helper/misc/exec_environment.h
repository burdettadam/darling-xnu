#ifndef DARLING_EXEC_ENVIRONMENT_H
#define DARLING_EXEC_ENVIRONMENT_H

/* Capture the caller's guest environment into an owned, read-only sealed
 * descriptor. On success the descriptor is >= 3 and close-on-exec; on error
 * output is unchanged and all temporary native resources have been released.
 * Results use negative Linux errno. No guest descriptor wrapper is called. */
int darling_exec_environment_capture(const char* const* environment, int* output);

#endif
