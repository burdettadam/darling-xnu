#ifndef LINUX_PIPE_H
#define LINUX_PIPE_H

long sys_pipe(int fd[2]);
// Private RPC synchronization must not recursively request a guest pipe.
long sys_pipe_native(int fd[2]);

#endif // LINUX_PIPE_H
