# RPC reply truncation provider

The generated darlingserver client needs the native receive result flags to
reject incomplete replies before transferring received descriptors. This XNU
provider component maps `DSERVER_RPC_HOOKS_MSG_TRUNC` and
`DSERVER_RPC_HOOKS_MSG_CTRUNC` to the existing `LINUX_MSG_TRUNC` and
`LINUX_MSG_CTRUNC` definitions. It includes their defining header directly.
These are Linux result bits because this provider calls the native Linux
`recvmsg` interface and returns its `linux_msghdr`, without Darwin flag
conversion.

The public Linux [recvmsg manual][recvmsg] defines the payload and ancillary
truncation result flags. The [UNIX socket manual][unix] describes received
`SCM_RIGHTS` descriptors as references installed in the receiver; the kernel
closes excess descriptors that cannot fit in the ancillary buffer. The client
still owns the descriptors that were delivered and must dispose of them if it
rejects the reply.

## Component boundaries

The companion server generator change owns validation and cleanup of replies
that this provider successfully returns. This provider component changes no
native receive flags, S2C handling, push-reply implementation, wire layout or
RPC activation. It does not enable atomic close-on-exec reception or qualify
nested interrupt, fork, exec, credential authority or sudo replacement.

Cleanup cannot inspect the control buffer after an arbitrary negative receive
hook result. The shared buffer can still contain caller-owned outgoing
descriptors. The XNU hook can also consume an S2C mmap, close its received
descriptor, and then return a later error while that descriptor number remains
in the buffer. Such stale values do not transfer ownership to the generator.

The push hook borrows the received reply descriptors for forwarding; its local
synchronization pipe is separate. The companion generator must release its
original received descriptors after that hook returns. The synchronization pipe
uses native operations so that an interrupted RPC cannot recursively ask the
server to create or classify its own pipe. The hook keeps the reply buffer
live across interrupted reads and requires the server's one-byte acknowledgement
before returning. EOF or an unexpected byte fails the interrupted call.

S2C full-message/truncation checks and ancillary-data disposal are handled at
the [receive-hook boundary](rpc-receive-s2c/README.md). It shares the generated
reply collector/closer but owns messages it consumes before returning. Generated
reply cleanup alone cannot cover those messages.

## Validation and provenance

With both the published server generator at
`8c56af43dcbd83b88e25368744043c5ca3af6016` and its companion reply-ownership repair,
the production hook source and generated client compiled to Mach-O x86_64
objects using the matching source SDK, clang 19 and
`-target x86_64-apple-macos10.15`. These are compile checks, not linked or
executed guest results. The existing pointer-to-integer conversions
in S2C/push code require the project's existing `-Wno-error=int-conversion`
setting on this compiler; those diagnostics remain warnings. An initial
standalone compile that omitted that setting failed and is retained separately.

The mappings and scope note use existing Darling source and the public Linux
manuals linked below. No external implementation, restricted Apple source,
disassembly, storage design or undocumented saved-ID behavior was used.

[recvmsg]: https://man7.org/linux/man-pages/man2/recvmsg.2.html
[unix]: https://man7.org/linux/man-pages/man7/unix.7.html
