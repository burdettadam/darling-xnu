# Server-to-client receive boundary

The guest receive hook handles server-to-client (S2C) memory operations before
the generated RPC wrapper sees the message. It now validates their complete
typed body, native truncation flags and exact descriptor count at that boundary.
An mmap request carries either descriptor index zero and one received right, or
index minus one and no rights. Other existing S2C operations carry no rights.

The existing generated reply collector and closer are shared through
`darlingserver/rpc-received-fds.h`; the provider uses the same bounded ancillary
parser. The scratch capacity comes from the original trusted generated caller's
receive buffer, not the peer's returned control length. Received S2C rights are
closed before any later send/receive failure. Ordinary replies still transfer
their unchanged bytes and rights to the generated wrapper for validation.

Malformed S2C messages retain fatal protocol refusal after owned cleanup. The
server is waiting for that callback; returning a recoverable error from the
enclosing RPC would leave that wait unresolved. Negative native send/receive
outcomes retain their existing behavior. Receive retries restore ancillary
capacity and result flags while keeping the selected close-on-exec mode.
This changes no acknowledgment logic, public descriptor routing or wire format.

## Focused control

```sh
sh darling/tests/rpc-receive-s2c/run-host.sh /path/to/matching/darlingserver
```

The fixture includes the complete production provider header unchanged, and
compiles it together with the matching actual generated client. It
supplies only unrelated native declarations in place of Darwin TLS/thread
headers; the syscall ABI bridge executes real Linux sockets, SCM_RIGHTS,
descriptor close and memory operations. Five table cases cover incomplete
messages, native payload/ancillary truncation and unexpected rights, with zero
memory operations and no remaining received descriptors required at refusal.
Three positive cases cover munmap followed by descriptor-backed mmap and an
ordinary reply, both receive-flag modes, and a later nonblocking receive error.
The preserved baseline fails five of eight cases; the correction passes all
eight. The existing generated-reply ownership suite remains a separate check.

These are host controls for the actual provider, not execution of a Mach-O
program or qualification of sudo. The optional second argument selects an
unchanged XNU checkout for a before/after comparison. No shared Darling install
or host settings are changed.

## Provenance

The existing Darling S2C wire types and Server producers define the accepted
messages. Linux [recvmsg documentation][recvmsg] defines truncation and atomic
close-on-exec receipt, and [UNIX sockets documentation][unix] defines SCM_RIGHTS
ownership. No external implementation was copied, and no Apple binary or
restricted implementation source was used.

[recvmsg]: https://man7.org/linux/man-pages/man2/recvmsg.2.html
[unix]: https://man7.org/linux/man-pages/man7/unix.7.html
