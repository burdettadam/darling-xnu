# Native read/pread count width

The public `read` and `pread` handlers, including their noncancelable variants,
take `size_t` and retain a native `long` result. The previous `int` argument
discarded the high bits of a 64-bit request before native dispatch: a count of
4,294,967,313 became 17. The BPF read hook receives the same complete count and
rejects values outside its 32-bit packet-buffer interface before conversion.
Its write interface is unchanged. The common readline implementation now uses
the shared read declaration instead of a separate local prototype.

Run the focused control with:

```sh
sh darling/tests/read-count/run-host.sh cc
```

The test compiles the production read/pread handlers and generic C syscall
dispatcher. A sparse test table selects the four existing syscall numbers. A
controlled native boundary observes exact counts, offsets and results around
the signed and unsigned 32-bit boundaries, plus zero and `SIZE_MAX`. It also
checks the existing cancellation split, errno conversion entry and BPF hook
forwarding. It does not allocate huge buffers or claim that a native kernel
performs transfers of those sizes. No new maximum, chunking policy or retry is
introduced; native refusals retain their existing conversion path.

Source inspection of `bsd_syscall.S` shows x86-64 and ARM64 retain full argument
registers through the table call. The i386 bridge copies 32-bit argument words,
matching its 32-bit `size_t`; its existing `LL_ARG` offset splitting is unchanged.
Only Linux x86-64 executes this host fixture. Guest assembly, 32-bit runtime and
ARM64 runtime qualification remain separate. `readv`/`preadv` take a vector count,
not a byte count, so their count widths are outside this correction.

This change does not activate the dormant descriptor adapter, replace native
read dispatch or alter the paused RPC acknowledgment call site. Guest provider,
public managed filesystem semantics and unchanged sudo remain unqualified.

The same native recorder checks conditional pointer arguments shared with
pselect6. Casting just the condition leaves a pointer where the syscall
helper expects a native word. Both dispatch modes must evaluate each
argument once and pass the selected pointer or zero. This check exercises
argument packing without making a blocking call.

## Provenance

The public [Apple read/pread manual](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/read.2.html)
specifies `size_t` counts and `ssize_t` results. The implementation follows that
interface and the existing Darling dispatch, cancellation and BPF hooks. No
restricted source, Apple binary inspection or third-party code copying was used.
