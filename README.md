# Weft

**Weft** is a small user-space kernel for a work-only computer. It owns the durable state a work OS needs before it owns a screen or a bootloader:

- append-only, hash-chained **event log**
- content-addressed **object store (CAS)**
- capability-gated **scheduler**
- console-first **CLI**

It is OS-1: the kernel is a standalone Rust crate and binary, not an OS distribution. A later shell (console/TUI, services, host adapter) composes it into the full work OS.

## Run

```bash
cargo test
cargo run -- --dir .weft-demo init
cargo run -- --dir .weft-demo cap grant --kind process.exec --scope '$workspace'
cargo run -- --dir .weft-demo cap grant --kind spend.usd --scope ci --max 5
cargo run -- --dir .weft-demo job add --id hello --priority 1 \
  --require 'process.exec:$workspace' -- sh -c 'printf hello'
cargo run -- --dir .weft-demo job run-next
cargo run -- --dir .weft-demo job list
cargo run -- --dir .weft-demo verify
```

State layout:

```
<dir>/events.jsonl              hash-chained append-only events
<dir>/cas/objects/ab/<hash>     content-addressed blobs
```

## Scope of OS-1

Implemented:

- every state change is an event; reopening replays the event log and rejects tampering in the chain
- SHA-256 CAS with atomic writes and byte verification
- capability grants with kind, scope containment, revocation, and budget consumption
- durable job queue with priority, ordering, `not_before`, retry backoff, cancellation, and capability admission
- `job run-next` starts a child, stores stdout/stderr and a result bundle in the CAS, and records success/failure

Deliberately not yet:

- an actual OS sandbox around child processes: OS-1 checks capabilities before starting a job; it does not confine syscalls, files, sockets, or secrets. OS-2 adds a host adapter (WASM/WASI and/or Linux namespace/seccomp/bubblewrap) and guarantees those grants.
- budget reservation across concurrently running jobs (remaining budget is checked and consumed, not leased)
- signatures on events/manifests; the log chain detects edits and reordering, not a forged rewrite
- network protocol, daemon loop, TUI, or multi-host replication

## Why a separate kernel and OS

The kernel should be testable as a library with no desktop, network, or Linux-specific code. The OS shell can then choose its host:

- **Recommended first host**: one Rust process on Linux or macOS (systemd/launchd user service, or a container). Linux stays the hardware/driver layer; Weft owns identity, capabilities, scheduling, IPC, state, and policy. This gives freedom of services and portability without driver work.
- **Console first**: a Unix-socket protocol plus the CLI/TUI; no GUI, display server, or window manager in the first shell.
- **Later bootable forms**: minimal Linux image with Weft as init/PID 1, or a unikernel image for single-purpose appliances. A capability microkernel or bare-metal port is a research branch only after the object/capability model is proven in user space.

Keep the kernel crate free of host assumptions so a Linux adapter, WASM/WASI executor, or appliance image can be swapped in later.

## Event kinds

| Event | Meaning |
|---|---|
| `cap.granted` | a capability grant was added |
| `cap.revoked` | a grant was disabled |
| `cap.consumed` | budget was debited |
| `job.enqueued` | a job spec entered the durable queue |
| `job.started` | a job was admitted and marked running (attempt count) |
| `job.retried` | a failed attempt returned to the queue with `not_before_ms` |
| `job.succeeded` | a running attempt completed successfully |
| `job.failed` | retries were exhausted or absent |
| `job.cancelled` | a queued/running job was cancelled |

## Bootstrap plan

OS-1 is this crate. OS-2 should add the host execution adapter and capability enforcement, then a daemon protocol and console shell. The manifest standard (`keel/v1`) is a separate project so it can be adopted without adopting this OS.
