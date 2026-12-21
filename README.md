<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/readme/banner-dark.svg">
  <img alt="weft: Weft is a work-only user-space kernel: a signed event log, a content-addressed store, capability grants with budget leases, and a sandboxed job executor." src=".github/readme/banner-light.svg" width="100%">
</picture>

<p>
  <a href="LICENSE"><img alt="Licence: MIT" src="https://img.shields.io/badge/licence-MIT-5f5a51"></a>
</p>

Weft is a work-only user-space kernel: a signed event log, a content-addressed store, capability grants with budget leases, and a sandboxed job executor.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/readme/demo-dark.svg">
  <img alt="Terminal recording: initialize a kernel state directory, then verify its signed event log" src=".github/readme/demo-light.svg">
</picture>

<sub>Recorded with <code>cargo run -- --dir /tmp/weft-readme-demo init</code> and <code>verify</code>.</sub>

## Quickstart

You need Rust stable and git. This clones the crate, builds it, initializes a fresh state directory with an Ed25519 identity, and verifies the signed event log.

```sh
git clone --depth 1 https://github.com/Egoushka/weft
cd weft
cargo build --locked --quiet
rm -rf /tmp/weft-quickstart
target/debug/weft --dir /tmp/weft-quickstart init
target/debug/weft --dir /tmp/weft-quickstart verify
```

### Install a release

Linux x86_64, Linux arm64 and macOS arm64 archives are attached to each [release](https://github.com/Egoushka/weft/releases). The attached `install.sh` downloads the matching archive, verifies its SHA-256 and installs `weft` (by default into `~/.local/bin`):

```sh
curl -fsSL https://github.com/Egoushka/weft/releases/latest/download/install.sh | sh
```

## What it does

Weft is a small user-space kernel for a work-only computer. It owns the durable state a work OS needs before it owns a screen or a bootloader:

- append-only, hash-chained, **Ed25519-signed event log**
- content-addressed **object store (CAS)**
- capability-gated **scheduler** with **budget leases**
- **OS sandbox adapter** and per-job POSIX resource ceilings for executed jobs (bubblewrap preferred, unshare fallback, Linux Landlock when namespaces are unavailable)
- **Unix-socket daemon**, remote CLI, and console-first shell

It is OS-2: the kernel is a standalone Rust crate and binary, not an OS distribution. A later shell ([Loom](https://github.com/Egoushka/loom): console/TUI, services, host packaging) composes it into the full work OS.

## What it does not do

- No seccomp filters, cgroup accounting, or syscall-level confinement beyond namespaces/chroot/Landlock and POSIX rlimits.
- No fine-grained network address filtering: non-wildcard network scopes are rejected rather than approximated.
- No host service packaging (systemd/launchd unit), bootable image, or WASM/WASI tool runtime yet.
- No multi-host replication or distributed consensus.
- No graphical shell; the shell layer is Loom, and the first interface is the console and JSON protocol.

## Run

```bash
cargo test
cargo run -- --dir .weft-demo init
cargo run -- --dir .weft-demo identity
cargo run -- --dir .weft-demo cap grant --kind process.exec --scope '$workspace'
cargo run -- --dir .weft-demo cap grant --kind fs.read --scope '$workspace'
cargo run -- --dir .weft-demo cap grant --kind spend.usd --scope ci --max 5
cargo run -- --dir .weft-demo job add --id hello --sandbox required \
  --require 'process.exec:$workspace' --require 'fs.read:$workspace' \
  --require 'spend.usd:ci@2' -- sh -c 'printf hello'
cargo run -- --dir .weft-demo job run-next
cargo run -- --dir .weft-demo cap leases
cargo run -- --dir .weft-demo verify
```

`--sandbox required` refuses to run when no host sandbox backend is available; use `--sandbox auto` to fall back to direct execution with a report note, or `--sandbox none` to skip policy enforcement. `--dir` holds kernel state; add `--workspace REPO` to execute jobs with `$workspace` set to that checkout, and `--timeout-ms N` on `job add` to bound one attempt. `job add` also accepts `--cpu-seconds N`, `--memory-bytes N`, `--file-size-bytes N`, `--open-files N`, and `--processes N`; each lowers the matching POSIX rlimit (`RLIMIT_CPU`, `RLIMIT_AS`, `RLIMIT_FSIZE`, `RLIMIT_NOFILE`, `RLIMIT_NPROC`) in the child before exec.

Daemon and console:

```bash
cargo run -- --dir .weft-demo serve --socket /tmp/weft.sock &
cargo run -- --dir .weft-demo --socket /tmp/weft.sock status
cargo run -- --dir .weft-demo --socket /tmp/weft.sock console
```

Signed manifest envelopes:

```bash
cargo run -- --dir .weft-demo manifest sign manifest.json > signed.json
cargo run -- manifest verify signed.json --key <public_key>
```

State layout:

```
<dir>/identity.key              Ed25519 PKCS#8 identity (mode 0600)
<dir>/events.jsonl              signed, hash-chained append-only events
<dir>/cas/objects/ab/<hash>     content-addressed blobs
```

## Scope of OS-2

Implemented:

- every state change is an event signed by the state identity; reopening verifies the hash chain and every Ed25519 signature and rejects unsigned, retargeted, or tampered logs
- identity is generated atomically as `identity.key` (PKCS#8, mode 0600) when an empty state directory is opened; a non-empty log without its identity is refused
- SHA-256 CAS with atomic writes and byte verification; `put` replaces a corrupt object atomically
- capability grants with kind, scope containment, revocation, and budget consumption
- budget kinds require `max`; starting a job reserves per-job leases atomically in `job.started`, succeeds consume them, and retry/failure/cancel refund them
- durable job queue with priority, ordering, `not_before`, per-attempt `timeout_ms` (process-group kill), retry backoff, cancellation, and capability admission; attempt history and failed-attempt CAS bundles survive replay
- kernel state (`--dir`) is separate from the job workspace (`--workspace`), so `$workspace` resolves to a repository without putting events/CAS inside it
- `job run-next` builds a sandbox policy from capability requests: `fs.read`/`fs.list` become read-only mounts, `fs.write` read-write mounts, `process.exec` gates/validates the executable and scope, and `net.connect`/`net.listen` map only wildcard network access (or no network namespace). Scope escapes, symlinks leaving `$workspace`, unsupported kinds, and scoped network requests are refused.
- host adapter prefers `bwrap` (bubblewrap) with an empty root, cleared environment, `--unshare-all`, `--die-with-parent`, minimal read-only runtime binds, granted workspace mounts, `/proc`, `/dev`, and `/tmp`; a util-linux `unshare` user/mount/pid namespace fallback is selected only when its probe succeeds
- when neither is available, a Linux Landlock backend restricts the child before exec: runtime/read-only paths and granted workspace mounts are allowed, other host paths are denied, and without a `net.connect`/`net.listen` grant TCP bind/connect is denied on Landlock ABI 4+ (ABI 1-3 enforce filesystem restrictions only)
- `JobSpec.environment` maps variable names to `{ "value": "..." }` public literals or `{ "secret": "<logical-name>" }` references; the executor clears the child environment, adds only declared bindings plus a minimal `PATH`, and resolves secrets from `WEFT_SECRETS_DIR/<name>` or `WEFT_SECRET_<NAME>` without putting values in events, argv, reports, or errors
- `SandboxMode` (`none`, `auto`, `required`): `required` refuses with a sandbox error when no backend exists; `auto` records a fallback note and runs directly when no backend exists
- per-job POSIX resource ceilings: `JobSpec.limits` (`cpuSeconds`, `memoryBytes`, `fileSizeBytes`, `openFiles`, `processes`) and the matching `job add` CLI flags lower the child's rlimits before exec
- stdout, stderr, and a JSON result bundle including sandbox backend/enforcement metadata are stored in the CAS
- `serve --socket PATH` speaks newline-delimited JSON over a Unix socket; the CLI with `--socket PATH` and an interactive `console` shell use the same operation protocol
- signed manifest envelopes use a domain-separated Ed25519 signature over the canonical JSON digest (`weft/v1/manifest`)

Deliberately not yet:

- seccomp filters, cgroup accounting, or syscall-level confinement beyond namespaces/chroot and POSIX rlimits
- fine-grained network address filtering (non-wildcard network scopes are rejected rather than approximated)
- host service packaging (systemd/launchd unit), bootable image, or WASM/WASI tool runtime
- multi-host replication or distributed consensus
- the Loom graphical shell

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
| `job.started` | a job was admitted and marked running (attempt count and reserved leases) |
| `job.retried` | a failed attempt returned to the queue with `not_before_ms` and its output bundle; leases refunded |
| `job.succeeded` | a running attempt completed successfully; leases consumed |
| `job.failed` | retries were exhausted or absent; leases refunded; output bundle retained |
| `job.cancelled` | a queued/running job was cancelled; leases refunded |

Every event carries the signing key and signature; `weft verify` rechecks both the chain and the signatures.

## Bootstrap plan

OS-1 built the durable kernel (event log, CAS, scheduler, capabilities). OS-2 adds signed events/manifests, budget leases, sandbox enforcement, the daemon protocol, and the console shell. The manifest standard ([`keel/v1`](https://github.com/Egoushka/keel)) is a separate project so it can be adopted without adopting this OS.

## Help and feedback

Questions, bug reports and ideas go to [issues](https://github.com/Egoushka/weft/issues). Include the subcommand, the state directory layout if relevant (never the private `identity.key`), and the full JSON error or output. There is no separate `doctor` command; run `scripts/check.sh` from a checkout, or `weft verify` on a state directory, as a diagnostic.
