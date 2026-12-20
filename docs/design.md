# Weft kernel design notes

## Event log

`events.jsonl` is append-only. Each record carries `seq`, `prev`, `at_ms`, `kind`, `payload`, and `hash`. `hash` is SHA-256 of canonical JSON of the other fields; `prev` is the previous record's hash, starting from 64 zeros. Opening scans every line, checks contiguous sequence, chain link, and record hash, then replays into memory.

The chain detects edits, deletions, and reorderings. It does not yet prove authorship; event signing comes with policy keys in a later OS slice.

`payload` is a JSON value serialized with stable struct order and sorted map keys. Before event hashes become an external contract, replace this with RFC 8785 canonicalization, matching Keel.

## CAS

Objects are stored by SHA-256 under `cas/objects/<first two hex>/<hash>`. Writes go to a temporary sibling and rename into place. Reads validate the hash format; `verify` re-hashes the bytes. The CAS is content-addressed, so duplicate puts are idempotent.

Large values pass as hashes, not copies. Tool payloads and execution reports should live in the CAS; events carry keys and small metadata.

## Capabilities

A capability grant is `(id, kind, scope?, max?, remaining?, revoked)`. Requests carry `(kind, scope?, max?)`.

- Scope containment is boundary-aware prefix matching: `$workspace/read` covers `$workspace/read/src` but not `$workspace/reader`. `:` is the authority boundary for host:port scopes. `*` and an omitted grant scope mean unrestricted.
- Budget kinds (`spend.usd`, `time.seconds`, `spend.charge`) require a positive `max` and track `remaining`. `consume` refuses an overdraft.
- Admission checks that every request is covered by at least one active grant. OS-1 does not reserve shared budgets for simultaneously starting jobs; OS-2 issues per-job leases.
- Capability checks gate admission and budget accounting. They are not an OS isolation boundary until the host adapter enforces them on syscalls/files/sockets/secrets.

The manifest's declared capabilities are requests. The runtime profile's grants are the ceiling. Intersection of the two is the effective authority.

## Scheduler

State transition graph:

```
queued --start--> running --success--> succeeded
                    |--retry (attempt < max_attempts)--> queued
                    |--failure (exhausted)--> failed
queued/running --cancel--> cancelled
```

`start_next(now_ms)` selects the highest-priority queued job (ties broken by earliest `enqueued_seq`) whose `not_before_ms <= now_ms` and whose capability requests are covered. It emits `job.started` and clears the stored error. Retry backoff is `retry_backoff_ms * 2^(attempt-1)`, capped at a shift of 20.

There is no internal ticker or sleep loop. A host wakes the scheduler on new events, completions, or the earliest `not_before_ms`. This keeps replay deterministic and avoids polling churn.

`execute_next` is the OS-1 convenience runner: it starts the next job, runs its argv in the state directory (or relative `cwd`), stores stdout/stderr and a JSON result bundle in the CAS, and records the outcome. It is deliberately isolated from the kernel so OS-2 can replace process spawning with a capability-enforcing host adapter.

## OS boundary and host choice

The kernel has no host-specific calls except filesystem persistence and, in `executor.rs`, an explicitly optional process runner. That separation is the important design choice.

Recommended host path:

1. User-space process on Linux/macOS, service-managed; CLI/TUI over a socket.
2. Add WASM/WASI component tools and a native sandbox adapter (namespaces/seccomp or bubblewrap); capabilities become enforced.
3. Package as a minimal boot image with Weft as init or as a unikernel appliance.
4. Only if demanded, port the kernel to a capability microkernel; keep Linux as a supported host simultaneously.

A custom hardware kernel is not the first version of freedom. Owning the object model, capabilities, scheduler, data plane, and proof/cache behavior gives the practical freedom; Linux supplies drivers and hardware support until an appliance image is worth building.

## Manifest relation

`keel/v1` (separate repository) describes what a tool or repo exposes: types, tools, actions, artifacts, capabilities, proofs, bindings, and agent guidance. Weft consumes Keel manifests for jobs/services later: job requirements map to `capabilities`/`requires`, action keys map to events/CAS, and proofs map to signed records keyed by content. Neither project should depend on the other's internal code.
