# Weft kernel design notes

## Event log

`events.jsonl` is append-only. Each record carries `seq`, `prev`, `at_ms`, `kind`, `payload`, `hash`, plus `key` and `sig`. `hash` is SHA-256 of canonical JSON of the record body including `key` but excluding `sig`; `prev` is the previous record's hash, starting from 64 zeros. `sig` is Ed25519 over the domain-separated message `weft/v1/event\n<hash>`.

The kernel identity lives at `<dir>/identity.key` as PKCS#8 v2 bytes with mode 0600. Opening an empty directory generates it atomically; opening a log that has events but is missing its identity is refused. Every new event is signed. Opening validates sequence, chain links, record hashes, then verifies each event signature against the state identity before replay; `Kernel::verify` repeats the checks for an already-open kernel. Replacing `key` breaks the body hash, and removing or changing `sig` fails signature verification.

Key ids are `sha256:<hex of raw 32-byte public key>`; public keys and signatures travel as base64url without padding. Manifest envelopes use a separate domain separator, `weft/v1/manifest\n<sha256 hex digest>`, over the RFC 8785-style canonical JSON of their `body`.

`payload` is a JSON value serialized with stable struct order and sorted map keys. Before event hashes become an external contract, replace this with full RFC 8785 canonicalization, matching Keel.

The kernel state directory (`--dir`) and the job workspace (`--workspace`) are separate. `$workspace` scopes, relative `cwd`, and sandbox mounts resolve against the workspace; events, identity, and CAS stay under `--dir`. `--workspace` defaults to `--dir` for compatibility.

## CAS

Objects are stored by SHA-256 under `cas/objects/<first two hex>/<hash>`. Writes go to a temporary sibling and rename into place. Reads validate the hash format; `verify` re-hashes the bytes. The CAS is content-addressed, so duplicate puts are idempotent; `put` checks an existing object's bytes and replaces it atomically if it is corrupt.

Large values pass as hashes, not copies. Tool payloads and execution reports should live in the CAS; events carry keys and small metadata.

## Capabilities and leases

A capability grant is `(id, kind, scope?, max?, remaining?, revoked)`. Requests carry `(kind, scope?, max?)`.

- Scope containment is boundary-aware prefix matching: `$workspace/read` covers `$workspace/read/src` but not `$workspace/reader`. `:` is the authority boundary for host:port scopes. `*` and an omitted grant scope mean unrestricted.
- Budget kinds (`spend.usd`, `time.seconds`, `spend.charge`) require a positive `max` and track `remaining`. `consume` refuses an overdraft.
- Admission checks entitlement (kind, scope, ceiling) and then plans budget leases. A lease is `(grant_id, kind, amount)` recorded in `job.started`; applying `job.started` subtracts it from `remaining` atomically with the transition to running. Attempts that retry, fail terminally, or are cancelled refund their leases (capped at grant `max`); success consumes them permanently.
- `blocked_reason` distinguishes a missing/revoked capability from a temporarily unavailable budget, so concurrent jobs holding leases do not look like missing grants.
- Capability checks gate admission and budget accounting. The sandbox adapter is the isolation boundary for executed jobs.

The manifest's declared capabilities are requests. The runtime profile's grants are the ceiling. Intersection of the two is the effective authority.

## Scheduler

State transition graph:

```
queued --start--> running --success--> succeeded
                    |--retry (attempt < max_attempts)--> queued
                    |--failure (exhausted)--> failed
queued/running --cancel--> cancelled
```

`start_next(now_ms)` selects the highest-priority queued job (ties broken by earliest `enqueued_seq`) whose `not_before_ms <= now_ms` and whose capability requests are entitled and have enough free budget for planned leases. It emits `job.started` with attempt count and leases, and clears the stored error. `start_job(id, now_ms)` and `executor::execute_job` perform the same admission for one named queued job without consuming other queued work. Retry backoff is `retry_backoff_ms * 2^(attempt-1)`, capped at a shift of 20.

There is no internal ticker or sleep loop. A host wakes the scheduler on new events, completions, or the earliest `not_before_ms`. This keeps replay deterministic and avoids polling churn.

`JobSpec.timeout_ms` (optional, positive) bounds one attempt. Jobs run as leaders of their own process group; on timeout the kernel kills the whole group, records `timed out after N ms`, stores whatever stdout/stderr arrived, and finishes the attempt as a failure (retryable if attempts remain). Every completed attempt appends an `AttemptRecord` (`attempt`, `state`, `exit_code`, `output`, `error`, `at_ms`) to the job, and retry/failure events carry the attempt's CAS output bundle hash so failed outputs remain inspectable after replay.

## Sandbox adapter

The Landlock backend (`Backend::Landlock`) applies a ruleset in the child via `pre_exec` before exec: all supported filesystem access types are handled, read/execute is allowed beneath runtime paths, `/etc`, `/proc`, and read-only granted mounts; write access is allowed only beneath writable granted mounts and `/dev` files; TCP bind/connect is handled and left empty when no network capability was granted (ABI 4+). No host `/tmp` is allowed; children get only declared mounts plus runtime paths. The report records `sandbox: "landlock"` and `sandbox_enforced: true`.

`JobSpec.environment` is a map of variable names to environment bindings. A `value` binding is public manifest data; a `secret` binding names one host secret-store item and fails the job before spawn when unavailable. The executor clears the child environment and applies only declared bindings plus a minimal `PATH` when unset, so host variables do not leak implicitly. Secrets resolve from `WEFT_SECRETS_DIR/<logical-name>` (recommended mode 0600, one trailing newline stripped) or `WEFT_SECRET_<UPPER_SNAKE_NAME>`; secret values never enter event payloads, job specs, argv, reports, or error text.

`JobSpec.sandbox` is `none`, `auto`, or `required`. `executor::execute_next` starts the next job and executes it under a plan derived from `sandbox::build_policy`:

- `fs.read` and `fs.list` become read-only mounts; `fs.write` becomes a read-write mount.
- `process.exec` is required for sandboxed execution. A scoped `process.exec` restricts executables inside `$workspace` to that subpath; executables without a `/` are resolved by PATH inside the sandbox and system runtime paths (`/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`) remain available read-only.
- Scopes must be `$workspace` or `$workspace/<relative>`; absolute paths, `..`, wildcards on filesystem kinds, and symlinks resolving outside the workspace are refused. `cwd` must resolve inside the workspace and be covered by a mount.
- `net.connect`/`net.listen` accept only omitted/`*` scope, which shares the host network namespace; scoped authority is rejected because the namespace backend cannot filter individual hosts/ports. Without a network grant the sandbox gets no network namespace.
- Unsupported capability kinds are refused rather than silently ignored.

The preferred backend is `bwrap` (bubblewrap): `--die-with-parent --new-session --unshare-all --cap-drop ALL --clearenv`, minimal `PATH`, optional `--share-net`, `--proc /proc`, `--dev /dev`, `--tmpfs /tmp`, read-only runtime binds, granted workspace binds at their host paths, `--chdir`, and the job argv. A util-linux `unshare --user --map-root-user --mount --pid --fork --kill-child --propagation private` fallback builds a temporary chroot with the same mounts and is selected only if a probe confirms unprivileged user namespaces work. `detect_backend` prefers bubblewrap.

`JobSpec.limits` (serialized as `limits`, camelCase keys, also accepted by the manifest standard) declares optional per-job POSIX ceilings: `cpuSeconds` (`RLIMIT_CPU`), `memoryBytes` (`RLIMIT_AS`), `fileSizeBytes` (`RLIMIT_FSIZE`), `openFiles` (`RLIMIT_NOFILE`), and `processes` (`RLIMIT_NPROC`). Every declared value must be a positive integer; unset fields keep the host default. The executor applies them in `pre_exec` before exec, after any Landlock ruleset, and setting them records a failure in the attempt bundle if the kernel refuses. Limits only lower ceilings and do not change job identity or the event log.

`plan_command` resolves mode against the detected backend: `required` fails with a sandbox error when none exists, `auto` falls back to direct execution and records a note when none exists, and `none` always runs directly. Policy validation errors are still refused in `required` and `auto`. stdout/stderr and a result bundle containing `exitCode`, stdout/stderr hashes, and sandbox backend/enforcement/note are stored in the CAS. `RunReport` includes the same sandbox fields.

## Daemon protocol and console

`weft serve --socket PATH` owns a kernel and listens on a Unix domain socket. Each request is one JSON line:

```json
{ "id": "optional-correlation", "op": "job.add", "params": { "job": { } } }
```

Each response is one JSON line:

```json
{ "id": "optional-correlation", "ok": true, "result": { } }
```

or `{ "ok": false, "error": { "kind": "invalid_input", "message": "..." } }`. Operations cover `init`, `status`, `identity`, `verify`, `log`, `cas.put`/`cas.get`/`cas.has`, `cap.grant`/`cap.list`/`cap.revoke`/`cap.consume`/`cap.leases`, `job.add`/`job.list`/`job.show`/`job.start`/`job.finish`/`job.cancel`, and `run.next`. A mutex serializes state changes; connections can be handled concurrently. Stale sockets are removed, but a live listener is never stolen.

The CLI is a client over the same operations, either in-process (`--dir DIR`) or remote (`--socket PATH`). `weft console` runs an interactive line shell over the same client; `console::run_io` is testable with any `BufRead`/`Write`.

## OS boundary and host choice

The kernel has no host-specific calls except filesystem persistence and, in `executor.rs` + `sandbox.rs`, the explicitly optional process adapter. That separation is the important design choice.

Recommended host path:

1. User-space process on Linux/macOS, service-managed; CLI/TUI over a socket.
2. Add WASM/WASI component tools and a native sandbox adapter (namespaces/seccomp or bubblewrap); capabilities become enforced as they are today for filesystem/process/network namespaces, then tighten syscalls/resources.
3. Package as a minimal boot image with Weft as init or as a unikernel appliance.
4. Only if demanded, port the kernel to a capability microkernel; keep Linux as a supported host simultaneously.

A custom hardware kernel is not the first version of freedom. Owning the object model, capabilities, scheduler, data plane, and proof/cache behavior gives the practical freedom; Linux supplies drivers and hardware support until an appliance image is worth building.

## Manifest relation

`keel/v1` (separate repository) describes what a tool or repo exposes: types, tools, actions, artifacts, capabilities, proofs, bindings, and agent guidance. Weft consumes Keel manifests for jobs/services later: job requirements map to `capabilities`/`requires`, action keys map to events/CAS, and proofs map to signed records keyed by content. Weft's signed envelope format is intentionally small (`format: weft/v1/manifest`, `body`, `alg`, `key`, `key_id`, `digest`, `sig`) so it can wrap a Keel manifest without coupling the two implementations. Neither project should depend on the other's internal code.

## Model registry and traces (Reflex Farm / Foundry)

The kernel keeps two event-sourced maps alongside grants and jobs. Large
artifacts and full trace bodies stay in the CAS; events carry signed metadata
and digests.

- `models`: model id -> `{ id, name, version, role, status, artifactDigest,
  cardDigest, registeredSeq, updatedSeq, reason? }`. Roles are `conductor`,
  `scout`, `librarian`, `critic`, `scribe`, `smith`, `residual-prior`, and
  `teacher`. Digests are normalized `sha256:<64 lowercase hex>`.
- `pointers`: role -> active model id. There is at most one active pointer per
  role.
- `history`: role -> stack of previous active model ids for rollback.
- `traces`: trace id -> trace metadata (`at`, `role`, `model`, `action`,
  `label`, `score`, `abstained`, `source`, `latencyMs`, `verified`, `accepted?`,
  `costUsd`, `promptDigest`, `proofDigest?`, `digest?`, and a privacy
  `{label, egress}` pair).

Event kinds added: `model.registered`, `model.staged`, `model.promoted`,
`model.rolled_back`, `model.demoted`, and `trace.recorded`. Replay validates
every transition; tampering with a status, pointer, or digest fails log load.

Operations: `model.register`, `model.list`, `model.show` (includes active flag
and role history), `model.pointers`, `model.stage`, `model.promote`,
`model.rollback`, `model.demote`, `trace.record`, `trace.list` (filters `role`,
`verified`, `limit`), `trace.show`, `trace.stats`. CLI mirrors them as
`weft model ...` and `weft trace ...`.

Lifecycle: register as `candidate`, `shadow`, or `canary`; stage between those
three; promote to `active` for the model's role (the previous active model is
retired and pushed onto the rollback stack); rollback restores the last active
model; demote marks a model `failed` and clears its active pointer. A failed
model cannot be promoted or rolled back onto. Model capabilities use the
`model.infer`, `model.train`, `model.publish`, `dataset.read`, `dataset.write`,
and `gpu.rent` kinds. `gpu.rent` requires a positive `max` on both requests
and grants so a paid rental cannot be authorized without an explicit cap.
