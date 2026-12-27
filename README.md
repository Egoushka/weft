<picture>
  <source media="(max-width: 600px)" srcset=".github/readme/welcome-phone.svg">
  <img alt="A passport for a job. Stamps allow it to read one folder, run one command and spend up to 5 dollars. Network has no stamp, so it is refused. Each step is signed onto the one before; change one line and the chain breaks." src=".github/readme/welcome.svg" width="100%">
</picture>

<p>
  <a href="LICENSE"><img alt="Licence: MIT" src="https://img.shields.io/badge/licence-MIT-5f5a51"></a>
</p>

Weft runs jobs with only the rights and the budget you grant them, in a closed box, and signs every step into a log.

## Hand a job over without handing over the machine

- **Run a script you do not trust.** Give it one folder to read and nothing else. The operating system refuses the rest: other files, writing, the network.
- **Give an AI agent a budget.** Put a limit on a kind of spending, and let each job reserve its share before it starts. When the money left is too little, the next job does not start.
- **Show what happened, and let others check it.** Every grant, start and result is a signed line in a log, chained to the line before it. Edit one and `weft verify` names it.
- **Queue work that has to finish.** Jobs wait on disk, with priorities, start times, retries and limits on processor, memory and file size.
- **Swap a model and swap back.** `weft model` keeps a signed record of which AI model is a candidate, on trial or in use for each role, with `promote` and `rollback`.

## The same script, twice

[examples/untrusted-job](examples/untrusted-job) holds a Python script that tries four things. [run.sh](examples/untrusted-job/run.sh) runs it on its own, then as a weft job with three rights: run a command, read this folder, spend from a $5 budget.

```sh
cargo build --locked --quiet
sh examples/untrusted-job/run.sh
```

```
== on its own
read in.txt: allowed
change in.txt: allowed
list your home folder: allowed
open a connection: allowed
== as a weft job
read in.txt: allowed
change in.txt: refused (Permission denied)
list your home folder: refused (Permission denied)
open a connection: refused (Permission denied)
== three jobs of $2 on a $5 budget
job one: succeeded
job two: succeeded
job three: not started
    "remaining": 1.0,
== the log
  "ok": true
weft: corrupt event log at line 3: record hash does not match its contents
an edited budget is refused
```

At the end the script edits the log, so that the $5 budget reads $500. Weft refuses the whole log and names the line. The refusals came from Landlock, the sandbox built into Linux, on a machine without bubblewrap.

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

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/readme/demo-dark.svg">
  <img alt="Terminal recording: initialize a kernel state directory, then verify its signed event log" src=".github/readme/demo-light.svg">
</picture>

<sub>Recorded with <code>cargo run -- --dir /tmp/weft-readme-demo init</code> and <code>verify</code>.</sub>

### Install a release

Linux x86_64, Linux arm64 and macOS arm64 archives are attached to each [release](https://github.com/Egoushka/weft/releases). The attached `install.sh` downloads the matching archive, verifies its SHA-256 and installs `weft` (by default into `~/.local/bin`):

```sh
curl -fsSL https://github.com/Egoushka/weft/releases/latest/download/install.sh | sh
```

## What it does

A job lists the rights it needs, such as `fs.read:$workspace` or `spend.usd:ci@2`. Weft starts it only when grants cover every one, and reserves the money at that point. A failed job gives its share back.

The job then runs in a sandbox: bubblewrap if it is installed, `unshare` if not, Landlock if neither works. With `--sandbox required` a job never runs without one. Its output goes into a store where each item is named by the hash of its content.

`weft serve` offers all of this over a Unix socket, one JSON line per request, so another program can use it. `weft console` is the same by hand.

## What it does not do

- A budget counts what jobs declare. Weft does not watch a bank account or an API bill.
- Network access is all or nothing: a rule for one address is refused, because weft could not enforce it.
- If weft itself is killed during a job, that job stays `running`. Close it with `weft job finish ID --fail`.
- It does not filter system calls (seccomp) or use cgroups, and it runs on one machine.
- It has no screen. [Loom](https://github.com/Egoushka/loom) builds on it, with a console, a cache and proofs.

## Where it is going

| | State | Source |
|---|---|---|
| Whole build graphs on weft, with a cache and a signed proof for each step | Works today | [Loom](https://github.com/Egoushka/loom) |
| Weft reads a project's [Keel](https://github.com/Egoushka/keel) manifest and takes the rights from it | Planned | [docs/design.md](docs/design.md#manifest-relation) |
| Tools packed as WebAssembly, and tighter system call limits | Planned | [docs/design.md](docs/design.md), host path step 2 |
| A small boot image with weft as the first process: a machine that runs jobs and nothing else | Planned | [docs/design.md](docs/design.md), host path step 3 |

## Read more

- [docs/reference.md](docs/reference.md): commands, scope and event kinds
- [docs/design.md](docs/design.md): the design and its reasons

## Help and feedback

Questions, bug reports and ideas go to [issues](https://github.com/Egoushka/weft/issues). Include the subcommand, the state directory layout if relevant (never the private `identity.key`), and the full JSON error or output. There is no separate `doctor` command; run `scripts/check.sh` from a checkout, or `weft verify` on a state directory, as a diagnostic.

## Licence

[MIT](LICENSE)
