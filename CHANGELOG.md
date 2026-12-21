# Changelog


## v0.1.3 (2026-12-21)

### Other
- Install from releases and document resource ceilings (#10)



## v0.1.2 (2026-12-21)

### Fixes
- **build:** Sync Cargo.lock root version with Cargo.toml (#9)



## v0.1.1 (2026-12-21)

### Fixes
- **sandbox:** Compile without Landlock on non-Linux hosts (#7)



## v0.1.0 (2026-12-21)

### Features
- Prototype OS-1 kernel with event log, CAS, scheduler, capabilities
- Add OS-2 signed events, leases, sandbox, daemon, and console
- Separate workspace, enforce job timeouts, retain attempt outputs
- Add targeted job admission and execution
- Add declared environment and host secret resolution
- Add optional auth token to protocol requests
- Add Landlock sandbox backend with live enforcement
- Add estate manifest and check script
- **exec:** Enforce per-job POSIX resource ceilings (#4)

### Fixes
- Repair corrupt CAS objects on put
- Require exactly one environment binding form

### Other
- Record retained attempt bundles in event table
- Link sibling keel and loom repositories
- Repo contract files (ws repos apply) (#1)
- Add README kit, outsider check and contract files (#3)
- Repo contract files (ws repos apply) (#5)


