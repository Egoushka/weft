//! Host sandbox adapter for executing job argv under capability policy.
//!
//! Linux bubblewrap (`bwrap`) is the preferred backend. A util-linux `unshare`
//! fallback builds a minimal chroot inside a user/mount/pid/net namespace. A
//! Linux Landlock backend restricts filesystem (and, on ABI 4+, TCP network)
//! access in the child before exec when namespaces are unavailable.
//! `SandboxMode::Auto` may fall back to direct execution when no backend is
//! available; `SandboxMode::Required` refuses rather than run unconfined.
//! Policy errors (unsupported capability kinds, escaping scopes, missing
//! `process.exec`, cwd outside granted mounts) are refused even in auto mode.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

mod backend;
mod landlock;
mod namespaces;
mod policy;

pub use crate::sandbox_mode::SandboxMode;
pub use backend::{detect_backend, plan_command, Backend, ExecutionPlan};
pub use landlock::{apply_landlock, landlock_available, LandlockPlan, LandlockRule};
pub use namespaces::{build_bwrap_args, build_unshare_args};
pub use policy::{build_policy, MountSpec, SandboxPolicy};

pub const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
