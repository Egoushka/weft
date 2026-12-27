//! Which backend the host has, and how a policy runs on it.

use super::landlock::{build_landlock_plan, probe_landlock_abi, LandlockPlan};
use super::namespaces::{build_bwrap_args, build_unshare_args};
use super::policy::{policy_error, SandboxPolicy};
use crate::error::Result;
use crate::sandbox_mode::SandboxMode;
use serde::{Deserialize, Serialize};
use std::env;
use std::path::PathBuf;
use std::process::{Command, Stdio};

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Backend {
    Bubblewrap,
    Unshare,
    Landlock,
}

impl Backend {
    pub fn as_str(self) -> &'static str {
        match self {
            Backend::Bubblewrap => "bubblewrap",
            Backend::Unshare => "unshare",
            Backend::Landlock => "landlock",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutionPlan {
    pub argv: Vec<String>,
    pub backend: Option<Backend>,
    pub enforced: bool,
    pub note: Option<String>,
    pub landlock: Option<LandlockPlan>,
}

impl ExecutionPlan {
    /// Run the argv as it is, saying why nothing is enforced.
    pub(crate) fn unconfined(argv: Vec<String>, note: &str) -> Self {
        Self {
            argv,
            backend: None,
            enforced: false,
            note: Some(note.into()),
            landlock: None,
        }
    }

    pub fn backend_label(&self) -> String {
        self.backend
            .map(|b| b.as_str().to_string())
            .unwrap_or_else(|| "none".to_string())
    }
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    env::var_os("PATH").and_then(|paths| {
        env::split_paths(&paths)
            .map(|dir| dir.join(name))
            .find(|candidate| candidate.is_file())
    })
}

fn probe_unshare() -> bool {
    Command::new("unshare")
        .args(["--user", "--map-root-user", "--", "true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

/// Detect a usable host sandbox backend. Bubblewrap is preferred; `unshare`
/// is selected only when a probe confirms unprivileged user namespaces work;
/// Landlock is the unprivileged fallback when namespaces are unavailable.
pub fn detect_backend() -> Option<Backend> {
    if find_in_path("bwrap").is_some() {
        return Some(Backend::Bubblewrap);
    }
    if find_in_path("unshare").is_some() && probe_unshare() {
        return Some(Backend::Unshare);
    }
    if probe_landlock_abi().is_some() {
        return Some(Backend::Landlock);
    }
    None
}

fn build_backend_plan(backend: Backend, policy: &SandboxPolicy) -> Result<ExecutionPlan> {
    let (argv, landlock, note) = match backend {
        Backend::Bubblewrap => (build_bwrap_args(policy), None, None),
        Backend::Unshare => (build_unshare_args(policy), None, None),
        Backend::Landlock => {
            let plan = build_landlock_plan(policy)?;
            let note = plan.note.clone();
            (policy.command.clone(), Some(plan), note)
        }
    };
    Ok(ExecutionPlan {
        argv,
        backend: Some(backend),
        enforced: true,
        note,
        landlock,
    })
}

/// Choose how to run a policy under a given mode and available backend.
/// `Auto` falls back to a direct command only when no backend exists;
/// `Required` returns an error instead.
pub fn plan_command(policy: &SandboxPolicy, backend: Option<Backend>) -> Result<ExecutionPlan> {
    match policy.mode {
        SandboxMode::None => Ok(ExecutionPlan::unconfined(
            policy.command.clone(),
            "sandbox disabled",
        )),
        SandboxMode::Required => {
            let Some(backend) = backend else {
                return Err(policy_error(
                    "sandbox=required but no bwrap, usable unshare, or landlock backend is available",
                ));
            };
            build_backend_plan(backend, policy)
        }
        SandboxMode::Auto => match backend {
            Some(backend) => build_backend_plan(backend, policy),
            None => Ok(ExecutionPlan::unconfined(
                policy.command.clone(),
                "no sandbox backend available; sandbox=auto fell back to direct execution",
            )),
        },
    }
}
