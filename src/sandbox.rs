//! Host sandbox adapter for executing job argv under capability policy.
//!
//! Linux bubblewrap (`bwrap`) is the preferred backend. A util-linux `unshare`
//! fallback builds a minimal chroot inside a user/mount/pid/net namespace.
//! `SandboxMode::Auto` may fall back to direct execution when no backend is
//! available; `SandboxMode::Required` refuses rather than run unconfined.
//! Policy errors (unsupported capability kinds, escaping scopes, missing
//! `process.exec`, cwd outside granted mounts) are refused even in auto mode.

use crate::capability::{is_budget_kind, CapabilityRequest};
use crate::error::{Error, Result};
use crate::scheduler::JobSpec;
use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum SandboxMode {
    None,
    #[default]
    Auto,
    Required,
}

impl SandboxMode {
    pub fn as_str(self) -> &'static str {
        match self {
            SandboxMode::None => "none",
            SandboxMode::Auto => "auto",
            SandboxMode::Required => "required",
        }
    }

    pub fn parse(text: &str) -> Result<Self> {
        match text {
            "none" => Ok(SandboxMode::None),
            "auto" => Ok(SandboxMode::Auto),
            "required" => Ok(SandboxMode::Required),
            other => Err(Error::InvalidInput(format!(
                "unknown sandbox mode {other}; choose none|auto|required"
            ))),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Backend {
    Bubblewrap,
    Unshare,
}

impl Backend {
    pub fn as_str(self) -> &'static str {
        match self {
            Backend::Bubblewrap => "bubblewrap",
            Backend::Unshare => "unshare",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountSpec {
    pub source: PathBuf,
    pub dest: PathBuf,
    pub read_only: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxPolicy {
    pub mode: SandboxMode,
    pub workspace: PathBuf,
    pub cwd: PathBuf,
    pub mounts: Vec<MountSpec>,
    pub network: bool,
    pub command: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutionPlan {
    pub argv: Vec<String>,
    pub backend: Option<Backend>,
    pub enforced: bool,
    pub note: Option<String>,
}

impl ExecutionPlan {
    pub fn backend_label(&self) -> String {
        self.backend
            .map(|b| b.as_str().to_string())
            .unwrap_or_else(|| "none".to_string())
    }
}

const RUNTIME_PATHS: &[&str] = &["/usr", "/bin", "/sbin", "/lib", "/lib64"];
const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

fn policy_error(message: impl Into<String>) -> Error {
    Error::Sandbox(message.into())
}

fn validate_relative_components(relative: &str) -> Result<()> {
    if relative.starts_with('/') || relative.starts_with('\\') {
        return Err(policy_error(format!(
            "scope path must be relative to $workspace: {relative}"
        )));
    }
    for component in Path::new(relative).components() {
        match component {
            Component::CurDir => {}
            Component::Normal(_) => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(policy_error(format!(
                    "scope path may not escape $workspace: {relative}"
                )))
            }
        }
    }
    Ok(())
}

fn resolve_workspace_scope(workspace: &Path, scope: &str, kind: &str) -> Result<PathBuf> {
    if scope == "*" {
        return Err(policy_error(format!(
            "{kind} wildcard scope is not confined by the sandbox; grant $workspace or use sandbox=none"
        )));
    }
    let relative = if scope == "$workspace" {
        ""
    } else if let Some(rest) = scope.strip_prefix("$workspace/") {
        rest
    } else {
        return Err(policy_error(format!(
            "unsupported {kind} scope {scope}; use $workspace or $workspace/<path>"
        )));
    };
    validate_relative_components(relative)?;
    let joined = if relative.is_empty() {
        workspace.to_path_buf()
    } else {
        workspace.join(relative)
    };
    let canonical = fs::canonicalize(&joined)
        .map_err(|e| policy_error(format!("{kind} scope {scope} is not accessible: {e}")))?;
    if !canonical.starts_with(workspace) {
        return Err(policy_error(format!(
            "{kind} scope {scope} resolves outside $workspace"
        )));
    }
    if canonical.to_str().is_none() {
        return Err(policy_error(format!(
            "{kind} scope {scope} is not valid UTF-8"
        )));
    }
    Ok(canonical)
}

fn fs_mount_for(workspace: &Path, req: &CapabilityRequest) -> Result<MountSpec> {
    let scope = req.scope.as_deref().ok_or_else(|| {
        policy_error(format!(
            "{} requires a $workspace scope under sandbox",
            req.kind
        ))
    })?;
    let path = resolve_workspace_scope(workspace, scope, &req.kind)?;
    Ok(MountSpec {
        dest: path.clone(),
        source: path,
        read_only: req.kind != "fs.write",
    })
}

fn validate_command(
    workspace: &Path,
    cwd: &Path,
    command: &[String],
    exec_scopes: &[PathBuf],
) -> Result<()> {
    let program = command
        .first()
        .ok_or_else(|| policy_error("job has an empty command"))?;
    if !program.contains('/') {
        return Ok(());
    }
    let candidate = if program.starts_with('/') {
        PathBuf::from(program)
    } else {
        cwd.join(program)
    };
    let canonical = fs::canonicalize(&candidate)
        .map_err(|e| policy_error(format!("executable {program} is not accessible: {e}")))?;
    if canonical.starts_with(workspace) {
        let allowed = exec_scopes.iter().any(|scope| canonical.starts_with(scope));
        if !allowed {
            return Err(policy_error(format!(
                "executable {program} is outside the process.exec scope"
            )));
        }
        return Ok(());
    }
    if RUNTIME_PATHS.iter().any(|root| canonical.starts_with(root)) {
        return Ok(());
    }
    Err(policy_error(format!(
        "executable {program} is outside $workspace and runtime paths"
    )))
}

fn merge_mounts(mut mounts: Vec<MountSpec>) -> Vec<MountSpec> {
    mounts.sort_by(|a, b| {
        let depth_a = a.dest.components().count();
        let depth_b = b.dest.components().count();
        depth_a
            .cmp(&depth_b)
            .then_with(|| b.read_only.cmp(&a.read_only))
            .then_with(|| a.dest.cmp(&b.dest))
    });
    let mut merged: Vec<MountSpec> = Vec::new();
    for mount in mounts {
        if let Some(existing) = merged.iter_mut().find(|item| item.dest == mount.dest) {
            if !mount.read_only {
                existing.read_only = false;
                existing.source = mount.source;
            }
        } else {
            merged.push(mount);
        }
    }
    merged
}

/// Translate a job's capability requests into filesystem, network, and exec
/// policy. Paths are canonicalized so symlinks cannot escape `$workspace`.
pub fn build_policy(workspace: &Path, spec: &JobSpec) -> Result<SandboxPolicy> {
    let workspace = fs::canonicalize(workspace)
        .map_err(|e| policy_error(format!("workspace {}: {e}", workspace.display())))?;
    if workspace.to_str().is_none() {
        return Err(policy_error("workspace path is not valid UTF-8"));
    }
    let cwd_relative = spec.cwd.as_deref().unwrap_or("");
    let cwd_candidate = if cwd_relative.is_empty() {
        workspace.clone()
    } else {
        workspace.join(cwd_relative)
    };
    let cwd = fs::canonicalize(&cwd_candidate)
        .map_err(|e| policy_error(format!("cwd {cwd_relative} is not accessible: {e}")))?;
    if !cwd.starts_with(&workspace) {
        return Err(policy_error("cwd resolves outside $workspace"));
    }
    let mut mounts = Vec::new();
    let mut exec_scopes: Vec<PathBuf> = Vec::new();
    let mut allow_exec = false;
    let mut network = false;
    for req in &spec.requires {
        match req.kind.as_str() {
            "fs.read" | "fs.list" | "fs.write" => {
                mounts.push(fs_mount_for(&workspace, req)?);
            }
            "process.exec" => {
                allow_exec = true;
                match req.scope.as_deref() {
                    None | Some("*") | Some("$workspace") => {
                        exec_scopes.push(workspace.clone());
                    }
                    Some(scope) => {
                        let path = resolve_workspace_scope(&workspace, scope, "process.exec")?;
                        exec_scopes.push(path);
                    }
                }
            }
            "net.connect" | "net.listen" => match req.scope.as_deref() {
                None | Some("*") => network = true,
                Some(scope) => {
                    return Err(policy_error(format!(
                        "{} scope {scope} cannot be enforced by the namespace backend; grant '*' or use a filtering adapter",
                        req.kind
                    )))
                }
            },
            kind if is_budget_kind(kind) => {}
            other => {
                return Err(policy_error(format!(
                    "capability kind {other} has no OS sandbox mapping"
                )))
            }
        }
    }
    if !allow_exec {
        return Err(policy_error(
            "sandboxed execution requires a process.exec capability",
        ));
    }
    validate_command(&workspace, &cwd, &spec.command, &exec_scopes)?;
    let mounts = merge_mounts(mounts);
    let cwd_covered = mounts.iter().any(|mount| cwd.starts_with(&mount.dest));
    if !cwd_covered {
        return Err(policy_error(format!(
            "cwd {} is not covered by an fs.read/fs.list/fs.write capability",
            cwd.display()
        )));
    }
    Ok(SandboxPolicy {
        mode: spec.sandbox,
        workspace,
        cwd,
        mounts,
        network,
        command: spec.command.clone(),
    })
}

/// Full argv for bubblewrap with an empty root populated only by runtime
/// mounts and granted workspace paths. Destination paths mirror host paths so
/// job argv and cwd remain unchanged inside the sandbox.
pub fn build_bwrap_args(policy: &SandboxPolicy) -> Vec<String> {
    let mut argv = vec![
        "bwrap".to_string(),
        "--die-with-parent".into(),
        "--new-session".into(),
        "--unshare-all".into(),
        "--cap-drop".into(),
        "ALL".into(),
        "--clearenv".into(),
        "--setenv".into(),
        "PATH".into(),
        DEFAULT_PATH.into(),
    ];
    if policy.network {
        argv.push("--share-net".into());
    }
    argv.extend([
        "--proc".into(),
        "/proc".into(),
        "--dev".into(),
        "/dev".into(),
        "--tmpfs".into(),
        "/tmp".into(),
    ]);
    for runtime in RUNTIME_PATHS {
        if Path::new(runtime).exists() {
            argv.push("--ro-bind".into());
            argv.push((*runtime).into());
            argv.push((*runtime).into());
        }
    }
    for mount in &policy.mounts {
        argv.push(if mount.read_only {
            "--ro-bind".into()
        } else {
            "--bind".into()
        });
        argv.push(mount.source.to_string_lossy().into_owned());
        argv.push(mount.dest.to_string_lossy().into_owned());
    }
    argv.push("--chdir".into());
    argv.push(policy.cwd.to_string_lossy().into_owned());
    argv.push("--".into());
    argv.extend(policy.command.iter().cloned());
    argv
}

fn shell_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// Full argv for the util-linux `unshare` fallback. The child runs a short
/// POSIX shell prologue that builds a temporary chroot from read-only runtime
/// binds, granted workspace binds, `/proc`, `/dev`, and a tmpfs `/tmp`, then
/// executes the job argv inside it.
pub fn build_unshare_args(policy: &SandboxPolicy) -> Vec<String> {
    let mut script = String::from(
        "set -eu\n\
         root=$(mktemp -d \"${TMPDIR:-/tmp}/weft-sbx.XXXXXX\")\n\
         mounted=\"\"\n\
         cleanup() {\n\
           printf '%s' \"$mounted\" | while IFS= read -r d; do\n\
             [ -z \"$d\" ] || umount -l \"$root$d\" 2>/dev/null || true\n\
           done\n\
           rm -rf \"$root\"\n\
         }\n\
         trap cleanup EXIT\n\
         bind_mount() {\n\
           mode=\"$1\"; src=\"$2\"; dest=\"$3\"\n\
           mkdir -p \"$root$dest\"\n\
           mount --bind \"$src\" \"$root$dest\"\n\
           if [ \"$mode\" = ro ]; then\n\
             mount -o remount,bind,ro \"$root$dest\" 2>/dev/null || true\n\
           fi\n\
           mounted=\"$dest\n$mounted\"\n\
         }\n",
    );
    for runtime in RUNTIME_PATHS {
        if Path::new(runtime).exists() {
            script.push_str(&format!(
                "bind_mount ro {} {}\n",
                shell_quote(runtime),
                shell_quote(runtime)
            ));
        }
    }
    script.push_str(
        "mkdir -p \"$root/proc\" \"$root/dev\" \"$root/tmp\"\n\
         mount -t proc proc \"$root/proc\" 2>/dev/null || true\n\
         mounted=\"/proc\n$mounted\"\n\
         bind_mount rw /dev /dev 2>/dev/null || true\n\
         mount -t tmpfs tmpfs \"$root/tmp\" 2>/dev/null || true\n\
         mounted=\"/tmp\n$mounted\"\n",
    );
    for mount in &policy.mounts {
        let mode = if mount.read_only { "ro" } else { "rw" };
        script.push_str(&format!(
            "bind_mount {} {} {}\n",
            mode,
            shell_quote(&mount.source.to_string_lossy()),
            shell_quote(&mount.dest.to_string_lossy())
        ));
    }
    script.push_str(
        "cwd=\"$1\"\n\
         shift\n\
         chroot \"$root\" /bin/sh -c 'cd \"$1\" || exit 125; shift; exec \"$@\"' weft-cmd \"$cwd\" \"$@\"\n",
    );
    let mut argv = vec![
        "unshare".to_string(),
        "--user".into(),
        "--map-root-user".into(),
        "--mount".into(),
        "--pid".into(),
        "--fork".into(),
        "--kill-child".into(),
        "--propagation".into(),
        "private".into(),
    ];
    if !policy.network {
        argv.push("--net".into());
    }
    argv.extend([
        "/bin/sh".into(),
        "-c".into(),
        script,
        "weft-sbx".into(),
        policy.cwd.to_string_lossy().into_owned(),
    ]);
    argv.extend(policy.command.iter().cloned());
    argv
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
/// is only selected when a probe confirms unprivileged user namespaces work.
pub fn detect_backend() -> Option<Backend> {
    if find_in_path("bwrap").is_some() {
        return Some(Backend::Bubblewrap);
    }
    if find_in_path("unshare").is_some() && probe_unshare() {
        return Some(Backend::Unshare);
    }
    None
}

fn build_backend_plan(backend: Backend, policy: &SandboxPolicy) -> ExecutionPlan {
    let argv = match backend {
        Backend::Bubblewrap => build_bwrap_args(policy),
        Backend::Unshare => build_unshare_args(policy),
    };
    ExecutionPlan {
        argv,
        backend: Some(backend),
        enforced: true,
        note: None,
    }
}

/// Choose how to run a policy under a given mode and available backend.
/// `Auto` falls back to a direct command only when no backend exists;
/// `Required` returns an error instead.
pub fn plan_command(policy: &SandboxPolicy, backend: Option<Backend>) -> Result<ExecutionPlan> {
    match policy.mode {
        SandboxMode::None => Ok(ExecutionPlan {
            argv: policy.command.clone(),
            backend: None,
            enforced: false,
            note: Some("sandbox disabled".into()),
        }),
        SandboxMode::Required => {
            let Some(backend) = backend else {
                return Err(policy_error(
                    "sandbox=required but no bwrap or usable unshare backend is available",
                ));
            };
            Ok(build_backend_plan(backend, policy))
        }
        SandboxMode::Auto => match backend {
            Some(backend) => Ok(build_backend_plan(backend, policy)),
            None => Ok(ExecutionPlan {
                argv: policy.command.clone(),
                backend: None,
                enforced: false,
                note: Some(
                    "no sandbox backend available; sandbox=auto fell back to direct execution"
                        .into(),
                ),
            }),
        },
    }
}
