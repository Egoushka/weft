//! Capability requests to filesystem, network and exec policy.

use crate::capability::{is_budget_kind, CapabilityRequest};
use crate::error::{Error, Result};
use crate::sandbox_mode::SandboxMode;
use crate::scheduler::JobSpec;
use std::fs;
use std::path::{Component, Path, PathBuf};

pub(super) const RUNTIME_PATHS: &[&str] = &["/usr", "/bin", "/sbin", "/lib", "/lib64"];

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

pub(super) fn policy_error(message: impl Into<String>) -> Error {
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
