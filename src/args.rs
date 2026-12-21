//! Shared argument parsing for the CLI and console shell.

use crate::capability::{validate_request, CapabilityRequest};
use crate::error::{Error, Result};
use crate::event::now_ms;
use crate::hash::{is_hash_hex, strip_sha256_prefix};
use crate::sandbox::SandboxMode;
use crate::scheduler::{JobSpec, ResourceLimits};
use std::path::PathBuf;

pub struct Globals {
    pub dir: String,
    pub workspace: Option<PathBuf>,
    pub socket: Option<PathBuf>,
}

/// Parse only leading global flags so arguments after a job command's `--`
/// are never stolen by the client.
pub fn split_global(args: Vec<String>) -> Result<(Globals, Vec<String>)> {
    let mut dir = std::env::var("WEFT_HOME").unwrap_or_else(|_| ".weft".to_string());
    let mut workspace: Option<PathBuf> = None;
    let mut socket: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--dir" {
            i += 1;
            let value = args
                .get(i)
                .ok_or_else(|| Error::InvalidInput("--dir needs a path".into()))?;
            dir = value.clone();
        } else if let Some(value) = arg.strip_prefix("--dir=") {
            if value.is_empty() {
                return Err(Error::InvalidInput("--dir needs a path".into()));
            }
            dir = value.to_string();
        } else if arg == "--workspace" {
            i += 1;
            let value = args
                .get(i)
                .ok_or_else(|| Error::InvalidInput("--workspace needs a path".into()))?;
            workspace = Some(PathBuf::from(value));
        } else if let Some(value) = arg.strip_prefix("--workspace=") {
            if value.is_empty() {
                return Err(Error::InvalidInput("--workspace needs a path".into()));
            }
            workspace = Some(PathBuf::from(value));
        } else if arg == "--socket" {
            i += 1;
            let value = args
                .get(i)
                .ok_or_else(|| Error::InvalidInput("--socket needs a path".into()))?;
            socket = Some(PathBuf::from(value));
        } else if let Some(value) = arg.strip_prefix("--socket=") {
            if value.is_empty() {
                return Err(Error::InvalidInput("--socket needs a path".into()));
            }
            socket = Some(PathBuf::from(value));
        } else {
            break;
        }
        i += 1;
    }
    Ok((
        Globals {
            dir,
            workspace,
            socket,
        },
        args[i..].to_vec(),
    ))
}

/// Read the value following a flag, advancing `i` to the value.
pub fn take_value(args: &[String], i: &mut usize, flag: &str) -> Result<String> {
    *i += 1;
    args.get(*i)
        .cloned()
        .ok_or_else(|| Error::InvalidInput(format!("{flag} needs a value")))
}

/// Alias that reads naturally in option loops.
pub fn flag_value(args: &[String], i: &mut usize, flag: &str) -> Result<String> {
    take_value(args, i, flag)
}

pub fn parse_value<T>(text: &str, flag: &str) -> Result<T>
where
    T: std::str::FromStr,
{
    text.parse::<T>()
        .map_err(|_| Error::InvalidInput(format!("invalid {flag}: {text}")))
}

pub fn normalize_hash(value: &str) -> Result<String> {
    let hash = strip_sha256_prefix(value.trim());
    if !is_hash_hex(hash) {
        return Err(Error::InvalidInput(format!("not a sha256 hash: {value}")));
    }
    Ok(hash.to_string())
}

/// Parse `KIND[:SCOPE][@MAX]` into a capability request.
pub fn parse_require(text: &str) -> Result<CapabilityRequest> {
    let (base, max) = match text.rsplit_once('@') {
        Some((base, max)) => (base, Some(parse_value::<f64>(max, "--require max")?)),
        None => (text, None),
    };
    let (kind, scope) = match base.split_once(':') {
        Some((kind, scope)) => (kind, Some(scope.to_string())),
        None => (base, None),
    };
    let request = CapabilityRequest {
        kind: kind.to_string(),
        scope,
        max,
    };
    validate_request(&request)?;
    Ok(request)
}

/// Parse `--now MS` for commands that accept a deterministic clock.
pub fn now_from_args(args: &[String]) -> Result<u64> {
    let mut now = now_ms();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--now" {
            now = parse_value(&take_value(args, &mut i, "--now")?, "--now")?;
        } else {
            return Err(Error::InvalidInput(format!("unknown option {}", args[i])));
        }
        i += 1;
    }
    Ok(now)
}

fn next_job_id(existing: &[String]) -> String {
    let mut n = 1;
    loop {
        let candidate = format!("job-{n}");
        if !existing.iter().any(|id| id == &candidate) {
            return candidate;
        }
        n += 1;
    }
}

/// Parse `job add` / console `add` arguments: options, `--`, then argv.
pub fn parse_job_add(args: &[String], existing_ids: &[String]) -> Result<JobSpec> {
    let pos = args
        .iter()
        .position(|arg| arg == "--")
        .ok_or_else(|| Error::InvalidInput("job add needs -- <command...>".into()))?;
    let (opts, tail) = args.split_at(pos);
    let command = &tail[1..];
    if command.is_empty() {
        return Err(Error::InvalidInput(
            "job add needs a command after --".into(),
        ));
    }
    let mut id: Option<String> = None;
    let mut priority = 0i32;
    let mut max_attempts = 1u32;
    let mut retry_backoff_ms = 0u64;
    let mut cwd: Option<String> = None;
    let mut not_before_ms: Option<u64> = None;
    let mut requires: Vec<CapabilityRequest> = Vec::new();
    let mut inputs: Vec<String> = Vec::new();
    let mut sandbox = SandboxMode::Auto;
    let mut timeout_ms: Option<u64> = None;
    let mut limits = ResourceLimits::default();
    let mut i = 0;
    while i < opts.len() {
        match opts[i].as_str() {
            "--id" => id = Some(take_value(opts, &mut i, "--id")?),
            "--priority" => {
                priority = parse_value(&take_value(opts, &mut i, "--priority")?, "--priority")?
            }
            "--max-attempts" => {
                max_attempts = parse_value(
                    &take_value(opts, &mut i, "--max-attempts")?,
                    "--max-attempts",
                )?
            }
            "--backoff-ms" => {
                retry_backoff_ms =
                    parse_value(&take_value(opts, &mut i, "--backoff-ms")?, "--backoff-ms")?
            }
            "--cwd" => cwd = Some(take_value(opts, &mut i, "--cwd")?),
            "--not-before" => {
                not_before_ms = Some(parse_value(
                    &take_value(opts, &mut i, "--not-before")?,
                    "--not-before",
                )?)
            }
            "--require" => requires.push(parse_require(&take_value(opts, &mut i, "--require")?)?),
            "--input" => inputs.push(take_value(opts, &mut i, "--input")?),
            "--sandbox" => sandbox = SandboxMode::parse(&take_value(opts, &mut i, "--sandbox")?)?,
            "--timeout-ms" => {
                timeout_ms = Some(parse_value(
                    &take_value(opts, &mut i, "--timeout-ms")?,
                    "--timeout-ms",
                )?)
            }
            "--cpu-seconds" => {
                limits.cpu_seconds = Some(parse_value(
                    &take_value(opts, &mut i, "--cpu-seconds")?,
                    "--cpu-seconds",
                )?)
            }
            "--memory-bytes" => {
                limits.memory_bytes = Some(parse_value(
                    &take_value(opts, &mut i, "--memory-bytes")?,
                    "--memory-bytes",
                )?)
            }
            "--file-size-bytes" => {
                limits.file_size_bytes = Some(parse_value(
                    &take_value(opts, &mut i, "--file-size-bytes")?,
                    "--file-size-bytes",
                )?)
            }
            "--open-files" => {
                limits.open_files = Some(parse_value(
                    &take_value(opts, &mut i, "--open-files")?,
                    "--open-files",
                )?)
            }
            "--processes" => {
                limits.processes = Some(parse_value(
                    &take_value(opts, &mut i, "--processes")?,
                    "--processes",
                )?)
            }
            other => {
                return Err(Error::InvalidInput(format!(
                    "unknown job add option {other}"
                )))
            }
        }
        i += 1;
    }
    let id = match id {
        Some(id) => id,
        None => next_job_id(existing_ids),
    };
    let spec = JobSpec {
        id,
        command: command.to_vec(),
        cwd,
        requires,
        priority,
        max_attempts,
        retry_backoff_ms,
        not_before_ms,
        inputs,
        environment: Default::default(),
        sandbox,
        timeout_ms,
        limits,
    };
    spec.validate()?;
    Ok(spec)
}

/// Split a console line into argv-like tokens with single/double quote and
/// backslash support.
pub fn shell_split(input: &str) -> Result<Vec<String>> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut has_token = false;
    let mut chars = input.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\'' => {
                has_token = true;
                loop {
                    match chars.next() {
                        Some('\'') => break,
                        Some(c) => current.push(c),
                        None => {
                            return Err(Error::InvalidInput("unterminated single quote".into()))
                        }
                    }
                }
            }
            '"' => {
                has_token = true;
                loop {
                    match chars.next() {
                        Some('"') => break,
                        Some('\\') => {
                            if let Some(next) = chars.next() {
                                current.push(next);
                            } else {
                                return Err(Error::InvalidInput(
                                    "trailing backslash in double quote".into(),
                                ));
                            }
                        }
                        Some(c) => current.push(c),
                        None => {
                            return Err(Error::InvalidInput("unterminated double quote".into()))
                        }
                    }
                }
            }
            '\\' => {
                has_token = true;
                if let Some(next) = chars.next() {
                    current.push(next);
                } else {
                    return Err(Error::InvalidInput("trailing backslash".into()));
                }
            }
            c if c.is_whitespace() => {
                if has_token {
                    tokens.push(std::mem::take(&mut current));
                    has_token = false;
                }
            }
            c => {
                has_token = true;
                current.push(c);
            }
        }
    }
    if has_token {
        tokens.push(current);
    }
    Ok(tokens)
}
