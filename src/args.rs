//! Shared argument parsing for the CLI and console shell.

use crate::capability::{validate_request, CapabilityRequest};
use crate::error::{Error, Result};
use crate::event::now_ms;
use crate::hash::{is_hash_hex, strip_sha256_prefix};
use crate::sandbox::SandboxMode;
use crate::scheduler::{JobSpec, ResourceLimits};
use serde_json::Value;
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
        if let Some(value) = global_value(&args, &mut i, "--dir")? {
            dir = value;
        } else if let Some(value) = global_value(&args, &mut i, "--workspace")? {
            workspace = Some(PathBuf::from(value));
        } else if let Some(value) = global_value(&args, &mut i, "--socket")? {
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

/// The path given to `flag` at `args[*i]`, as `--flag PATH` or `--flag=PATH`;
/// `None` when the argument is something else.
fn global_value(args: &[String], i: &mut usize, flag: &str) -> Result<Option<String>> {
    let missing = || Error::InvalidInput(format!("{flag} needs a path"));
    match args[*i].strip_prefix(flag) {
        Some("") => {
            *i += 1;
            args.get(*i).cloned().map(Some).ok_or_else(missing)
        }
        Some(rest) => match rest.strip_prefix('=') {
            Some("") => Err(missing()),
            value => Ok(value.map(str::to_string)),
        },
        None => Ok(None),
    }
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

/// [`take_value`] followed by [`parse_value`] for the same flag.
pub(crate) fn take_parsed<T: std::str::FromStr>(
    args: &[String],
    i: &mut usize,
    flag: &str,
) -> Result<T> {
    parse_value(&take_value(args, i, flag)?, flag)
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
            now = take_parsed(args, &mut i, "--now")?;
        } else {
            return Err(Error::InvalidInput(format!("unknown option {}", args[i])));
        }
        i += 1;
    }
    Ok(now)
}

/// The ids in a `job.list` answer.
pub(crate) fn job_ids(jobs: &Value) -> Vec<String> {
    jobs.as_array()
        .into_iter()
        .flatten()
        .filter_map(|job| job.get("spec")?.get("id")?.as_str())
        .map(str::to_string)
        .collect()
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
            "--priority" => priority = take_parsed(opts, &mut i, "--priority")?,
            "--max-attempts" => max_attempts = take_parsed(opts, &mut i, "--max-attempts")?,
            "--backoff-ms" => retry_backoff_ms = take_parsed(opts, &mut i, "--backoff-ms")?,
            "--cwd" => cwd = Some(take_value(opts, &mut i, "--cwd")?),
            "--not-before" => not_before_ms = Some(take_parsed(opts, &mut i, "--not-before")?),
            "--require" => requires.push(parse_require(&take_value(opts, &mut i, "--require")?)?),
            "--input" => inputs.push(take_value(opts, &mut i, "--input")?),
            "--sandbox" => sandbox = SandboxMode::parse(&take_value(opts, &mut i, "--sandbox")?)?,
            "--timeout-ms" => timeout_ms = Some(take_parsed(opts, &mut i, "--timeout-ms")?),
            "--cpu-seconds" => {
                limits.cpu_seconds = Some(take_parsed(opts, &mut i, "--cpu-seconds")?)
            }
            "--memory-bytes" => {
                limits.memory_bytes = Some(take_parsed(opts, &mut i, "--memory-bytes")?)
            }
            "--file-size-bytes" => {
                limits.file_size_bytes = Some(take_parsed(opts, &mut i, "--file-size-bytes")?)
            }
            "--open-files" => limits.open_files = Some(take_parsed(opts, &mut i, "--open-files")?),
            "--processes" => limits.processes = Some(take_parsed(opts, &mut i, "--processes")?),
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
