use crate::capability::{validate_request, CapabilityRequest, Lease};
use crate::error::{Error, Result};
use crate::sandbox::SandboxMode;
use serde::{Deserialize, Serialize};

fn default_max_attempts() -> u32 {
    1
}

/// What a caller asks the scheduler to run. Admission is capability-gated;
/// `sandbox` selects whether the OS-2 executor enforces the same policy via a
/// host adapter (`none`, `auto`, or `required`).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct JobSpec {
    pub id: String,
    pub command: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default)]
    pub requires: Vec<CapabilityRequest>,
    #[serde(default)]
    pub priority: i32,
    #[serde(default = "default_max_attempts")]
    pub max_attempts: u32,
    #[serde(default)]
    pub retry_backoff_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before_ms: Option<u64>,
    #[serde(default)]
    pub inputs: Vec<String>,
    #[serde(default)]
    pub sandbox: SandboxMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

impl JobSpec {
    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(Error::InvalidInput("job id is empty".into()));
        }
        if self.command.is_empty() || self.command[0].trim().is_empty() {
            return Err(Error::InvalidInput("job command is empty".into()));
        }
        if self.max_attempts == 0 {
            return Err(Error::InvalidInput(
                "max_attempts must be at least 1".into(),
            ));
        }
        if self.timeout_ms == Some(0) {
            return Err(Error::InvalidInput("timeout_ms must be at least 1".into()));
        }
        if let Some(cwd) = &self.cwd {
            validate_relative_path(cwd)?;
        }
        for input in &self.inputs {
            validate_relative_path(input)?;
        }
        for req in &self.requires {
            validate_request(req)?;
        }
        Ok(())
    }
}

fn validate_relative_path(path: &str) -> Result<()> {
    if path.is_empty()
        || path.starts_with('/')
        || path.starts_with('\\')
        || path.split(['/', '\\']).any(|part| part == "..")
    {
        return Err(Error::InvalidInput(format!(
            "path must be relative without ..: {path}"
        )));
    }
    Ok(())
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Queued,
    Running,
    Succeeded,
    Failed,
    Cancelled,
}

impl JobState {
    pub fn as_str(&self) -> &'static str {
        match self {
            JobState::Queued => "queued",
            JobState::Running => "running",
            JobState::Succeeded => "succeeded",
            JobState::Failed => "failed",
            JobState::Cancelled => "cancelled",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AttemptRecord {
    pub attempt: u32,
    pub state: String,
    pub exit_code: Option<i32>,
    pub output: Option<String>,
    pub error: Option<String>,
    pub at_ms: u64,
}

#[derive(Serialize, Clone, Debug)]
pub struct Job {
    pub spec: JobSpec,
    pub state: JobState,
    pub attempts_started: u32,
    pub not_before_ms: Option<u64>,
    pub output: Option<String>,
    pub last_error: Option<String>,
    pub enqueued_seq: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub leases: Vec<Lease>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attempts: Vec<AttemptRecord>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct JobOutcome {
    pub success: bool,
    pub exit_code: Option<i32>,
    pub output: Option<String>,
    pub error: Option<String>,
}

#[derive(Serialize, Clone, Debug)]
pub struct StartedJob {
    pub id: String,
    pub attempt: u32,
    pub spec: JobSpec,
}
