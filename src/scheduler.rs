use crate::capability::{validate_request, CapabilityRequest, Lease};
use crate::error::{Error, Result};
use crate::sandbox_mode::SandboxMode;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeMap;
use std::fmt;

fn default_max_attempts() -> u32 {
    1
}

/// Optional POSIX resource ceilings applied to the child process before exec.
/// Every field is a positive value; unset means the host default. CPU is in
/// seconds (`RLIMIT_CPU`), memory is address-space bytes (`RLIMIT_AS`), file
/// size is bytes (`RLIMIT_FSIZE`), open files is `RLIMIT_NOFILE`, and
/// processes is `RLIMIT_NPROC`. Limits are always lowered, never raised.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResourceLimits {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_files: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub processes: Option<u64>,
}

impl ResourceLimits {
    pub fn is_empty(&self) -> bool {
        self.cpu_seconds.is_none()
            && self.memory_bytes.is_none()
            && self.file_size_bytes.is_none()
            && self.open_files.is_none()
            && self.processes.is_none()
    }

    pub fn validate(&self) -> Result<()> {
        for (name, value) in [
            ("cpuSeconds", self.cpu_seconds),
            ("memoryBytes", self.memory_bytes),
            ("fileSizeBytes", self.file_size_bytes),
            ("openFiles", self.open_files),
            ("processes", self.processes),
        ] {
            if value == Some(0) {
                return Err(Error::InvalidInput(format!(
                    "limits.{name} must be at least 1"
                )));
            }
        }
        Ok(())
    }

    /// Apply the configured limits to the current process or a forked child.
    /// Intended to run once in `pre_exec`, before exec replaces the image.
    pub fn apply(&self) -> std::io::Result<()> {
        macro_rules! set_limit {
            ($resource:expr, $value:expr) => {
                if let Some(value) = $value {
                    let limit = libc::rlimit {
                        rlim_cur: value as libc::rlim_t,
                        rlim_max: value as libc::rlim_t,
                    };
                    // SAFETY: `limit` is a valid pointer to a libc::rlimit.
                    if unsafe { libc::setrlimit($resource, &limit) } != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
            };
        }
        set_limit!(libc::RLIMIT_CPU, self.cpu_seconds);
        set_limit!(libc::RLIMIT_AS, self.memory_bytes);
        set_limit!(libc::RLIMIT_FSIZE, self.file_size_bytes);
        set_limit!(libc::RLIMIT_NOFILE, self.open_files);
        set_limit!(libc::RLIMIT_NPROC, self.processes);
        Ok(())
    }
}

/// How one declared process environment variable is produced. `value` is
/// public manifest data; `secret` is a logical secret-store item name resolved
/// by the host at execution time. Secret values never enter a job spec.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(untagged)]
pub enum EnvironmentBinding {
    Value { value: String },
    Secret { secret: String },
}

impl<'de> Deserialize<'de> for EnvironmentBinding {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BindingVisitor;

        impl<'de> serde::de::Visitor<'de> for BindingVisitor {
            type Value = EnvironmentBinding;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an object with exactly one of value or secret")
            }

            fn visit_map<A>(self, mut map: A) -> std::result::Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut value: Option<String> = None;
                let mut secret: Option<String> = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "value" => {
                            if value.is_some() {
                                return Err(serde::de::Error::duplicate_field("value"));
                            }
                            value = Some(map.next_value()?);
                        }
                        "secret" => {
                            if secret.is_some() {
                                return Err(serde::de::Error::duplicate_field("secret"));
                            }
                            secret = Some(map.next_value()?);
                        }
                        other if other.starts_with("x-") => {
                            let _: serde::de::IgnoredAny = map.next_value()?;
                        }
                        other => {
                            return Err(serde::de::Error::unknown_field(
                                other,
                                &["value", "secret"],
                            ))
                        }
                    }
                }
                match (value, secret) {
                    (Some(value), None) => Ok(EnvironmentBinding::Value { value }),
                    (None, Some(secret)) => Ok(EnvironmentBinding::Secret { secret }),
                    _ => Err(serde::de::Error::custom(
                        "environment binding must declare exactly one of value or secret",
                    )),
                }
            }
        }

        deserializer.deserialize_map(BindingVisitor)
    }
}

impl EnvironmentBinding {
    pub fn validate(&self) -> Result<()> {
        match self {
            EnvironmentBinding::Value { .. } => Ok(()),
            EnvironmentBinding::Secret { secret } => {
                if !is_valid_secret_name(secret) {
                    return Err(Error::InvalidInput(
                        "secret binding must name a logical secret".into(),
                    ));
                }
                Ok(())
            }
        }
    }

    /// Manifest/key representation that never contains a secret value.
    pub fn public_form(&self) -> Self {
        self.clone()
    }
}

pub fn is_valid_environment_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(ch) if ch.is_ascii_alphabetic() || ch == '_')
        && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

pub fn is_valid_secret_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(ch) if ch.is_ascii_alphabetic())
        && chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
        && name.len() <= 128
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
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub environment: BTreeMap<String, EnvironmentBinding>,
    #[serde(default)]
    pub sandbox: SandboxMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "ResourceLimits::is_empty")]
    pub limits: ResourceLimits,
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
        self.limits.validate()?;
        if let Some(cwd) = &self.cwd {
            validate_relative_path(cwd)?;
        }
        for input in &self.inputs {
            validate_relative_path(input)?;
        }
        for (name, binding) in &self.environment {
            if !is_valid_environment_name(name) {
                return Err(Error::InvalidInput(format!(
                    "invalid environment variable name {name:?}"
                )));
            }
            binding.validate()?;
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
