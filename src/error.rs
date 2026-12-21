use std::fmt::{Display, Formatter};

/// Everything a kernel operation can fail with.
#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    Json(serde_json::Error),
    CorruptLog {
        line: usize,
        reason: String,
    },
    UnknownHash(String),
    UnknownJob(String),
    UnknownGrant(String),
    UnknownModel(String),
    UnknownTrace(String),
    Duplicate(String),
    InvalidInput(String),
    Crypto(String),
    Sandbox(String),
    Api {
        kind: String,
        message: String,
    },
    InvalidState {
        job: String,
        state: String,
        action: String,
    },
    CapabilityDenied {
        subject: String,
        kind: String,
        scope: Option<String>,
        reason: String,
    },
}

impl Display for Error {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io(e) => write!(f, "io error: {e}"),
            Error::Json(e) => write!(f, "json error: {e}"),
            Error::CorruptLog { line, reason } => {
                write!(f, "corrupt event log at line {line}: {reason}")
            }
            Error::UnknownHash(hash) => write!(f, "unknown content hash: {hash}"),
            Error::UnknownJob(id) => write!(f, "unknown job: {id}"),
            Error::UnknownGrant(id) => write!(f, "unknown grant: {id}"),
            Error::UnknownModel(id) => write!(f, "unknown model: {id}"),
            Error::UnknownTrace(id) => write!(f, "unknown trace: {id}"),
            Error::Duplicate(what) => write!(f, "already exists: {what}"),
            Error::InvalidInput(what) => write!(f, "invalid input: {what}"),
            Error::Crypto(what) => write!(f, "crypto error: {what}"),
            Error::Sandbox(what) => write!(f, "sandbox: {what}"),
            Error::Api { message, .. } => write!(f, "{message}"),
            Error::InvalidState { job, state, action } => {
                write!(f, "job {job} is {state}; cannot {action}")
            }
            Error::CapabilityDenied {
                subject,
                kind,
                scope,
                reason,
            } => {
                let scope = scope.as_deref().unwrap_or("*");
                write!(
                    f,
                    "capability denied for {subject}: {kind}({scope}): {reason}"
                )
            }
        }
    }
}

impl std::error::Error for Error {}

impl Error {
    /// Stable short kind used in protocol error responses.
    pub fn kind(&self) -> &str {
        match self {
            Error::Io(_) => "io",
            Error::Json(_) => "json",
            Error::CorruptLog { .. } => "corrupt_log",
            Error::UnknownHash(_) => "unknown_hash",
            Error::UnknownJob(_) => "unknown_job",
            Error::UnknownGrant(_) => "unknown_grant",
            Error::UnknownModel(_) => "unknown_model",
            Error::UnknownTrace(_) => "unknown_trace",
            Error::Duplicate(_) => "duplicate",
            Error::InvalidInput(_) => "invalid_input",
            Error::Crypto(_) => "crypto",
            Error::Sandbox(_) => "sandbox",
            Error::Api { kind, .. } => kind.as_str(),
            Error::InvalidState { .. } => "invalid_state",
            Error::CapabilityDenied { .. } => "capability_denied",
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(value: std::io::Error) -> Self {
        Error::Io(value)
    }
}

impl From<serde_json::Error> for Error {
    fn from(value: serde_json::Error) -> Self {
        Error::Json(value)
    }
}

pub type Result<T> = std::result::Result<T, Error>;
