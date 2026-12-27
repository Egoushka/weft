//! How strictly a job must be confined. It sits below both the job spec and
//! the sandbox adapter, so neither has to import the other for it.

use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};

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
