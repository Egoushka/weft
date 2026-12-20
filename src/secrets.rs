//! Host-side secret resolution for declared environment bindings.
//!
//! Manifests and job specs carry only logical secret names. A secret store
//! reads one item per file from a directory (`WEFT_SECRETS_DIR`, file mode
//! 0600 recommended) or an uppercase environment fallback
//! (`WEFT_SECRET_<NAME>`). Values are returned to the executor only and are
//! never included in event logs, reports, or error messages.

use crate::error::{Error, Result};
use crate::scheduler::{is_valid_secret_name, EnvironmentBinding};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Default)]
pub struct SecretStore {
    dir: Option<PathBuf>,
}

impl SecretStore {
    pub fn new(dir: Option<PathBuf>) -> Self {
        Self { dir }
    }

    pub fn from_env() -> Self {
        Self {
            dir: env::var_os("WEFT_SECRETS_DIR").map(PathBuf::from),
        }
    }

    pub fn dir(&self) -> Option<&Path> {
        self.dir.as_deref()
    }

    /// Resolve one logical secret name. Errors mention only the name.
    pub fn resolve(&self, name: &str) -> Result<String> {
        if !is_valid_secret_name(name) {
            return Err(Error::InvalidInput(
                "secret binding must name a logical secret".into(),
            ));
        }
        if let Some(dir) = &self.dir {
            let path = dir.join(name);
            match fs::read(&path) {
                Ok(bytes) => {
                    let text = String::from_utf8(bytes).map_err(|_| {
                        Error::InvalidInput(format!("secret {name:?} is not valid UTF-8"))
                    })?;
                    return Ok(strip_line_endings(text));
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(Error::InvalidInput(format!(
                        "secret {name:?} cannot be read: {}",
                        error.kind()
                    )));
                }
            }
        }
        let env_name = format!(
            "WEFT_SECRET_{}",
            name.chars()
                .map(|ch| if ch.is_ascii_alphanumeric() {
                    ch.to_ascii_uppercase()
                } else {
                    '_'
                })
                .collect::<String>()
        );
        match env::var(env_name) {
            Ok(value) => Ok(value),
            Err(_) => Err(Error::InvalidInput(format!(
                "secret {name:?} is not available"
            ))),
        }
    }

    /// Resolve every declared binding into the process environment map.
    pub fn resolve_bindings(
        &self,
        bindings: &BTreeMap<String, EnvironmentBinding>,
    ) -> Result<BTreeMap<String, String>> {
        let mut resolved = BTreeMap::new();
        for (name, binding) in bindings {
            if !crate::scheduler::is_valid_environment_name(name) {
                return Err(Error::InvalidInput(format!(
                    "invalid environment variable name {name:?}"
                )));
            }
            let value = match binding {
                EnvironmentBinding::Value { value } => value.clone(),
                EnvironmentBinding::Secret { secret } => self.resolve(secret)?,
            };
            resolved.insert(name.clone(), value);
        }
        Ok(resolved)
    }
}

fn strip_line_endings(mut text: String) -> String {
    if text.ends_with('\n') {
        text.pop();
        if text.ends_with('\r') {
            text.pop();
        }
    }
    text
}
