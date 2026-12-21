//! Model registry and trace records for Reflex Farm and Foundry.
//!
//! The kernel stores small signed metadata records; large artifacts and full
//! trace bodies live in the CAS. The registry keeps one active pointer per
//! role with a rollback stack, so promotion and Sentinel demotion are explicit
//! signed events rather than mutable files.

use crate::error::{Error, Result};
use crate::hash::{is_hash_hex, strip_sha256_prefix};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const MODEL_ROLES: [&str; 8] = [
    "conductor",
    "scout",
    "librarian",
    "critic",
    "scribe",
    "smith",
    "residual-prior",
    "teacher",
];
pub const TRACE_ROLES: [&str; 10] = [
    "conductor",
    "scout",
    "librarian",
    "critic",
    "scribe",
    "smith",
    "residual-prior",
    "teacher",
    "human",
    "runtime",
];
pub const REGISTER_STATUSES: [&str; 3] = ["candidate", "shadow", "canary"];
pub const STAGE_STATUSES: [&str; 3] = ["candidate", "shadow", "canary"];
pub const DECISION_SOURCES: [&str; 7] = [
    "cache",
    "retrieval",
    "compiled",
    "reflex",
    "model",
    "teacher",
    "human",
];
pub const PRIVACY_LABELS: [&str; 4] = ["public", "local", "private", "confidential"];
pub const PRIVACY_EGRESS: [&str; 3] = ["none", "host", "approved"];

fn default_candidate() -> String {
    "candidate".into()
}

fn valid_identifier(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if value.len() > 160 || !first.is_ascii_alphanumeric() {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '@' | '/' | '-'))
}

pub fn normalize_digest(label: &str, raw: &str) -> Result<String> {
    let hex = strip_sha256_prefix(raw.trim());
    if !is_hash_hex(hex) {
        return Err(Error::InvalidInput(format!(
            "{label} must be a sha256 digest: {raw}"
        )));
    }
    Ok(format!("sha256:{hex}"))
}

/// Registration input for a model card. Digests bind the registry entry to the
/// signed artifact and model-card contracts in Keel.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ModelSpec {
    pub id: String,
    pub name: String,
    pub version: String,
    pub role: String,
    #[serde(default = "default_candidate")]
    pub status: String,
    pub artifact_digest: String,
    pub card_digest: String,
}

impl ModelSpec {
    pub fn validate(&self) -> Result<()> {
        if !valid_identifier(&self.id) {
            return Err(Error::InvalidInput(format!(
                "model id is invalid: {}",
                self.id
            )));
        }
        if !valid_identifier(&self.name) {
            return Err(Error::InvalidInput(format!(
                "model name is invalid: {}",
                self.name
            )));
        }
        if self.version.trim().is_empty()
            || self.version.chars().any(|c| {
                c.is_whitespace() || !(c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-'))
            })
        {
            return Err(Error::InvalidInput(format!(
                "model version is invalid: {}",
                self.version
            )));
        }
        if !MODEL_ROLES.contains(&self.role.as_str()) {
            return Err(Error::InvalidInput(format!(
                "model role must be one of: {}",
                MODEL_ROLES.join(", ")
            )));
        }
        if !REGISTER_STATUSES.contains(&self.status.as_str()) {
            return Err(Error::InvalidInput(format!(
                "register status must be one of: {}",
                REGISTER_STATUSES.join(", ")
            )));
        }
        normalize_digest("artifactDigest", &self.artifact_digest)?;
        normalize_digest("cardDigest", &self.card_digest)?;
        Ok(())
    }

    pub fn normalize(&mut self) -> Result<()> {
        self.validate()?;
        self.artifact_digest = normalize_digest("artifactDigest", &self.artifact_digest)?;
        self.card_digest = normalize_digest("cardDigest", &self.card_digest)?;
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ModelRecord {
    pub id: String,
    pub name: String,
    pub version: String,
    pub role: String,
    pub status: String,
    pub artifact_digest: String,
    pub card_digest: String,
    pub registered_seq: u64,
    pub updated_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TracePrivacy {
    pub label: String,
    pub egress: String,
}

impl TracePrivacy {
    pub fn validate(&self) -> Result<()> {
        if !PRIVACY_LABELS.contains(&self.label.as_str()) {
            return Err(Error::InvalidInput(format!(
                "privacy label must be one of: {}",
                PRIVACY_LABELS.join(", ")
            )));
        }
        if !PRIVACY_EGRESS.contains(&self.egress.as_str()) {
            return Err(Error::InvalidInput(format!(
                "privacy egress must be one of: {}",
                PRIVACY_EGRESS.join(", ")
            )));
        }
        Ok(())
    }
}

/// Signed trace metadata recorded after verification. `digest` optionally
/// points at the full Keel `trace/v1` body stored in the CAS.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TraceRecord {
    pub id: String,
    pub at: String,
    pub role: String,
    pub model: String,
    pub action: String,
    pub label: String,
    pub score: f64,
    pub abstained: bool,
    pub source: String,
    pub latency_ms: f64,
    pub verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted: Option<bool>,
    pub cost_usd: f64,
    pub prompt_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    pub privacy: TracePrivacy,
}

impl TraceRecord {
    pub fn validate(&self) -> Result<()> {
        if !valid_identifier(&self.id) {
            return Err(Error::InvalidInput(format!(
                "trace id is invalid: {}",
                self.id
            )));
        }
        if self.at.len() < 20
            || !self.at.contains('T')
            || !(self.at.ends_with('Z') || self.at.contains('+') || self.at.contains('-'))
        {
            return Err(Error::InvalidInput(format!(
                "trace timestamp must be RFC 3339: {}",
                self.at
            )));
        }
        if !TRACE_ROLES.contains(&self.role.as_str()) {
            return Err(Error::InvalidInput(format!(
                "trace role must be one of: {}",
                TRACE_ROLES.join(", ")
            )));
        }
        if self.model.trim().is_empty()
            || self.action.trim().is_empty()
            || self.label.trim().is_empty()
        {
            return Err(Error::InvalidInput(
                "trace model, action, and label must be non-empty".into(),
            ));
        }
        if !self.score.is_finite() || !(0.0..=1.0).contains(&self.score) {
            return Err(Error::InvalidInput(format!(
                "trace score must be within 0..=1: {}",
                self.score
            )));
        }
        if !DECISION_SOURCES.contains(&self.source.as_str()) {
            return Err(Error::InvalidInput(format!(
                "trace source must be one of: {}",
                DECISION_SOURCES.join(", ")
            )));
        }
        if !self.latency_ms.is_finite() || self.latency_ms < 0.0 {
            return Err(Error::InvalidInput(
                "trace latencyMs must be non-negative".into(),
            ));
        }
        if !self.cost_usd.is_finite() || self.cost_usd < 0.0 {
            return Err(Error::InvalidInput(
                "trace costUsd must be non-negative".into(),
            ));
        }
        normalize_digest("promptDigest", &self.prompt_digest)?;
        if let Some(proof) = &self.proof_digest {
            normalize_digest("proofDigest", proof)?;
        }
        if let Some(digest) = &self.digest {
            normalize_digest("digest", digest)?;
        }
        self.privacy.validate()
    }

    pub fn normalize(&mut self) -> Result<()> {
        self.validate()?;
        self.prompt_digest = normalize_digest("promptDigest", &self.prompt_digest)?;
        if let Some(proof) = &self.proof_digest {
            self.proof_digest = Some(normalize_digest("proofDigest", proof)?);
        }
        if let Some(digest) = &self.digest {
            self.digest = Some(normalize_digest("digest", digest)?);
        }
        Ok(())
    }
}

/// Apply `model.registered` to a registry map during replay.
pub fn apply_registered(
    models: &mut std::collections::BTreeMap<String, ModelRecord>,
    record: ModelRecord,
    seq: u64,
    event_kind: &str,
) -> Result<()> {
    if !valid_identifier(&record.id) || !MODEL_ROLES.contains(&record.role.as_str()) {
        return Err(corrupt(event_kind, "invalid registered model record"));
    }
    if !REGISTER_STATUSES.contains(&record.status.as_str()) {
        return Err(corrupt(event_kind, "registered model has invalid status"));
    }
    let artifact_digest = normalize_digest("artifactDigest", &record.artifact_digest)
        .map_err(|e| corrupt(event_kind, &e.to_string()))?;
    let card_digest = normalize_digest("cardDigest", &record.card_digest)
        .map_err(|e| corrupt(event_kind, &e.to_string()))?;
    if models.contains_key(&record.id) {
        return Err(corrupt(
            event_kind,
            &format!("duplicate model {}", record.id),
        ));
    }
    let record = ModelRecord {
        registered_seq: seq,
        updated_seq: seq,
        reason: None,
        artifact_digest,
        card_digest,
        ..record
    };
    models.insert(record.id.clone(), record);
    Ok(())
}

fn corrupt(kind: &str, reason: &str) -> Error {
    Error::CorruptLog {
        line: 0,
        reason: format!("{kind}: {reason}"),
    }
}

pub fn parse_field<T: serde::de::DeserializeOwned>(payload: &Value, name: &str) -> Result<T> {
    let value = payload
        .get(name)
        .cloned()
        .ok_or_else(|| Error::CorruptLog {
            line: 0,
            reason: format!("missing event field {name}"),
        })?;
    serde_json::from_value(value).map_err(|e| Error::CorruptLog {
        line: 0,
        reason: format!("invalid event field {name}: {e}"),
    })
}
