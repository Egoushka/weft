use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};

/// A capability a tool, action, or job requests. Grants never widen requests;
/// they are intersected with policy by the kernel/host.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct CapabilityRequest {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<f64>,
}

/// A live grant stored in the event-sourced state. `remaining` is decremented
/// by budget consumption; a grant is never silently widened.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Grant {
    pub id: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining: Option<f64>,
    #[serde(default)]
    pub revoked: bool,
}

pub fn is_budget_kind(kind: &str) -> bool {
    matches!(kind, "spend.usd" | "time.seconds" | "spend.charge")
}

pub fn validate_request(req: &CapabilityRequest) -> Result<()> {
    if req.kind.trim().is_empty() {
        return Err(Error::InvalidInput("capability kind is empty".into()));
    }
    if let Some(max) = req.max {
        if !max.is_finite() || max <= 0.0 {
            return Err(Error::InvalidInput(format!(
                "capability max must be positive: {max}"
            )));
        }
    }
    if let Some(scope) = &req.scope {
        if scope.trim().is_empty() {
            return Err(Error::InvalidInput("capability scope is empty".into()));
        }
    }
    Ok(())
}

pub fn validate_grant(kind: &str, scope: Option<&str>, max: Option<f64>) -> Result<()> {
    if kind.trim().is_empty() {
        return Err(Error::InvalidInput("capability kind is empty".into()));
    }
    if let Some(max) = max {
        if !max.is_finite() || max <= 0.0 {
            return Err(Error::InvalidInput(format!(
                "capability max must be positive: {max}"
            )));
        }
    }
    if is_budget_kind(kind) && max.is_none() {
        return Err(Error::InvalidInput(format!(
            "budget capability {kind} requires max"
        )));
    }
    if let Some(scope) = scope {
        if scope.trim().is_empty() {
            return Err(Error::InvalidInput("capability scope is empty".into()));
        }
    }
    Ok(())
}

/// Scope containment by path/authority prefix. A grant of `$workspace/read`
/// covers `$workspace/read/src` but not `$workspace/reader`.
pub fn scope_covers(grant: Option<&str>, requested: Option<&str>) -> bool {
    let Some(requested) = requested else {
        return true;
    };
    let Some(grant) = grant else {
        return true; // scope omitted on a grant means unrestricted for that kind
    };
    if grant == "*" || grant == requested {
        return true;
    }
    let base = grant.trim_end_matches('/');
    match requested.strip_prefix(base) {
        Some(rest) => rest.starts_with('/') || rest.starts_with(':'),
        None => false,
    }
}

/// Does an active grant cover one request, including remaining budget?
pub fn grant_covers(req: &CapabilityRequest, grant: &Grant) -> bool {
    if grant.revoked || grant.kind != req.kind {
        return false;
    }
    if !scope_covers(grant.scope.as_deref(), req.scope.as_deref()) {
        return false;
    }
    match (req.max, grant.remaining) {
        (Some(need), Some(remaining)) => remaining + 1e-9 >= need,
        (Some(_), None) => false,
        (None, Some(remaining)) => remaining > 0.0,
        (None, None) => true,
    }
}

pub fn describe(req: &CapabilityRequest) -> String {
    match (req.scope.as_deref(), req.max) {
        (Some(scope), Some(max)) => format!("{}({scope}, max {max})", req.kind),
        (Some(scope), None) => format!("{}({scope})", req.kind),
        (None, Some(max)) => format!("{}(max {max})", req.kind),
        (None, None) => req.kind.clone(),
    }
}
