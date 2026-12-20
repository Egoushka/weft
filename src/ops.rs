//! Kernel operations shared by the CLI, the Unix-socket daemon, and the
//! console shell. Every operation takes JSON params and returns JSON, so a
//! local client and a remote client behave identically.

use crate::capability::CapabilityRequest;
use crate::codec::{b64_decode, b64_encode};
use crate::error::{Error, Result};
use crate::event::now_ms;
use crate::executor::execute_next;
use crate::hash::{is_hash_hex, strip_sha256_prefix};
use crate::kernel::Kernel;
use crate::scheduler::{JobOutcome, JobSpec, JobState};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};

fn required<'a>(params: &'a Value, name: &str) -> Result<&'a Value> {
    params
        .get(name)
        .ok_or_else(|| Error::InvalidInput(format!("missing parameter {name}")))
}

fn param_str(params: &Value, name: &str) -> Result<String> {
    required(params, name)?
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| Error::InvalidInput(format!("parameter {name} must be a string")))
}

fn opt_str(params: &Value, name: &str) -> Result<Option<String>> {
    match params.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(Error::InvalidInput(format!(
            "parameter {name} must be a string"
        ))),
    }
}

fn opt_f64(params: &Value, name: &str) -> Result<Option<f64>> {
    match params.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_f64()
            .map(Some)
            .ok_or_else(|| Error::InvalidInput(format!("parameter {name} must be a number"))),
    }
}

fn opt_u64(params: &Value, name: &str) -> Result<Option<u64>> {
    match params.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .map(Some)
            .ok_or_else(|| Error::InvalidInput(format!("parameter {name} must be a u64"))),
    }
}

fn param<T: DeserializeOwned>(params: &Value, name: &str) -> Result<T> {
    let value = required(params, name)?;
    serde_json::from_value(value.clone())
        .map_err(|e| Error::InvalidInput(format!("parameter {name}: {e}")))
}

fn normalize_hash(raw: &str) -> Result<String> {
    let hash = strip_sha256_prefix(raw.trim());
    if !is_hash_hex(hash) {
        return Err(Error::InvalidInput(format!("not a sha256 hash: {raw}")));
    }
    Ok(hash.to_string())
}

fn status(kernel: &Kernel) -> Value {
    let jobs = kernel.jobs();
    let count = |state: JobState| jobs.iter().filter(|j| j.state == state).count();
    json!({
        "dir": kernel.dir(),
        "workspace": kernel.workspace(),
        "head": kernel.head(),
        "events": kernel.events().len(),
        "identity": kernel.identity_info(),
        "jobs": {
            "queued": count(JobState::Queued),
            "running": count(JobState::Running),
            "succeeded": count(JobState::Succeeded),
            "failed": count(JobState::Failed),
            "cancelled": count(JobState::Cancelled)
        },
        "active_grants": kernel.active_grants().len(),
        "leases": kernel.leases()
    })
}

/// Dispatch one JSON operation against a kernel.
pub fn dispatch(kernel: &mut Kernel, op: &str, params: Value) -> Result<Value> {
    match op {
        "init" => Ok(json!({
            "dir": kernel.dir(),
            "events": kernel.events().len(),
            "head": kernel.head(),
            "identity": kernel.identity_info()
        })),
        "status" => Ok(status(kernel)),
        "identity" => Ok(serde_json::to_value(kernel.identity_info())?),
        "verify" => Ok(json!({
            "ok": true,
            "events": kernel.verify()?,
            "head": kernel.head()
        })),
        "log" => Ok(serde_json::to_value(kernel.events())?),
        "cas.put" => {
            let data = param_str(&params, "data")?;
            let bytes = b64_decode(&data)?;
            let hash = kernel.cas().put(&bytes)?;
            Ok(json!(format!("sha256:{hash}")))
        }
        "cas.get" => {
            let raw = param_str(&params, "hash")?;
            let hash = normalize_hash(&raw)?;
            let bytes = kernel.cas().get(&hash)?;
            Ok(json!({
                "hash": format!("sha256:{hash}"),
                "data": b64_encode(&bytes)
            }))
        }
        "cas.has" => {
            let raw = param_str(&params, "hash")?;
            let hash = normalize_hash(&raw)?;
            Ok(json!(kernel.cas().has(&hash)))
        }
        "cap.grant" => {
            let kind = param_str(&params, "kind")?;
            let scope = opt_str(&params, "scope")?;
            let max = opt_f64(&params, "max")?;
            Ok(serde_json::to_value(kernel.grant(&kind, scope, max)?)?)
        }
        "cap.list" => Ok(serde_json::to_value(kernel.grants())?),
        "cap.revoke" => {
            let id = param_str(&params, "id")?;
            Ok(serde_json::to_value(kernel.revoke_grant(&id)?)?)
        }
        "cap.consume" => {
            let id = param_str(&params, "id")?;
            let amount = opt_f64(&params, "amount")?
                .ok_or_else(|| Error::InvalidInput("missing parameter amount".into()))?;
            Ok(serde_json::to_value(kernel.consume(&id, amount)?)?)
        }
        "cap.leases" => Ok(serde_json::to_value(kernel.leases())?),
        "job.add" => {
            let spec: JobSpec = param(&params, "job")?;
            Ok(serde_json::to_value(kernel.enqueue(spec)?)?)
        }
        "job.list" => Ok(serde_json::to_value(kernel.jobs())?),
        "job.show" => {
            let id = param_str(&params, "id")?;
            let job = kernel
                .job(&id)
                .cloned()
                .ok_or_else(|| Error::UnknownJob(id.clone()))?;
            let missing = kernel.missing_requirements(&job.spec.requires);
            Ok(json!({ "job": job, "missing_requirements": missing }))
        }
        "job.start" => {
            let now = opt_u64(&params, "now")?.unwrap_or_else(now_ms);
            Ok(serde_json::to_value(kernel.start_next(now)?)?)
        }
        "job.finish" => {
            let id = param_str(&params, "id")?;
            let success = required(&params, "success")?
                .as_bool()
                .ok_or_else(|| Error::InvalidInput("parameter success must be a bool".into()))?;
            let exit_code = match params.get("exit_code") {
                None | Some(Value::Null) => None,
                Some(value) => Some(value.as_i64().ok_or_else(|| {
                    Error::InvalidInput("parameter exit_code must be an integer".into())
                })? as i32),
            };
            let outcome = JobOutcome {
                success,
                exit_code,
                output: opt_str(&params, "output")?,
                error: opt_str(&params, "error")?,
            };
            let now = opt_u64(&params, "now")?.unwrap_or_else(now_ms);
            Ok(serde_json::to_value(kernel.finish(&id, outcome, now)?)?)
        }
        "job.cancel" => {
            let id = param_str(&params, "id")?;
            let reason = opt_str(&params, "reason")?;
            let now = opt_u64(&params, "now")?.unwrap_or_else(now_ms);
            Ok(serde_json::to_value(kernel.cancel(&id, reason, now)?)?)
        }
        "run.next" => {
            let now = opt_u64(&params, "now")?.unwrap_or_else(now_ms);
            Ok(serde_json::to_value(execute_next(kernel, now)?)?)
        }
        other => Err(Error::InvalidInput(format!("unknown operation {other}"))),
    }
}

/// Convenience for tests and callers that only need to validate requests.
pub fn validate_requests(requests: &[CapabilityRequest]) -> Result<()> {
    for request in requests {
        crate::capability::validate_request(request)?;
    }
    Ok(())
}
