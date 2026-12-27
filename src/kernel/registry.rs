//! The signed model registry and the trace records that judge its models.

use super::replay::{corrupt, parse_field, parse_opt_field};
use super::Kernel;
use crate::error::{Error, Result};
use crate::event::Event;
use crate::models::{
    apply_registered, normalize_digest, ModelRecord, ModelSpec, TraceRecord, REGISTER_STATUSES,
    STAGE_STATUSES,
};
use serde_json::json;
use std::collections::BTreeMap;

impl Kernel {
    /// Register a candidate model card in the signed registry.
    pub fn register_model(&mut self, mut spec: ModelSpec) -> Result<ModelRecord> {
        spec.normalize()?;
        if self.state.models.contains_key(&spec.id) {
            return Err(Error::Duplicate(format!("model {}", spec.id)));
        }
        let id = spec.id.clone();
        let record = ModelRecord {
            id: spec.id,
            name: spec.name,
            version: spec.version,
            role: spec.role,
            status: spec.status,
            artifact_digest: spec.artifact_digest,
            card_digest: spec.card_digest,
            registered_seq: 0,
            updated_seq: 0,
            reason: None,
        };
        self.commit("model.registered", json!({ "model": record }), None)?;
        Ok(self.model(&id).cloned().expect("registered model exists"))
    }

    /// Move a registered model between candidate, shadow, and canary stages.
    pub fn stage_model(&mut self, id: &str, status: &str) -> Result<ModelRecord> {
        if !STAGE_STATUSES.contains(&status) {
            return Err(Error::InvalidInput(format!(
                "stage status must be one of: {}",
                STAGE_STATUSES.join(", ")
            )));
        }
        let current = self.known_model(id)?;
        if !REGISTER_STATUSES.contains(&current.status.as_str()) {
            return Err(Error::InvalidInput(format!(
                "model {id} is {}; only registered stages can be staged",
                current.status
            )));
        }
        if current.status == status {
            return Ok(current);
        }
        self.commit("model.staged", json!({ "id": id, "status": status }), None)?;
        Ok(self.model(id).cloned().expect("staged model exists"))
    }

    /// Promote a staged model to the single active pointer for its role.
    pub fn promote_model(&mut self, id: &str, reason: Option<String>) -> Result<ModelRecord> {
        let current = self.known_model(id)?;
        if !REGISTER_STATUSES.contains(&current.status.as_str()) {
            return Err(Error::InvalidInput(format!(
                "model {id} is {}; only candidate, shadow, or canary models can be promoted",
                current.status
            )));
        }
        let previous = self.state.pointers.get(&current.role).cloned();
        if previous.as_deref() == Some(id) {
            return Err(Error::InvalidInput(format!(
                "model {id} is already active for role {}",
                current.role
            )));
        }
        self.commit(
            "model.promoted",
            json!({
                "id": id,
                "role": current.role,
                "previous": previous,
                "reason": reason
            }),
            None,
        )?;
        Ok(self.model(id).cloned().expect("promoted model exists"))
    }

    /// Roll the active pointer for a role back to the previous active model.
    pub fn rollback_model(&mut self, role: &str, reason: Option<String>) -> Result<ModelRecord> {
        let from = self
            .state
            .pointers
            .get(role)
            .cloned()
            .ok_or_else(|| Error::InvalidInput(format!("role {role} has no active model")))?;
        let to = self
            .state
            .history
            .get(role)
            .and_then(|stack| stack.last())
            .cloned()
            .ok_or_else(|| Error::InvalidInput(format!("role {role} has no rollback target")))?;
        let target = self.known_model(&to)?;
        if target.status == "failed" {
            return Err(Error::InvalidInput(format!(
                "rollback target {to} is failed"
            )));
        }
        self.commit(
            "model.rolled_back",
            json!({
                "role": role,
                "from": from,
                "to": to,
                "reason": reason
            }),
            None,
        )?;
        Ok(self.model(&to).cloned().expect("rollback target exists"))
    }

    /// Sentinel demotion: mark a model failed and remove its active pointer.
    pub fn demote_model(&mut self, id: &str, reason: Option<String>) -> Result<ModelRecord> {
        let current = self.known_model(id)?;
        if current.status == "failed" {
            return Err(Error::InvalidInput(format!("model {id} is already failed")));
        }
        self.commit("model.demoted", json!({ "id": id, "reason": reason }), None)?;
        Ok(self.model(id).cloned().expect("demoted model exists"))
    }

    pub fn model(&self, id: &str) -> Option<&ModelRecord> {
        self.state.models.get(id)
    }

    pub fn models(&self) -> Vec<ModelRecord> {
        self.state.models.values().cloned().collect()
    }

    pub fn pointers(&self) -> BTreeMap<String, String> {
        self.state.pointers.clone()
    }

    pub fn model_history(&self, role: &str) -> Vec<String> {
        self.state.history.get(role).cloned().unwrap_or_default()
    }

    /// Record signed trace metadata for Foundry and Sentinel.
    pub fn record_trace(&mut self, mut trace: TraceRecord) -> Result<TraceRecord> {
        trace.normalize()?;
        if self.state.traces.contains_key(&trace.id) {
            return Err(Error::Duplicate(format!("trace {}", trace.id)));
        }
        let id = trace.id.clone();
        self.commit("trace.recorded", json!({ "trace": trace }), None)?;
        Ok(self.trace(&id).cloned().expect("recorded trace exists"))
    }

    pub fn trace(&self, id: &str) -> Option<&TraceRecord> {
        self.state.traces.get(id)
    }

    pub fn traces(&self) -> Vec<TraceRecord> {
        self.state.traces.values().cloned().collect()
    }

    fn known_model(&self, id: &str) -> Result<ModelRecord> {
        self.model(id)
            .cloned()
            .ok_or_else(|| Error::UnknownModel(id.to_string()))
    }

    pub(super) fn on_registered(&mut self, event: &Event) -> Result<()> {
        let record: ModelRecord = parse_field(event, "model")?;
        apply_registered(&mut self.state.models, record, event.seq, &event.kind)?;
        Ok(())
    }

    pub(super) fn on_staged(&mut self, event: &Event) -> Result<()> {
        let id: String = parse_field(event, "id")?;
        let status: String = parse_field(event, "status")?;
        if !STAGE_STATUSES.contains(&status.as_str()) {
            return Err(corrupt(event, format!("invalid staged status {status}")));
        }
        let model = self
            .state
            .models
            .get_mut(&id)
            .ok_or_else(|| corrupt(event, format!("stage unknown model {id}")))?;
        if !REGISTER_STATUSES.contains(&model.status.as_str()) {
            return Err(corrupt(
                event,
                format!("model {id} is {}; cannot stage", model.status),
            ));
        }
        model.status = status;
        model.updated_seq = event.seq;
        model.reason = None;
        Ok(())
    }

    pub(super) fn on_promoted(&mut self, event: &Event) -> Result<()> {
        let id: String = parse_field(event, "id")?;
        let role: String = parse_field(event, "role")?;
        let previous: Option<String> = parse_opt_field(event, "previous")?;
        let reason: Option<String> = parse_opt_field(event, "reason")?;
        {
            let target = self
                .state
                .models
                .get(&id)
                .ok_or_else(|| corrupt(event, format!("promote unknown model {id}")))?;
            if target.role != role {
                return Err(corrupt(
                    event,
                    format!("model {id} has role {}, not {role}", target.role),
                ));
            }
            if !REGISTER_STATUSES.contains(&target.status.as_str()) {
                return Err(corrupt(
                    event,
                    format!("model {id} is {}; cannot promote", target.status),
                ));
            }
        }
        let current = self.state.pointers.get(&role).cloned();
        if current != previous {
            return Err(corrupt(
                event,
                format!("promote previous pointer mismatch for role {role}"),
            ));
        }
        if let Some(prev_id) = &previous {
            if prev_id == &id {
                return Err(corrupt(event, format!("model {id} is already active")));
            }
            let prev = self.state.models.get_mut(prev_id).ok_or_else(|| {
                corrupt(event, format!("promote previous unknown model {prev_id}"))
            })?;
            if prev.role != role {
                return Err(corrupt(
                    event,
                    format!(
                        "previous model {prev_id} has role {}, not {role}",
                        prev.role
                    ),
                ));
            }
            prev.status = "retired".into();
            prev.updated_seq = event.seq;
            prev.reason = Some(format!("superseded by {id}"));
            self.state
                .history
                .entry(role.clone())
                .or_default()
                .push(prev_id.clone());
        }
        let target = self.state.models.get_mut(&id).expect("target checked");
        target.status = "active".into();
        target.updated_seq = event.seq;
        target.reason = reason;
        self.state.pointers.insert(role, id);
        Ok(())
    }

    pub(super) fn on_rolled_back(&mut self, event: &Event) -> Result<()> {
        let role: String = parse_field(event, "role")?;
        let from: String = parse_field(event, "from")?;
        let to: String = parse_field(event, "to")?;
        let reason: Option<String> = parse_opt_field(event, "reason")?;
        if self.state.pointers.get(&role).map(String::as_str) != Some(from.as_str()) {
            return Err(corrupt(
                event,
                format!("rollback pointer mismatch for role {role}"),
            ));
        }
        {
            let target = self
                .state
                .models
                .get(&to)
                .ok_or_else(|| corrupt(event, format!("rollback unknown model {to}")))?;
            if target.role != role {
                return Err(corrupt(
                    event,
                    format!("rollback target {to} has role {}, not {role}", target.role),
                ));
            }
            if target.status == "failed" {
                return Err(corrupt(event, format!("rollback target {to} is failed")));
            }
        }
        let stack = self
            .state
            .history
            .get_mut(&role)
            .ok_or_else(|| corrupt(event, format!("rollback has no history for {role}")))?;
        if stack.last().map(String::as_str) != Some(to.as_str()) {
            return Err(corrupt(
                event,
                format!("rollback target {to} is not the last active model"),
            ));
        }
        stack.pop();
        if stack.is_empty() {
            self.state.history.remove(&role);
        }
        let from_model = self
            .state
            .models
            .get_mut(&from)
            .ok_or_else(|| corrupt(event, format!("rollback unknown active model {from}")))?;
        from_model.status = "retired".into();
        from_model.updated_seq = event.seq;
        from_model.reason = Some(format!("rolled back to {to}"));
        let target = self.state.models.get_mut(&to).expect("target checked");
        target.status = "active".into();
        target.updated_seq = event.seq;
        target.reason = reason;
        self.state.pointers.insert(role, to);
        Ok(())
    }

    pub(super) fn on_demoted(&mut self, event: &Event) -> Result<()> {
        let id: String = parse_field(event, "id")?;
        let reason: Option<String> = parse_opt_field(event, "reason")?;
        let role = {
            let model = self
                .state
                .models
                .get_mut(&id)
                .ok_or_else(|| corrupt(event, format!("demote unknown model {id}")))?;
            if model.status == "failed" {
                return Err(corrupt(event, format!("model {id} is already failed")));
            }
            model.status = "failed".into();
            model.updated_seq = event.seq;
            model.reason = reason;
            model.role.clone()
        };
        if self.state.pointers.get(&role).map(String::as_str) == Some(id.as_str()) {
            self.state.pointers.remove(&role);
        }
        Ok(())
    }

    pub(super) fn on_trace(&mut self, event: &Event) -> Result<()> {
        let trace: TraceRecord = parse_field(event, "trace")?;
        trace
            .validate()
            .map_err(|e| corrupt(event, format!("invalid trace record: {e}")))?;
        if self.state.traces.contains_key(&trace.id) {
            return Err(corrupt(event, format!("duplicate trace {}", trace.id)));
        }
        let normalized = TraceRecord {
            prompt_digest: normalize_digest("promptDigest", &trace.prompt_digest)
                .map_err(|e| corrupt(event, e.to_string()))?,
            proof_digest: match &trace.proof_digest {
                Some(value) => Some(
                    normalize_digest("proofDigest", value)
                        .map_err(|e| corrupt(event, e.to_string()))?,
                ),
                None => None,
            },
            digest: match &trace.digest {
                Some(value) => Some(
                    normalize_digest("digest", value).map_err(|e| corrupt(event, e.to_string()))?,
                ),
                None => None,
            },
            ..trace
        };
        self.state.traces.insert(normalized.id.clone(), normalized);
        Ok(())
    }
}
