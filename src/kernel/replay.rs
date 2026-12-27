//! Turning a logged event back into state. Each handler sits beside the
//! command that writes its event.

use super::Kernel;
use crate::error::{Error, Result};
use crate::event::Event;
use serde::de::DeserializeOwned;
use serde_json::Value;

impl Kernel {
    pub(super) fn apply(&mut self, event: &Event) -> Result<()> {
        match event.kind.as_str() {
            "cap.granted" => self.on_granted(event),
            "cap.revoked" => self.on_revoked(event),
            "cap.consumed" => self.on_consumed(event),
            "job.enqueued" => self.on_enqueued(event),
            "job.started" => self.on_started(event),
            "job.retried" => self.on_retried(event),
            "job.succeeded" => self.on_succeeded(event),
            "job.failed" => self.on_failed(event),
            "job.cancelled" => self.on_cancelled(event),
            "model.registered" => self.on_registered(event),
            "model.staged" => self.on_staged(event),
            "model.promoted" => self.on_promoted(event),
            "model.rolled_back" => self.on_rolled_back(event),
            "model.demoted" => self.on_demoted(event),
            "trace.recorded" => self.on_trace(event),
            other => Err(corrupt(event, format!("unknown event kind {other}"))),
        }
    }
}

pub(super) fn parse_field<T: DeserializeOwned>(event: &Event, name: &str) -> Result<T> {
    let value = event
        .payload
        .get(name)
        .ok_or_else(|| corrupt(event, format!("{} payload missing {name}", event.kind)))?;
    serde_json::from_value(value.clone())
        .map_err(|e| corrupt(event, format!("{} payload field {name}: {e}", event.kind)))
}

pub(super) fn parse_opt_field<T: DeserializeOwned>(event: &Event, name: &str) -> Result<Option<T>> {
    match event.payload.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => serde_json::from_value(value.clone())
            .map(Some)
            .map_err(|e| corrupt(event, format!("{} payload field {name}: {e}", event.kind))),
    }
}

pub(super) fn corrupt(event: &Event, reason: String) -> Error {
    Error::CorruptLog {
        line: event.seq as usize,
        reason,
    }
}
