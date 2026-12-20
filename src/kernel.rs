use crate::capability::{describe, grant_covers, validate_grant, CapabilityRequest, Grant};
use crate::cas::Cas;
use crate::error::{Error, Result};
use crate::event::{now_ms, Event, EventLog};
use crate::scheduler::{Job, JobOutcome, JobSpec, JobState, StartedJob};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

struct State {
    jobs: BTreeMap<String, Job>,
    grants: BTreeMap<String, Grant>,
    next_grant: u64,
}

/// OS-1 kernel: one durable directory with an append-only event log, a CAS,
/// capability grants, and a replayable scheduler. Every mutation is an event.
pub struct Kernel {
    dir: PathBuf,
    cas: Cas,
    log: EventLog,
    state: State,
}

impl Kernel {
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir)?;
        let cas = Cas::new(dir.join("cas"))?;
        let log = EventLog::open(dir.join("events.jsonl"))?;
        let mut kernel = Self {
            dir,
            cas,
            log,
            state: State {
                jobs: BTreeMap::new(),
                grants: BTreeMap::new(),
                next_grant: 1,
            },
        };
        let events = kernel.log.events().to_vec();
        for event in &events {
            kernel.apply(event)?;
        }
        Ok(kernel)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn cas(&self) -> &Cas {
        &self.cas
    }

    pub fn events(&self) -> &[Event] {
        self.log.events()
    }

    pub fn head(&self) -> &str {
        self.log.head()
    }

    pub fn verify(&self) -> usize {
        self.log.len()
    }

    fn commit(&mut self, kind: &str, payload: Value, at_ms: Option<u64>) -> Result<Event> {
        let event = self
            .log
            .append(kind, payload, at_ms.unwrap_or_else(now_ms))?;
        self.apply(&event)?;
        Ok(event)
    }

    fn apply(&mut self, event: &Event) -> Result<()> {
        match event.kind.as_str() {
            "cap.granted" => {
                let grant: Grant = parse_field(event, "grant")?;
                self.state.next_grant += 1;
                self.state.grants.insert(grant.id.clone(), grant);
            }
            "cap.revoked" => {
                let id: String = parse_field(event, "id")?;
                let grant = self
                    .state
                    .grants
                    .get_mut(&id)
                    .ok_or_else(|| corrupt(event, format!("revoke unknown grant {id}")))?;
                grant.revoked = true;
            }
            "cap.consumed" => {
                let id: String = parse_field(event, "id")?;
                let amount: f64 = parse_field(event, "amount")?;
                let grant = self
                    .state
                    .grants
                    .get_mut(&id)
                    .ok_or_else(|| corrupt(event, format!("consume unknown grant {id}")))?;
                let remaining = grant
                    .remaining
                    .as_mut()
                    .ok_or_else(|| corrupt(event, format!("grant {id} has no budget")))?;
                if *remaining + 1e-9 < amount {
                    return Err(corrupt(event, format!("grant {id} exhausted")));
                }
                *remaining = (*remaining - amount).max(0.0);
            }
            "job.enqueued" => {
                let spec: JobSpec = parse_field(event, "job")?;
                if self.state.jobs.contains_key(&spec.id) {
                    return Err(corrupt(event, format!("duplicate job {}", spec.id)));
                }
                let job = Job {
                    not_before_ms: spec.not_before_ms,
                    state: JobState::Queued,
                    attempts_started: 0,
                    output: None,
                    last_error: None,
                    enqueued_seq: event.seq,
                    spec,
                };
                self.state.jobs.insert(job.spec.id.clone(), job);
            }
            "job.started" => {
                let id: String = parse_field(event, "id")?;
                let attempt: u32 = parse_field(event, "attempt")?;
                let job = self.job_mut(event, &id)?;
                job.state = JobState::Running;
                job.attempts_started = attempt;
                job.not_before_ms = None;
                job.last_error = None;
            }
            "job.retried" => {
                let id: String = parse_field(event, "id")?;
                let next: u64 = parse_field(event, "not_before_ms")?;
                let error: String = parse_field(event, "error")?;
                let job = self.job_mut(event, &id)?;
                job.state = JobState::Queued;
                job.not_before_ms = Some(next);
                job.last_error = Some(error);
            }
            "job.succeeded" => {
                let id: String = parse_field(event, "id")?;
                let output: Option<String> = parse_field(event, "output")?;
                let job = self.job_mut(event, &id)?;
                job.state = JobState::Succeeded;
                job.output = output;
                job.last_error = None;
                job.not_before_ms = None;
            }
            "job.failed" => {
                let id: String = parse_field(event, "id")?;
                let error: String = parse_field(event, "error")?;
                let job = self.job_mut(event, &id)?;
                job.state = JobState::Failed;
                job.last_error = Some(error);
            }
            "job.cancelled" => {
                let id: String = parse_field(event, "id")?;
                let reason: Option<String> = parse_field(event, "reason")?;
                let job = self.job_mut(event, &id)?;
                job.state = JobState::Cancelled;
                job.last_error = reason;
            }
            other => return Err(corrupt(event, format!("unknown event kind {other}"))),
        }
        Ok(())
    }

    fn job_mut(&mut self, event: &Event, id: &str) -> Result<&mut Job> {
        self.state
            .jobs
            .get_mut(id)
            .ok_or_else(|| corrupt(event, format!("event names unknown job {id}")))
    }

    pub fn grant(&mut self, kind: &str, scope: Option<String>, max: Option<f64>) -> Result<Grant> {
        validate_grant(kind, scope.as_deref(), max)?;
        let id = format!("cap-{}", self.state.next_grant);
        let grant = Grant {
            id: id.clone(),
            kind: kind.to_string(),
            scope,
            max,
            remaining: max,
            revoked: false,
        };
        self.commit("cap.granted", json!({ "grant": &grant }), None)?;
        Ok(self
            .state
            .grants
            .get(&id)
            .cloned()
            .expect("grant was applied"))
    }

    pub fn grants(&self) -> Vec<Grant> {
        self.state.grants.values().cloned().collect()
    }

    pub fn active_grants(&self) -> Vec<Grant> {
        self.state
            .grants
            .values()
            .filter(|g| !g.revoked)
            .cloned()
            .collect()
    }

    pub fn revoke_grant(&mut self, id: &str) -> Result<Grant> {
        let grant = self
            .state
            .grants
            .get(id)
            .cloned()
            .ok_or_else(|| Error::UnknownGrant(id.to_string()))?;
        if grant.revoked {
            return Err(Error::InvalidInput(format!(
                "grant {id} is already revoked"
            )));
        }
        self.commit("cap.revoked", json!({ "id": id }), None)?;
        Ok(self
            .state
            .grants
            .get(id)
            .cloned()
            .expect("grant was revoked"))
    }

    pub fn consume(&mut self, id: &str, amount: f64) -> Result<Grant> {
        if !amount.is_finite() || amount <= 0.0 {
            return Err(Error::InvalidInput(format!(
                "consume amount must be positive: {amount}"
            )));
        }
        let grant = self
            .state
            .grants
            .get(id)
            .cloned()
            .ok_or_else(|| Error::UnknownGrant(id.to_string()))?;
        if grant.revoked {
            return Err(Error::CapabilityDenied {
                subject: format!("grant {id}"),
                kind: grant.kind,
                scope: grant.scope,
                reason: "grant is revoked".into(),
            });
        }
        let remaining = grant.remaining.ok_or_else(|| Error::CapabilityDenied {
            subject: format!("grant {id}"),
            kind: grant.kind.clone(),
            scope: grant.scope.clone(),
            reason: "grant has no budget".into(),
        })?;
        if remaining + 1e-9 < amount {
            return Err(Error::CapabilityDenied {
                subject: format!("grant {id}"),
                kind: grant.kind,
                scope: grant.scope,
                reason: format!("needs {amount}, has {remaining}"),
            });
        }
        self.commit("cap.consumed", json!({ "id": id, "amount": amount }), None)?;
        Ok(self
            .state
            .grants
            .get(id)
            .cloned()
            .expect("grant was consumed"))
    }

    pub fn missing_requirements(&self, requests: &[CapabilityRequest]) -> Vec<String> {
        requests
            .iter()
            .filter(|req| {
                !self
                    .state
                    .grants
                    .values()
                    .any(|grant| grant_covers(req, grant))
            })
            .map(describe)
            .collect()
    }

    pub fn enqueue(&mut self, spec: JobSpec) -> Result<Job> {
        spec.validate()?;
        if self.state.jobs.contains_key(&spec.id) {
            return Err(Error::Duplicate(format!("job {}", spec.id)));
        }
        let id = spec.id.clone();
        self.commit("job.enqueued", json!({ "job": &spec }), None)?;
        Ok(self.state.jobs.get(&id).cloned().expect("job was applied"))
    }

    pub fn job(&self, id: &str) -> Option<&Job> {
        self.state.jobs.get(id)
    }

    pub fn jobs(&self) -> Vec<Job> {
        self.state.jobs.values().cloned().collect()
    }

    pub fn blocked_reason(&self, id: &str) -> Result<Option<String>> {
        let job = self
            .job(id)
            .ok_or_else(|| Error::UnknownJob(id.to_string()))?;
        if job.state != JobState::Queued {
            return Ok(None);
        }
        let missing = self.missing_requirements(&job.spec.requires);
        if missing.is_empty() {
            Ok(None)
        } else {
            Ok(Some(format!(
                "missing capabilities: {}",
                missing.join(", ")
            )))
        }
    }

    /// Pick the highest-priority (then oldest) queued, unlocked, capability-
    /// satisfied job and mark it running. No polling is built into the kernel:
    /// callers advance it when new events or time wake it.
    pub fn start_next(&mut self, now_ms: u64) -> Result<Option<StartedJob>> {
        let candidate = {
            let mut best: Option<&Job> = None;
            for job in self.state.jobs.values() {
                if job.state != JobState::Queued {
                    continue;
                }
                if job.not_before_ms.is_some_and(|t| t > now_ms) {
                    continue;
                }
                if !self.missing_requirements(&job.spec.requires).is_empty() {
                    continue;
                }
                let replace = match best {
                    None => true,
                    Some(current) => {
                        job.spec.priority > current.spec.priority
                            || (job.spec.priority == current.spec.priority
                                && job.enqueued_seq < current.enqueued_seq)
                    }
                };
                if replace {
                    best = Some(job);
                }
            }
            best.map(|job| (job.spec.id.clone(), job.attempts_started + 1))
        };
        let Some((id, attempt)) = candidate else {
            return Ok(None);
        };
        self.commit(
            "job.started",
            json!({ "id": &id, "attempt": attempt }),
            Some(now_ms),
        )?;
        let job = self.state.jobs.get(&id).expect("started job exists");
        Ok(Some(StartedJob {
            id: job.spec.id.clone(),
            attempt,
            spec: job.spec.clone(),
        }))
    }

    pub fn finish(&mut self, id: &str, outcome: JobOutcome, now_ms: u64) -> Result<Job> {
        let job = self
            .job(id)
            .cloned()
            .ok_or_else(|| Error::UnknownJob(id.to_string()))?;
        if job.state != JobState::Running {
            return Err(Error::InvalidState {
                job: id.to_string(),
                state: job.state.as_str().to_string(),
                action: "finish".into(),
            });
        }
        let attempt = job.attempts_started;
        if outcome.success {
            self.commit(
                "job.succeeded",
                json!({
                    "id": id,
                    "attempt": attempt,
                    "exit_code": outcome.exit_code,
                    "output": outcome.output
                }),
                Some(now_ms),
            )?;
        } else if attempt < job.spec.max_attempts {
            let shift = attempt.saturating_sub(1).min(20);
            let backoff = job.spec.retry_backoff_ms.saturating_mul(1u64 << shift);
            let next = now_ms.saturating_add(backoff);
            let error = outcome
                .error
                .unwrap_or_else(|| format!("attempt {attempt} failed"));
            self.commit(
                "job.retried",
                json!({
                    "id": id,
                    "attempt": attempt,
                    "not_before_ms": next,
                    "error": error,
                    "exit_code": outcome.exit_code
                }),
                Some(now_ms),
            )?;
        } else {
            let error = outcome.error.unwrap_or_else(|| "job failed".to_string());
            self.commit(
                "job.failed",
                json!({
                    "id": id,
                    "attempt": attempt,
                    "error": error,
                    "exit_code": outcome.exit_code
                }),
                Some(now_ms),
            )?;
        }
        Ok(self.job(id).cloned().expect("finished job exists"))
    }

    pub fn cancel(&mut self, id: &str, reason: Option<String>, now_ms: u64) -> Result<Job> {
        let job = self
            .job(id)
            .cloned()
            .ok_or_else(|| Error::UnknownJob(id.to_string()))?;
        if !matches!(job.state, JobState::Queued | JobState::Running) {
            return Err(Error::InvalidState {
                job: id.to_string(),
                state: job.state.as_str().to_string(),
                action: "cancel".into(),
            });
        }
        self.commit(
            "job.cancelled",
            json!({ "id": id, "reason": reason }),
            Some(now_ms),
        )?;
        Ok(self.job(id).cloned().expect("cancelled job exists"))
    }
}

fn parse_field<T: DeserializeOwned>(event: &Event, name: &str) -> Result<T> {
    let value = event
        .payload
        .get(name)
        .ok_or_else(|| corrupt(event, format!("{} payload missing {name}", event.kind)))?;
    serde_json::from_value(value.clone())
        .map_err(|e| corrupt(event, format!("{} payload field {name}: {e}", event.kind)))
}

fn corrupt(event: &Event, reason: String) -> Error {
    Error::CorruptLog {
        line: event.seq as usize,
        reason,
    }
}
