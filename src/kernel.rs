use crate::capability::{
    describe, grant_entitled, is_budget_kind, scope_covers, validate_grant, CapabilityRequest,
    Grant, Lease, LeaseView,
};
use crate::cas::Cas;
use crate::error::{Error, Result};
use crate::event::{now_ms, Event, EventLog};
use crate::scheduler::{AttemptRecord, Job, JobOutcome, JobSpec, JobState, StartedJob};
use crate::sign::{Identity, IdentityInfo};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

struct State {
    jobs: BTreeMap<String, Job>,
    grants: BTreeMap<String, Grant>,
    next_grant: u64,
}

/// OS-2 kernel: one durable directory with a signed append-only event log, a
/// CAS, capability grants with budget leases, and a replayable scheduler.
pub struct Kernel {
    dir: PathBuf,
    workspace: PathBuf,
    cas: Cas,
    log: EventLog,
    identity: Identity,
    state: State,
}

impl Kernel {
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        Self::open_with_workspace(&dir, &dir)
    }

    /// Open a kernel with its durable state in `dir` and job sandbox
    /// workspaces rooted at `workspace`. `$workspace` scopes and relative job
    /// paths resolve against `workspace`, never the state directory.
    pub fn open_with_workspace(dir: impl AsRef<Path>, workspace: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir)?;
        let workspace = workspace.as_ref().to_path_buf();
        std::fs::create_dir_all(&workspace)?;
        let workspace = std::fs::canonicalize(&workspace)?;
        let cas = Cas::new(dir.join("cas"))?;
        let log = EventLog::open(dir.join("events.jsonl"))?;
        let key_path = dir.join("identity.key");
        let identity = if key_path.exists() {
            Identity::load(&key_path)?
        } else if log.is_empty() {
            let (identity, _) = Identity::load_or_create(&key_path)?;
            identity
        } else {
            return Err(Error::CorruptLog {
                line: 1,
                reason: "event log exists without identity.key; refusing unsigned state".into(),
            });
        };
        for event in log.events() {
            event
                .verify_signature(&identity)
                .map_err(|reason| Error::CorruptLog {
                    line: event.seq as usize,
                    reason,
                })?;
        }
        let mut kernel = Self {
            dir,
            workspace,
            cas,
            log,
            identity,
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

    pub fn workspace(&self) -> &Path {
        &self.workspace
    }

    pub fn key_path(&self) -> PathBuf {
        self.dir.join("identity.key")
    }

    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    pub fn identity_info(&self) -> IdentityInfo {
        self.identity.info()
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

    /// Re-verify the hash chain and every Ed25519 event signature.
    pub fn verify(&self) -> Result<usize> {
        self.log.verify(&self.identity)
    }

    fn commit(&mut self, kind: &str, payload: Value, at_ms: Option<u64>) -> Result<Event> {
        let at_ms = at_ms.unwrap_or_else(now_ms);
        let event = self
            .log
            .append(kind, payload, at_ms, Some(&self.identity))?;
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
                    leases: Vec::new(),
                    attempts: Vec::new(),
                    spec,
                };
                self.state.jobs.insert(job.spec.id.clone(), job);
            }
            "job.started" => {
                let id: String = parse_field(event, "id")?;
                let attempt: u32 = parse_field(event, "attempt")?;
                let leases: Vec<Lease> = parse_field(event, "leases")?;
                for lease in &leases {
                    if !lease.amount.is_finite() || lease.amount <= 0.0 {
                        return Err(corrupt(event, "invalid lease amount".into()));
                    }
                    let grant = self.state.grants.get_mut(&lease.grant_id).ok_or_else(|| {
                        corrupt(event, format!("unknown lease grant {}", lease.grant_id))
                    })?;
                    if grant.revoked || grant.kind != lease.kind {
                        return Err(corrupt(
                            event,
                            format!("lease grant {} is unusable", lease.grant_id),
                        ));
                    }
                    let remaining = grant.remaining.as_mut().ok_or_else(|| {
                        corrupt(
                            event,
                            format!("lease grant {} has no budget", lease.grant_id),
                        )
                    })?;
                    if *remaining + 1e-9 < lease.amount {
                        return Err(corrupt(
                            event,
                            format!("lease grant {} exhausted", lease.grant_id),
                        ));
                    }
                    *remaining = (*remaining - lease.amount).max(0.0);
                }
                let job = self.job_mut(event, &id)?;
                job.state = JobState::Running;
                job.attempts_started = attempt;
                job.not_before_ms = None;
                job.last_error = None;
                job.leases = leases;
            }
            "job.retried" => {
                let id: String = parse_field(event, "id")?;
                let attempt: u32 = parse_field(event, "attempt")?;
                let next: u64 = parse_field(event, "not_before_ms")?;
                let error: String = parse_field(event, "error")?;
                let exit_code: Option<i32> = parse_opt_field(event, "exit_code")?;
                let output: Option<String> = parse_opt_field(event, "output")?;
                let leases = self.take_job_leases(event, &id)?;
                self.refund_leases(event, &leases)?;
                let job = self.job_mut(event, &id)?;
                job.state = JobState::Queued;
                job.not_before_ms = Some(next);
                job.last_error = Some(error.clone());
                job.attempts.push(AttemptRecord {
                    attempt,
                    state: "retried".into(),
                    exit_code,
                    output,
                    error: Some(error),
                    at_ms: event.at_ms,
                });
            }
            "job.succeeded" => {
                let id: String = parse_field(event, "id")?;
                let attempt: u32 = parse_field(event, "attempt")?;
                let exit_code: Option<i32> = parse_opt_field(event, "exit_code")?;
                let output: Option<String> = parse_opt_field(event, "output")?;
                let job = self.job_mut(event, &id)?;
                job.state = JobState::Succeeded;
                job.output = output.clone();
                job.last_error = None;
                job.not_before_ms = None;
                // The budget reserved at start is now consumed permanently.
                job.leases.clear();
                job.attempts.push(AttemptRecord {
                    attempt,
                    state: "succeeded".into(),
                    exit_code,
                    output,
                    error: None,
                    at_ms: event.at_ms,
                });
            }
            "job.failed" => {
                let id: String = parse_field(event, "id")?;
                let attempt: u32 = parse_field(event, "attempt")?;
                let error: String = parse_field(event, "error")?;
                let exit_code: Option<i32> = parse_opt_field(event, "exit_code")?;
                let output: Option<String> = parse_opt_field(event, "output")?;
                let leases = self.take_job_leases(event, &id)?;
                self.refund_leases(event, &leases)?;
                let job = self.job_mut(event, &id)?;
                job.state = JobState::Failed;
                job.last_error = Some(error.clone());
                job.attempts.push(AttemptRecord {
                    attempt,
                    state: "failed".into(),
                    exit_code,
                    output,
                    error: Some(error),
                    at_ms: event.at_ms,
                });
            }
            "job.cancelled" => {
                let id: String = parse_field(event, "id")?;
                let reason: Option<String> = parse_field(event, "reason")?;
                let leases = self.take_job_leases(event, &id)?;
                self.refund_leases(event, &leases)?;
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

    fn take_job_leases(&mut self, event: &Event, id: &str) -> Result<Vec<Lease>> {
        let job = self.job_mut(event, id)?;
        Ok(std::mem::take(&mut job.leases))
    }

    fn refund_leases(&mut self, event: &Event, leases: &[Lease]) -> Result<()> {
        for lease in leases {
            let grant = self.state.grants.get_mut(&lease.grant_id).ok_or_else(|| {
                corrupt(event, format!("refund unknown grant {}", lease.grant_id))
            })?;
            let remaining = grant.remaining.as_mut().ok_or_else(|| {
                corrupt(
                    event,
                    format!("refund grant {} has no budget", lease.grant_id),
                )
            })?;
            *remaining += lease.amount;
            if let Some(max) = grant.max {
                if *remaining > max {
                    *remaining = max;
                }
            }
        }
        Ok(())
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

    pub fn leases(&self) -> Vec<LeaseView> {
        let mut out = Vec::new();
        for job in self.state.jobs.values() {
            for lease in &job.leases {
                out.push(LeaseView {
                    job_id: job.spec.id.clone(),
                    grant_id: lease.grant_id.clone(),
                    kind: lease.kind.clone(),
                    amount: lease.amount,
                });
            }
        }
        out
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
                    .any(|grant| crate::capability::grant_covers(req, grant))
            })
            .map(describe)
            .collect()
    }

    /// Deterministically assign each requirement to an active grant and reserve
    /// budget amounts, respecting reservations already planned in this call.
    fn plan_leases(&self, requests: &[CapabilityRequest]) -> Option<Vec<Lease>> {
        let mut reserved: BTreeMap<String, f64> = BTreeMap::new();
        let mut leases = Vec::new();
        for req in requests {
            if req.kind.trim().is_empty() {
                return None;
            }
            if is_budget_kind(&req.kind) && req.max.is_none() {
                return None;
            }
            let needs_lease = req.max.is_some() || is_budget_kind(&req.kind);
            let mut chosen: Option<(String, Option<f64>)> = None;
            for grant in self.state.grants.values() {
                if grant.revoked || grant.kind != req.kind {
                    continue;
                }
                if !scope_covers(grant.scope.as_deref(), req.scope.as_deref()) {
                    continue;
                }
                if needs_lease {
                    let need = req.max?;
                    if !need.is_finite() || need <= 0.0 {
                        continue;
                    }
                    let Some(remaining) = grant.remaining else {
                        continue;
                    };
                    let used = reserved.get(&grant.id).copied().unwrap_or(0.0);
                    if remaining - used + 1e-9 < need {
                        continue;
                    }
                    chosen = Some((grant.id.clone(), Some(need)));
                } else {
                    if let Some(remaining) = grant.remaining {
                        if remaining <= 0.0 {
                            continue;
                        }
                    }
                    chosen = Some((grant.id.clone(), None));
                }
                break;
            }
            let (grant_id, amount) = chosen?;
            if let Some(amount) = amount {
                *reserved.entry(grant_id.clone()).or_insert(0.0) += amount;
                leases.push(Lease {
                    grant_id,
                    kind: req.kind.clone(),
                    amount,
                });
            }
        }
        Some(leases)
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
        let missing: Vec<String> = job
            .spec
            .requires
            .iter()
            .filter(|req| {
                !self
                    .state
                    .grants
                    .values()
                    .any(|grant| grant_entitled(req, grant))
            })
            .map(describe)
            .collect();
        if missing.is_empty() && self.plan_leases(&job.spec.requires).is_some() {
            Ok(None)
        } else if !missing.is_empty() {
            Ok(Some(format!(
                "missing capabilities: {}",
                missing.join(", ")
            )))
        } else {
            Ok(Some(
                "insufficient available budget for requested leases".into(),
            ))
        }
    }

    fn start_admitted(
        &mut self,
        id: &str,
        attempt: u32,
        leases: &[Lease],
        now_ms: u64,
    ) -> Result<StartedJob> {
        self.commit(
            "job.started",
            json!({ "id": id, "attempt": attempt, "leases": leases }),
            Some(now_ms),
        )?;
        let job = self.state.jobs.get(id).expect("started job exists");
        Ok(StartedJob {
            id: job.spec.id.clone(),
            attempt,
            spec: job.spec.clone(),
        })
    }

    /// Start one named queued job if it is due and passes capability
    /// admission. Used by hosts that execute a specific action rather than
    /// draining the queue in priority order.
    pub fn start_job(&mut self, id: &str, now_ms: u64) -> Result<StartedJob> {
        let job = self
            .job(id)
            .ok_or_else(|| Error::UnknownJob(id.to_string()))?;
        if job.state != JobState::Queued {
            return Err(Error::InvalidState {
                job: id.to_string(),
                state: job.state.as_str().to_string(),
                action: "start".into(),
            });
        }
        if let Some(not_before) = job.not_before_ms {
            if not_before > now_ms {
                return Err(Error::InvalidInput(format!(
                    "job {id} is not due until {not_before}"
                )));
            }
        }
        if let Some(reason) = self.blocked_reason(id)? {
            return Err(Error::InvalidInput(format!("job {id} blocked: {reason}")));
        }
        let leases = self
            .plan_leases(&job.spec.requires)
            .ok_or_else(|| Error::InvalidInput(format!("job {id} cannot reserve leases")))?;
        let attempt = job.attempts_started + 1;
        self.start_admitted(id, attempt, &leases, now_ms)
    }

    /// Pick the highest-priority (then oldest) queued, unlocked, capability-
    /// satisfied job, reserve its budget leases, and mark it running.
    pub fn start_next(&mut self, now_ms: u64) -> Result<Option<StartedJob>> {
        let candidate = {
            let mut best: Option<(&Job, Vec<Lease>)> = None;
            for job in self.state.jobs.values() {
                if job.state != JobState::Queued {
                    continue;
                }
                if job.not_before_ms.is_some_and(|t| t > now_ms) {
                    continue;
                }
                let Some(leases) = self.plan_leases(&job.spec.requires) else {
                    continue;
                };
                let replace = match best {
                    None => true,
                    Some((current, _)) => {
                        job.spec.priority > current.spec.priority
                            || (job.spec.priority == current.spec.priority
                                && job.enqueued_seq < current.enqueued_seq)
                    }
                };
                if replace {
                    best = Some((job, leases));
                }
            }
            best.map(|(job, leases)| (job.spec.id.clone(), job.attempts_started + 1, leases))
        };
        let Some((id, attempt, leases)) = candidate else {
            return Ok(None);
        };
        self.start_admitted(&id, attempt, &leases, now_ms).map(Some)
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
                    "exit_code": outcome.exit_code,
                    "output": outcome.output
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
                    "exit_code": outcome.exit_code,
                    "output": outcome.output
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

fn parse_opt_field<T: DeserializeOwned>(event: &Event, name: &str) -> Result<Option<T>> {
    match event.payload.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => serde_json::from_value(value.clone())
            .map(Some)
            .map_err(|e| corrupt(event, format!("{} payload field {name}: {e}", event.kind))),
    }
}

fn corrupt(event: &Event, reason: String) -> Error {
    Error::CorruptLog {
        line: event.seq as usize,
        reason,
    }
}
