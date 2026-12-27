//! The job queue: admission, start, finish, cancel.

use super::replay::{corrupt, parse_field, parse_opt_field};
use super::Kernel;
use crate::capability::{describe, grant_entitled, Lease};
use crate::error::{Error, Result};
use crate::event::Event;
use crate::scheduler::{AttemptRecord, Job, JobOutcome, JobSpec, JobState, StartedJob};
use serde_json::json;

impl Kernel {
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
        let job = self.known_job(id)?;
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
        let job = self.known_job(id)?;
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
        let job = self.known_job(id)?.clone();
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
        let job = self.known_job(id)?.clone();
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

    fn known_job(&self, id: &str) -> Result<&Job> {
        self.job(id)
            .ok_or_else(|| Error::UnknownJob(id.to_string()))
    }

    pub(super) fn on_enqueued(&mut self, event: &Event) -> Result<()> {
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
        Ok(())
    }

    pub(super) fn on_started(&mut self, event: &Event) -> Result<()> {
        let id: String = parse_field(event, "id")?;
        let attempt: u32 = parse_field(event, "attempt")?;
        let leases: Vec<Lease> = parse_field(event, "leases")?;
        self.reserve_leases(event, &leases)?;
        let job = self.job_mut(event, &id)?;
        job.state = JobState::Running;
        job.attempts_started = attempt;
        job.not_before_ms = None;
        job.last_error = None;
        job.leases = leases;
        Ok(())
    }

    pub(super) fn on_retried(&mut self, event: &Event) -> Result<()> {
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
        Ok(())
    }

    pub(super) fn on_succeeded(&mut self, event: &Event) -> Result<()> {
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
        Ok(())
    }

    pub(super) fn on_failed(&mut self, event: &Event) -> Result<()> {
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
        Ok(())
    }

    pub(super) fn on_cancelled(&mut self, event: &Event) -> Result<()> {
        let id: String = parse_field(event, "id")?;
        let reason: Option<String> = parse_field(event, "reason")?;
        let leases = self.take_job_leases(event, &id)?;
        self.refund_leases(event, &leases)?;
        let job = self.job_mut(event, &id)?;
        job.state = JobState::Cancelled;
        job.last_error = reason;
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
}
