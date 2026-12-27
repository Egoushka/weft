//! Capability grants: issue, revoke, spend, and the budget leases jobs hold.

use super::replay::{corrupt, parse_field};
use super::Kernel;
use crate::capability::{
    describe, is_budget_kind, scope_covers, validate_grant, CapabilityRequest, Grant, Lease,
    LeaseView,
};
use crate::error::{Error, Result};
use crate::event::Event;
use serde_json::json;
use std::collections::BTreeMap;

impl Kernel {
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
        let grant = self.known_grant(id)?;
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
        let grant = self.known_grant(id)?;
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
    pub(super) fn plan_leases(&self, requests: &[CapabilityRequest]) -> Option<Vec<Lease>> {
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

    fn known_grant(&self, id: &str) -> Result<Grant> {
        self.state
            .grants
            .get(id)
            .cloned()
            .ok_or_else(|| Error::UnknownGrant(id.to_string()))
    }

    pub(super) fn on_granted(&mut self, event: &Event) -> Result<()> {
        let grant: Grant = parse_field(event, "grant")?;
        self.state.next_grant += 1;
        self.state.grants.insert(grant.id.clone(), grant);
        Ok(())
    }

    pub(super) fn on_revoked(&mut self, event: &Event) -> Result<()> {
        let id: String = parse_field(event, "id")?;
        let grant = self
            .state
            .grants
            .get_mut(&id)
            .ok_or_else(|| corrupt(event, format!("revoke unknown grant {id}")))?;
        grant.revoked = true;
        Ok(())
    }

    pub(super) fn on_consumed(&mut self, event: &Event) -> Result<()> {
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
        Ok(())
    }

    /// Take each started lease out of its grant's budget.
    pub(super) fn reserve_leases(&mut self, event: &Event, leases: &[Lease]) -> Result<()> {
        for lease in leases {
            if !lease.amount.is_finite() || lease.amount <= 0.0 {
                return Err(corrupt(event, "invalid lease amount".into()));
            }
            let grant =
                self.state.grants.get_mut(&lease.grant_id).ok_or_else(|| {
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
        Ok(())
    }

    pub(super) fn refund_leases(&mut self, event: &Event, leases: &[Lease]) -> Result<()> {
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
}
