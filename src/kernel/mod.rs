mod grants;
mod jobs;
mod registry;
mod replay;

use crate::capability::Grant;
use crate::cas::Cas;
use crate::error::{Error, Result};
use crate::event::{now_ms, Event, EventLog};
use crate::models::{ModelRecord, TraceRecord};
use crate::scheduler::Job;
use crate::sign::{Identity, IdentityInfo};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

struct State {
    jobs: BTreeMap<String, Job>,
    grants: BTreeMap<String, Grant>,
    next_grant: u64,
    models: BTreeMap<String, ModelRecord>,
    pointers: BTreeMap<String, String>,
    history: BTreeMap<String, Vec<String>>,
    traces: BTreeMap<String, TraceRecord>,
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
                models: BTreeMap::new(),
                pointers: BTreeMap::new(),
                history: BTreeMap::new(),
                traces: BTreeMap::new(),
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
}
