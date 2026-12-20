use crate::error::{Error, Result};
use crate::hash::{canonical_json, sha256_hex};
use crate::sign::{verify_event_signature, Identity};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn genesis_hash() -> String {
    "0".repeat(64)
}

#[derive(Serialize)]
struct EventBody<'a> {
    seq: u64,
    prev: &'a str,
    at_ms: u64,
    kind: &'a str,
    payload: &'a Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    key: Option<&'a str>,
}

/// One append-only log record. `hash` covers every field except itself and
/// the signature, including the signing key, so rewrites or reorderings break
/// verification. `sig` is Ed25519 over `weft/v1/event\n<hash>`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Event {
    pub seq: u64,
    pub prev: String,
    pub at_ms: u64,
    pub kind: String,
    pub payload: Value,
    pub hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<String>,
}

impl Event {
    fn create(
        seq: u64,
        prev: &str,
        at_ms: u64,
        kind: &str,
        payload: Value,
        signer: Option<&Identity>,
    ) -> Result<Self> {
        let key = signer.map(|identity| identity.public_key_b64url());
        let body = EventBody {
            seq,
            prev,
            at_ms,
            kind,
            payload: &payload,
            key,
        };
        let hash = sha256_hex(&canonical_json(&body)?);
        let sig = signer.map(|identity| identity.sign_event_hash(&hash));
        Ok(Self {
            seq,
            prev: prev.to_string(),
            at_ms,
            kind: kind.to_string(),
            payload,
            hash,
            key: key.map(str::to_string),
            sig,
        })
    }

    fn expected_hash(&self) -> Result<String> {
        let body = EventBody {
            seq: self.seq,
            prev: &self.prev,
            at_ms: self.at_ms,
            kind: &self.kind,
            payload: &self.payload,
            key: self.key.as_deref(),
        };
        Ok(sha256_hex(&canonical_json(&body)?))
    }

    /// Check that this record is signed by `identity` over its own hash.
    pub fn verify_signature(&self, identity: &Identity) -> std::result::Result<(), String> {
        let Some(key) = self.key.as_deref() else {
            return Err("event is unsigned".into());
        };
        if key != identity.public_key_b64url() {
            return Err("event was signed by a different key".into());
        }
        let Some(sig) = self.sig.as_deref() else {
            return Err("event has a key but no signature".into());
        };
        if !verify_event_signature(key, &self.hash, sig) {
            return Err("event signature does not verify".into());
        }
        Ok(())
    }
}

/// Append-only, hash-chained JSON Lines event log. Opening verifies the whole
/// chain; `Kernel` additionally verifies every Ed25519 signature against the
/// state identity before replay.
pub struct EventLog {
    path: PathBuf,
    events: Vec<Event>,
    head: String,
}

impl EventLog {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut events = Vec::new();
        let mut head = genesis_hash();
        if path.exists() {
            let raw = fs::read_to_string(&path)?;
            for (index, line) in raw.lines().enumerate() {
                let line_no = index + 1;
                if line.trim().is_empty() {
                    continue;
                }
                let event: Event = serde_json::from_str(line).map_err(|e| Error::CorruptLog {
                    line: line_no,
                    reason: format!("invalid JSON: {e}"),
                })?;
                let expected_seq = events.len() as u64 + 1;
                if event.seq != expected_seq {
                    return Err(Error::CorruptLog {
                        line: line_no,
                        reason: format!("sequence {} does not follow {expected_seq}", event.seq),
                    });
                }
                if event.prev != head {
                    return Err(Error::CorruptLog {
                        line: line_no,
                        reason: "previous hash does not match the chain head".into(),
                    });
                }
                let expected_hash = event.expected_hash()?;
                if event.hash != expected_hash {
                    return Err(Error::CorruptLog {
                        line: line_no,
                        reason: "record hash does not match its contents".into(),
                    });
                }
                head = event.hash.clone();
                events.push(event);
            }
        }
        Ok(Self { path, events, head })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn events(&self) -> &[Event] {
        &self.events
    }

    pub fn head(&self) -> &str {
        &self.head
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn verify(&self, identity: &Identity) -> Result<usize> {
        let mut head = genesis_hash();
        for (index, event) in self.events.iter().enumerate() {
            let line = index + 1;
            if event.seq != line as u64 {
                return Err(Error::CorruptLog {
                    line,
                    reason: format!("sequence {} does not follow {line}", event.seq),
                });
            }
            if event.prev != head {
                return Err(Error::CorruptLog {
                    line,
                    reason: "previous hash does not match the chain head".into(),
                });
            }
            if event.hash != event.expected_hash()? {
                return Err(Error::CorruptLog {
                    line,
                    reason: "record hash does not match its contents".into(),
                });
            }
            event
                .verify_signature(identity)
                .map_err(|reason| Error::CorruptLog { line, reason })?;
            head = event.hash.clone();
        }
        Ok(self.events.len())
    }

    pub fn append(
        &mut self,
        kind: &str,
        payload: Value,
        at_ms: u64,
        signer: Option<&Identity>,
    ) -> Result<Event> {
        let seq = self.events.len() as u64 + 1;
        let event = Event::create(seq, &self.head, at_ms, kind, payload, signer)?;
        let mut line = serde_json::to_string(&event)?;
        line.push('\n');
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        file.write_all(line.as_bytes())?;
        file.sync_data()?;
        self.head = event.hash.clone();
        self.events.push(event.clone());
        Ok(event)
    }
}
