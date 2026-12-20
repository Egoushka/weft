//! Ed25519 identities, event signatures, and signed manifest envelopes.
//!
//! Weft keys are generated and stored as PKCS#8 v2 documents in
//! `<state>/identity.key` with mode 0600. Events sign their hash (which commits
//! to every state transition); manifest envelopes sign a SHA-256 digest of
//! their canonical body. Domain separators keep the two uses independent.

use crate::codec::{b64url_decode, b64url_encode};
use crate::error::{Error, Result};
use crate::hash::{canonical_json, sha256_hex};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as _, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

pub const ALGORITHM: &str = "ed25519";
pub const MANIFEST_FORMAT: &str = "weft/v1/manifest";

const EVENT_DOMAIN: &[u8] = b"weft/v1/event\n";
const MANIFEST_DOMAIN: &[u8] = b"weft/v1/manifest\n";

/// Public metadata for a kernel identity. Safe to print or send over IPC.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct IdentityInfo {
    pub algorithm: String,
    pub public_key: String,
    pub key_id: String,
}

pub struct Identity {
    document: Vec<u8>,
    keypair: Ed25519KeyPair,
    public_key: Vec<u8>,
    public_key_b64: String,
    key_id: String,
}

impl Identity {
    pub fn generate() -> Result<Self> {
        let rng = SystemRandom::new();
        let document = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|e| Error::Crypto(format!("key generation failed: {e:?}")))?;
        Self::from_pkcs8(document.as_ref().to_vec())
    }

    pub fn from_pkcs8(document: Vec<u8>) -> Result<Self> {
        let keypair = Ed25519KeyPair::from_pkcs8(&document)
            .map_err(|e| Error::Crypto(format!("invalid PKCS#8 Ed25519 key: {e:?}")))?;
        let public_key = keypair.public_key().as_ref().to_vec();
        let public_key_b64 = b64url_encode(&public_key);
        let key_id = format!("sha256:{}", sha256_hex(&public_key));
        Ok(Self {
            document,
            keypair,
            public_key,
            public_key_b64,
            key_id,
        })
    }

    pub fn load(path: &Path) -> Result<Self> {
        let bytes = fs::read(path)?;
        Self::from_pkcs8(bytes)
    }

    /// Load an identity file, or create one atomically if it does not exist.
    /// Returns `(identity, created)`.
    pub fn load_or_create(path: &Path) -> Result<(Self, bool)> {
        if path.exists() {
            return Ok((Self::load(path)?, false));
        }
        let identity = Self::generate()?;
        identity.save_new(path)?;
        Ok((identity, true))
    }

    /// Write a newly generated key atomically with owner-only permissions.
    pub fn save_new(&self, path: &Path) -> Result<()> {
        if path.exists() {
            return Err(Error::Duplicate(format!("key file {}", path.display())));
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let tmp = path.with_extension(format!("key.{}.tmp", std::process::id()));
        {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                options.mode(0o600);
            }
            let mut file = options.open(&tmp)?;
            file.write_all(&self.document)?;
            file.sync_all()?;
        }
        fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn public_key_bytes(&self) -> &[u8] {
        &self.public_key
    }

    pub fn public_key_b64url(&self) -> &str {
        &self.public_key_b64
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn info(&self) -> IdentityInfo {
        IdentityInfo {
            algorithm: ALGORITHM.to_string(),
            public_key: self.public_key_b64.clone(),
            key_id: self.key_id.clone(),
        }
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.keypair.sign(message).as_ref().to_vec()
    }

    pub fn sign_event_hash(&self, event_hash: &str) -> String {
        let signature = self.sign(&event_signing_message(event_hash));
        b64url_encode(&signature)
    }
}

fn event_signing_message(event_hash: &str) -> Vec<u8> {
    let mut message = Vec::with_capacity(EVENT_DOMAIN.len() + event_hash.len());
    message.extend_from_slice(EVENT_DOMAIN);
    message.extend_from_slice(event_hash.as_bytes());
    message
}

fn manifest_signing_message(digest: &str) -> Vec<u8> {
    let hex = digest.strip_prefix("sha256:").unwrap_or(digest);
    let mut message = Vec::with_capacity(MANIFEST_DOMAIN.len() + hex.len());
    message.extend_from_slice(MANIFEST_DOMAIN);
    message.extend_from_slice(hex.as_bytes());
    message
}

pub fn verify_signature(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if public_key.len() != 32 || signature.len() != 64 {
        return false;
    }
    UnparsedPublicKey::new(&ED25519, public_key)
        .verify(message, signature)
        .is_ok()
}

/// Verify an event signature against an expected public key (base64url raw).
pub fn verify_event_signature(
    expected_public_key: &str,
    event_hash: &str,
    signature_b64: &str,
) -> bool {
    let Some(public_key) = b64url_decode(expected_public_key) else {
        return false;
    };
    let Some(signature) = b64url_decode(signature_b64) else {
        return false;
    };
    verify_signature(&public_key, &event_signing_message(event_hash), &signature)
}

pub fn key_id_for(public_key_b64: &str) -> Option<String> {
    let public_key = b64url_decode(public_key_b64)?;
    if public_key.len() != 32 {
        return None;
    }
    Some(format!("sha256:{}", sha256_hex(&public_key)))
}

pub fn manifest_digest(body: &Value) -> Result<String> {
    Ok(format!("sha256:{}", sha256_hex(&canonical_json(body)?)))
}

/// Wrap a JSON body in a self-describing signed envelope.
pub fn sign_manifest(body: &Value, identity: &Identity) -> Result<Value> {
    let digest = manifest_digest(body)?;
    let signature = identity.sign(&manifest_signing_message(&digest));
    Ok(json!({
        "format": MANIFEST_FORMAT,
        "body": body,
        "alg": ALGORITHM,
        "key": identity.public_key_b64url(),
        "key_id": identity.key_id(),
        "digest": digest,
        "sig": b64url_encode(&signature)
    }))
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct VerifiedManifest {
    pub key: String,
    pub key_id: String,
    pub digest: String,
}

/// Verify an envelope's digest and signature. When `expected_key` is given it
/// may be either the base64url public key or its `sha256:` key id.
pub fn verify_manifest(envelope: &Value, expected_key: Option<&str>) -> Result<VerifiedManifest> {
    let object = envelope
        .as_object()
        .ok_or_else(|| Error::Crypto("manifest envelope must be an object".into()))?;
    let text = |field: &str| -> Result<&str> {
        object
            .get(field)
            .and_then(Value::as_str)
            .ok_or_else(|| Error::Crypto(format!("manifest envelope missing {field}")))
    };
    if text("format")? != MANIFEST_FORMAT {
        return Err(Error::Crypto(format!(
            "unsupported manifest format: {}",
            text("format")?
        )));
    }
    if text("alg")? != ALGORITHM {
        return Err(Error::Crypto(format!(
            "unsupported manifest algorithm: {}",
            text("alg")?
        )));
    }
    let body = object
        .get("body")
        .ok_or_else(|| Error::Crypto("manifest envelope missing body".into()))?;
    let digest = text("digest")?;
    let key = text("key")?;
    let key_id = text("key_id")?;
    let sig = text("sig")?;
    let derived_key_id = key_id_for(key)
        .ok_or_else(|| Error::Crypto("manifest key is not an Ed25519 public key".into()))?;
    if derived_key_id != key_id {
        return Err(Error::Crypto("manifest key_id does not match key".into()));
    }
    if let Some(expected) = expected_key {
        if expected != key && expected != key_id {
            return Err(Error::Crypto(format!(
                "manifest signed by {key_id}, expected {expected}"
            )));
        }
    }
    let recomputed = manifest_digest(body)?;
    if recomputed != digest {
        return Err(Error::Crypto("manifest digest does not match body".into()));
    }
    let public_key = b64url_decode(key)
        .ok_or_else(|| Error::Crypto("manifest key is not valid base64url".into()))?;
    let signature = b64url_decode(sig)
        .ok_or_else(|| Error::Crypto("manifest signature is not valid base64url".into()))?;
    if !verify_signature(&public_key, &manifest_signing_message(digest), &signature) {
        return Err(Error::Crypto("manifest signature does not verify".into()));
    }
    Ok(VerifiedManifest {
        key: key.to_string(),
        key_id: key_id.to_string(),
        digest: digest.to_string(),
    })
}
