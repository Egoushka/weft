use crate::error::{Error, Result};
use crate::hash::{is_hash_hex, sha256_hex, strip_sha256_prefix};
use std::fs;
use std::path::{Path, PathBuf};

/// Filesystem content-addressed store: objects live at
/// `<root>/objects/<first two hex>/<full hex>`.
pub struct Cas {
    root: PathBuf,
}

impl Cas {
    pub fn new(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        fs::create_dir_all(root.join("objects"))?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn checked_hash(hash: &str) -> Result<String> {
        let hash = strip_sha256_prefix(hash);
        if !is_hash_hex(hash) {
            return Err(Error::InvalidInput(format!("not a sha256 hash: {hash}")));
        }
        Ok(hash.to_string())
    }

    fn path_for(&self, hash: &str) -> PathBuf {
        self.root.join("objects").join(&hash[..2]).join(hash)
    }

    /// Store bytes and return their lowercase SHA-256 hex. An existing object
    /// whose bytes no longer match its name is replaced atomically.
    pub fn put(&self, bytes: &[u8]) -> Result<String> {
        let hash = sha256_hex(bytes);
        let path = self.path_for(&hash);
        if fs::read(&path).is_ok_and(|existing| sha256_hex(&existing) == hash) {
            return Ok(hash);
        }
        let parent = path.parent().expect("object path has a parent");
        fs::create_dir_all(parent)?;
        let tmp = parent.join(format!(".{}.{}.tmp", hash, std::process::id()));
        fs::write(&tmp, bytes)?;
        fs::rename(&tmp, &path)?;
        Ok(hash)
    }

    pub fn has(&self, hash: &str) -> bool {
        Self::checked_hash(hash)
            .map(|h| self.path_for(&h).is_file())
            .unwrap_or(false)
    }

    pub fn get(&self, hash: &str) -> Result<Vec<u8>> {
        let hash = Self::checked_hash(hash)?;
        let path = self.path_for(&hash);
        match fs::read(&path) {
            Ok(bytes) => Ok(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(Error::UnknownHash(hash)),
            Err(e) => Err(Error::Io(e)),
        }
    }

    pub fn path(&self, hash: &str) -> Result<PathBuf> {
        let hash = Self::checked_hash(hash)?;
        Ok(self.path_for(&hash))
    }

    /// Re-read an object and prove its name still matches its bytes.
    pub fn verify(&self, hash: &str) -> Result<bool> {
        let hash = Self::checked_hash(hash)?;
        let bytes = self.get(&hash)?;
        Ok(sha256_hex(&bytes) == hash)
    }
}
