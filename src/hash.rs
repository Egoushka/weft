use sha2::{Digest, Sha256};
use std::fmt::Write as _;

/// Lowercase SHA-256 hex digest of bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        write!(&mut out, "{byte:02x}").expect("writing to a String cannot fail");
    }
    out
}

/// Prototype canonical JSON: ordered structs and serde_json's sorted maps.
/// Keel/v1's wire format uses RFC 8785; the kernel swaps in an RFC 8785
/// canonicalizer before content keys become an external contract.
pub fn canonical_json<T: serde::Serialize>(value: &T) -> crate::Result<Vec<u8>> {
    Ok(serde_json::to_vec(value)?)
}

pub fn is_hash_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

pub fn strip_sha256_prefix(value: &str) -> &str {
    value.strip_prefix("sha256:").unwrap_or(value)
}
