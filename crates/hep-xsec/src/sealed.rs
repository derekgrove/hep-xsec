//! Versioned JSON documents whose payload is pinned by its own SHA-256 digest: locks, ledgers,
//! and reweight plans.

use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;

use crate::error::{Result, XsecError};
use crate::util::sha256_hex;

/// How one kind of sealed document names itself in schemas, fields, and errors.
pub(crate) struct SealedFormat {
    pub noun: &'static str,
    pub schema: &'static str,
    pub digest_field: &'static str,
    pub invalid: fn(String) -> XsecError,
}

impl SealedFormat {
    /// Parse a document strictly. The caller must still check its schemas and its digest.
    ///
    /// A well-formed document is read in one pass. Any other is read again, step by step, to say
    /// what is wrong with it: both schema fields are checked before unknown fields are rejected,
    /// so a document from a newer version reports its unsupported schema.
    pub(crate) fn parse<T: DeserializeOwned>(&self, input: &str) -> Result<T> {
        if let Ok(document) = serde_json::from_str(input) {
            return Ok(document);
        }
        let noun = self.noun;
        let document: Value = serde_json::from_str(input)
            .map_err(|e| (self.invalid)(format!("invalid {noun} JSON: {e}")))?;
        let declared = |path| document.pointer(path).and_then(Value::as_str);
        self.check_schemas(
            declared("/schema").unwrap_or(self.schema),
            declared("/payload/schema").unwrap_or(self.schema),
        )?;
        serde_json::from_value(document)
            .map_err(|e| (self.invalid)(format!("strict {noun} JSON validation failed: {e}")))
    }

    pub(crate) fn check_schemas(&self, document: &str, payload: &str) -> Result<()> {
        self.check_schema("", document)?;
        self.check_schema(" payload", payload)
    }

    pub(crate) fn check_schema(&self, part: &str, declared: &str) -> Result<()> {
        if declared == self.schema {
            return Ok(());
        }
        Err((self.invalid)(format!(
            "unsupported {}{part} schema '{declared}', expected '{}'",
            self.noun, self.schema
        )))
    }

    pub(crate) fn check_digest(&self, declared: &str, payload: &impl Serialize) -> Result<()> {
        let recomputed = payload_digest(payload)?;
        if declared == recomputed {
            return Ok(());
        }
        Err((self.invalid)(format!(
            "{} mismatch: file declares {declared}, recomputed {recomputed}",
            self.digest_field
        )))
    }
}

/// SHA-256 of a payload's canonical JSON bytes.
pub(crate) fn payload_digest(payload: &impl Serialize) -> Result<String> {
    Ok(sha256_hex(&serde_json::to_vec(payload)?))
}

pub(crate) fn is_valid_sha256(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
