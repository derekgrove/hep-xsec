use crate::error::{Result, XsecError};
use crate::process::{EwOrder, Order, QcdOrder, ResumOrder};
use crate::util::sha256_hex;

pub mod genxsec;
mod pack_writer;
pub mod pmg;
pub mod susy_wg;
pub mod table;
pub mod xsdb;

pub use genxsec::GenXSecReport;
pub use pmg::{PmgDatabase, PmgKey, PmgRow};
pub use susy_wg::{
    import_susy_wg_json, import_susy_wg_json_with_meta, SusyPackOutput, SusyWgFormat,
};
pub use table::{
    audit_table_against_lock, audit_table_against_lock_full, audit_table_against_lock_resolved,
    check_table_str, TableAuditReport, TableAuditRow, TableAuditStatus, TableCheckReport,
    TableFinding, TableFormat, TableRow,
};
pub use xsdb::{campaign_matches, parse_xsdb_json, XsdbIssue, XsdbRecord, XsdbSanitizeReport};

type JsonObject = serde_json::Map<String, serde_json::Value>;

/// Default SPDX license identifier emitted by importers when the caller does not specify one.
///
/// Importers NEVER default to `"CC-BY-4.0"` because external experiment databases and generator
/// logs do not carry an implicit CC-BY-4.0 grant.
pub const DEFAULT_IMPORT_LICENSE: &str = "LicenseRef-Unspecified";

/// Provenance and licensing metadata attached to packs emitted by offline importers.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportMeta {
    pub license: String,
    pub input_file: String,
    pub input_sha256: String,
}

impl ImportMeta {
    /// Construct import metadata from a logical filename/label and raw input text,
    /// computing the deterministic lowercase hex SHA-256 digest and defaulting `license`
    /// to `"LicenseRef-Unspecified"`.
    pub fn from_content(input_file: impl Into<String>, raw: &str) -> Self {
        let input_file = input_file.into();
        let file = if input_file.trim().is_empty() {
            "<in-memory>".to_string()
        } else {
            input_file
        };
        Self {
            license: DEFAULT_IMPORT_LICENSE.to_string(),
            input_file: file,
            input_sha256: sha256_hex(raw.as_bytes()),
        }
    }

    /// Override the SPDX license expression emitted on the generated pack and source entry.
    pub fn with_license(mut self, license: impl Into<String>) -> Self {
        self.license = license.into();
        self
    }

    /// Construct fallback in-memory metadata from an already-computed SHA-256 digest.
    fn in_memory_from_sha256(sha256: Option<&str>) -> Self {
        Self {
            license: DEFAULT_IMPORT_LICENSE.to_string(),
            input_file: "<in-memory>".to_string(),
            input_sha256: sha256.map_or_else(|| sha256_hex(b""), str::to_string),
        }
    }
}

/// Reject import metadata that would leave a generated pack without provenance.
fn validate_import_meta(meta: &ImportMeta, format: &'static str) -> Result<()> {
    for (field, text) in [
        ("license", &meta.license),
        ("input_file", &meta.input_file),
        ("input_sha256", &meta.input_sha256),
    ] {
        if text.trim().is_empty() {
            return Err(XsecError::import(
                format,
                format!("import metadata {field} cannot be empty"),
            ));
        }
    }
    Ok(())
}

/// Convert an arbitrary token into a valid lowercase `xsec-pack/0` slug (`[a-z0-9][a-z0-9_.-]*`).
fn sanitize_slug(raw: &str, fallback_prefix: &str) -> String {
    let mut slug = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch.to_ascii_lowercase() {
            ch @ ('a'..='z' | '0'..='9' | '-' | '.') => slug.push(ch),
            // Every other character separates words; a run of separators becomes one underscore.
            _ if slug.ends_with('_') => {}
            _ => slug.push('_'),
        }
    }
    let slug = slug.trim_matches('_');
    match slug.as_bytes().first() {
        None => fallback_prefix.to_string(),
        Some(first) if first.is_ascii_alphanumeric() => slug.to_string(),
        Some(_) => format!("{fallback_prefix}_{slug}"),
    }
}

/// Parse a human perturbative order label (e.g. `"NNLO+NNLL"`, `"aNNLO+NNLL"`, `"NLO+NLL"`) into `Order`.
fn parse_order_label(label: &str) -> Order {
    let trimmed = label.trim();
    let lower = trimmed.to_ascii_lowercase();
    let has_any = |needles: &[&str]| needles.iter().any(|needle| lower.contains(needle));

    let approx = has_any(&["approx"])
        || (lower.starts_with('a') && !lower.starts_with("all") && has_any(&["lo"]));

    let qcd = if has_any(&["n3lo", "nnnlo"]) {
        Some(QcdOrder::N3lo)
    } else if has_any(&["nnlo"]) {
        Some(QcdOrder::Nnlo)
    } else if has_any(&["nlo"]) {
        Some(QcdOrder::Nlo)
    } else if has_any(&["lo"]) {
        Some(QcdOrder::Lo)
    } else {
        None
    };

    let resum = if has_any(&["n3ll", "nnnll"]) {
        Some(ResumOrder::N3ll)
    } else if has_any(&["nnll"]) {
        Some(ResumOrder::Nnll)
    } else if has_any(&["nll"]) {
        Some(ResumOrder::Nll)
    } else if has_any(&["+ll"]) || lower.ends_with(" ll") || lower == "ll" {
        Some(ResumOrder::Ll)
    } else {
        None
    };

    let ew = if has_any(&["nlo ew", "nlo_ew", "nloew"]) {
        Some(EwOrder::Nlo)
    } else if has_any(&["lo ew", "lo_ew", "loew"]) {
        Some(EwOrder::Lo)
    } else {
        None
    };

    let label = if trimmed.is_empty() {
        "unknown"
    } else {
        trimmed
    };
    Order {
        qcd,
        resum,
        ew,
        approx,
        label: label.to_string(),
    }
}

/// An `Order` that records only a label, for sources that name no perturbative order.
fn label_only_order(label: impl Into<String>) -> Order {
    Order {
        qcd: None,
        resum: None,
        ew: None,
        approx: false,
        label: label.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_meta_computes_sha256_and_defaults_to_unspecified_license() {
        let meta = ImportMeta::from_content("PMGxsecDB_mc23.txt", "hello");
        assert_eq!(meta.license, "LicenseRef-Unspecified");
        assert_ne!(meta.license, "CC-BY-4.0");
        assert_eq!(meta.input_file, "PMGxsecDB_mc23.txt");
        // Known SHA-256 of "hello".
        assert_eq!(
            meta.input_sha256,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );

        let custom = meta.with_license("CC0-1.0");
        assert_eq!(custom.license, "CC0-1.0");
    }
}
