//! Hashing, tolerance, and number/CSV formatting helpers shared across the crate.

use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::fmt::Write as _;

pub(crate) fn hex(digest: impl AsRef<[u8]>) -> String {
    let digest = digest.as_ref();
    let mut out = String::with_capacity(2 * digest.len());
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex(Sha256::digest(bytes))
}

/// First eight characters of a digest, for display.
pub(crate) fn short_hash(sha: &str) -> &str {
    let end = sha.char_indices().nth(8).map_or(sha.len(), |(idx, _)| idx);
    &sha[..end]
}

/// Map `-0.0` to `0.0` so no output ever prints a negative zero.
pub(crate) fn normalize_zero(value: f64) -> f64 {
    if value == 0.0 {
        0.0
    } else {
        value
    }
}

/// Drop trailing zeros after a decimal point, and the point itself when nothing follows it.
/// A value that rounded to `-0.00` becomes `0`.
pub(crate) fn trim_decimal_zeros(number: &str) -> &str {
    if !number.contains('.') {
        return number;
    }
    let trimmed = number.trim_end_matches('0');
    match trimmed.strip_suffix('.').unwrap_or(trimmed) {
        "-0" => "0",
        number => number,
    }
}

/// Shortest round-trip decimal that always reads back as a float (`13.0`, not `13`).
pub(crate) fn csv_f64(value: f64) -> String {
    let mut text = normalize_zero(value).to_string();
    if value.is_finite() && !text.contains('.') {
        text.push_str(".0");
    }
    text
}

/// RFC 4180 field; a leading `#` is quoted too, so readers never mistake a row for a comment.
pub(crate) fn csv_field(field: &str) -> Cow<'_, str> {
    if field.contains([',', '"', '\n', '\r']) || field.starts_with('#') {
        Cow::Owned(format!("\"{}\"", field.replace('"', "\"\"")))
    } else {
        Cow::Borrowed(field)
    }
}

/// Whether two values agree to a relative tolerance; `false` when either is not finite.
pub(crate) fn agrees_within(a: f64, b: f64, rel_tol: f64) -> bool {
    (a - b).abs() / a.abs().max(b.abs()).max(1e-30) <= rel_tol
}
