//! Hashing, tolerance, and number/CSV formatting helpers shared across the crate.

use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::fmt::Write as _;

use crate::error::{Result, XsecError};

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

/// First `chars` characters of a digest, for display.
pub(crate) fn digest_prefix(sha: &str, chars: usize) -> &str {
    let end = sha
        .char_indices()
        .nth(chars)
        .map_or(sha.len(), |(idx, _)| idx);
    &sha[..end]
}

pub(crate) fn short_hash(sha: &str) -> &str {
    digest_prefix(sha, 8)
}

/// Strip an ASCII `prefix` from `text`, ignoring case.
pub(crate) fn strip_prefix_ignore_case<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let (head, rest) = text.split_at_checked(prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then_some(rest)
}

/// Join the runs of characters that `keep` accepts with single underscores. Empty if there are none.
pub(crate) fn sanitize_token(raw: &str, keep: impl Fn(char) -> bool) -> String {
    let words: Vec<&str> = raw
        .split(|ch| !keep(ch))
        .filter(|word| !word.is_empty())
        .collect();
    words.join("_")
}

/// `base`, or the first free `base_2`, `base_3`, ... when `base` is taken.
pub(crate) fn unused_name(base: &str, is_taken: impl Fn(&str) -> bool) -> String {
    let mut name = base.to_string();
    let mut suffix = 2usize;
    while is_taken(&name) {
        name = format!("{base}_{suffix}");
        suffix += 1;
    }
    name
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

/// `base` to an integer power by repeated squaring. Unlike `f64::powi`, whose precision is
/// unspecified, this gives the same bits on every platform.
pub(crate) fn powi(base: f64, exp: i32) -> Result<f64> {
    if exp == 1 {
        return Ok(base);
    }
    if exp == 0 {
        return Ok(1.0);
    }
    if exp < 0 && base == 0.0 {
        return Err(XsecError::value(
            "factor_power",
            base,
            "cannot raise zero to a negative power",
        ));
    }
    let mut acc = 1.0_f64;
    let mut b = base;
    let mut e = exp.unsigned_abs();
    while e > 0 {
        if (e & 1) != 0 {
            acc *= b;
        }
        e >>= 1;
        if e > 0 {
            b *= b;
        }
    }
    let out = if exp < 0 { 1.0 / acc } else { acc };
    if !out.is_finite() {
        return Err(XsecError::value(
            "factor_power",
            out,
            "factor power overflowed finite f64 range",
        ));
    }
    Ok(out)
}
