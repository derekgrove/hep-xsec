//! `xsec-lock/0` lockfiles: the recorded normalization of every sample, and how it is verified.

mod build;
mod explain;
mod registry;

pub use build::{build_lock, lock_strict_checked, LockBuildResult, LockOptions};
pub use registry::{LookupOutcome, PackRegistry};

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::error::{Result, XsecError};
use crate::ledger::is_valid_sha256;
use crate::lint::SuppressedLint;
use crate::pack::Pack;
use crate::process::{AxisScale, InterpMethod, Order, Process, SourceEntry, SqrtSGeV};
use crate::sample::{BrTerm, MatchingScheme};
use crate::unc::TheoryUnc;
use crate::units::XsecUnit;
use crate::util::{agrees_within, sha256_hex};

pub(crate) const LOCK_SCHEMA: &str = "xsec-lock/0";

fn split_non_empty(text: &str, separator: char) -> Option<(&str, &str)> {
    text.split_once(separator)
        .filter(|(head, tail)| !head.is_empty() && !tail.is_empty())
}

/// Parse pinned `"pack@edition:slug"` syntax into `(pack_id, edition, slug)`.
pub(crate) fn parse_pinned_ref(query: &str) -> Option<(&str, &str, &str)> {
    let (head, slug) = split_non_empty(query, ':')?;
    let (pack_id, edition) = split_non_empty(head, '@')?;
    Some((pack_id, edition, slug))
}

/// Parse either `"pack@edition:slug"` or `"pack:slug@edition"` into `(pack_id, edition, slug)`.
pub(crate) fn parse_process_edition_ref(proc_ref: &str) -> Option<(&str, &str, &str)> {
    parse_pinned_ref(proc_ref).or_else(|| {
        let (canonical, edition) = proc_ref.rsplit_once('@')?;
        let (pack_id, slug) = split_non_empty(canonical, ':')?;
        (!edition.is_empty()).then_some((pack_id, edition, slug))
    })
}

/// Pinned pack license and content digest inside `LockPayload.packs`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockedPackRef {
    pub license: String,
    pub sha256: String,
}

impl LockedPackRef {
    pub fn new(license: impl Into<String>, sha256: impl Into<String>) -> Self {
        Self {
            license: license.into(),
            sha256: sha256.into(),
        }
    }
}

fn default_power_one() -> i32 {
    1
}

fn is_power_one(p: &i32) -> bool {
    *p == 1
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Self-explaining exact factor term persisted on [`LockedSample`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockedTerm {
    /// Factor role (`"anchor"`, `"br"`, `"filter_eff"`, `"multiplicity"`, `"k_factor"`, `"k_ew"`, `"override"`).
    pub role: String,
    /// Pinned `"pack@edition:slug"` or source tag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    pub value: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<XsecUnit>,
    #[serde(default = "default_power_one", skip_serializing_if = "is_power_one")]
    pub power: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locator: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub printed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matching: Option<MatchingScheme>,
}

impl LockedTerm {
    fn new(role: &str, reference: Option<String>, value: f64) -> Self {
        Self {
            role: role.to_string(),
            reference,
            value,
            unit: None,
            power: 1,
            locator: None,
            printed: None,
            matching: None,
        }
    }

    fn label(&self) -> &str {
        self.reference.as_deref().unwrap_or(&self.role)
    }
}

/// Exact factor decomposition recorded for a locked sample.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockedFactors {
    pub anchor_pb: f64,
    pub br: f64,
    pub filter_eff: f64,
    pub multiplicity: f64,
    pub k_factor: f64,
    pub k_ew: f64,
}

impl LockedFactors {
    fn product(&self) -> f64 {
        self.anchor_pb * self.br * self.filter_eff * self.multiplicity * self.k_factor * self.k_ew
    }
}

/// Exact unevaluated multiplicative factor recipe persisted on deferred off-node locked samples.
///
/// Stores zero transcendental-derived values so `xsec-lock/0` remains bit-identical across
/// platforms while allowing resolved exporters to reconstruct effective cross sections,
/// full factor breakdowns, `implied_k`, and combined uncertainties.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeferredRecipe {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub br: Vec<BrTerm>,
    pub filter_eff: f64,
    pub multiplicity: f64,
    pub k_factor: f64,
    pub k_ew: f64,
}

impl DeferredRecipe {
    fn scalars(&self) -> [(&'static str, f64); 4] {
        [
            ("filter_eff", self.filter_eff),
            ("multiplicity", self.multiplicity),
            ("k_factor", self.k_factor),
            ("k_ew", self.k_ew),
        ]
    }
}

/// Exact tabulated bracketing interval for one off-node 1D grid (zero transcendentals).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeferredBracket1D {
    pub reference: String,
    pub axis: String,
    pub scale: AxisScale,
    pub method: InterpMethod,
    pub query: f64,
    pub lo_x: f64,
    pub lo_val: f64,
    pub hi_x: f64,
    pub hi_val: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<XsecUnit>,
    #[serde(default = "default_power_one", skip_serializing_if = "is_power_one")]
    pub power: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locator: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_key: Option<String>,
}

/// Exact tabulated bracketing intervals for deferred off-node 1D grids (zero transcendentals).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeferredBrackets {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<DeferredBracket1D>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub brs: Vec<DeferredBracket1D>,
}

/// Locked sample entry inside `xsec-lock/0`.
///
/// Contains **no transcendental-derived numbers** (Decision 10.2): for exact/scalar samples
/// (and explicit user overrides), `xsec_pb` is exact with zero `libm` transcendentals. For
/// deferred off-node grid/BR bindings, `xsec_pb`/`factors`/`implied_k`/`unc` are omitted and
/// `deferred_recipe` + `deferred_brackets` record the exact unevaluated recipe and tabulated
/// bracketing knots so lock bytes stay bit-identical across every platform regardless of `libm`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockedSample {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dataset: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub campaign: Option<String>,
    pub sqrt_s_gev: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub order: Option<Order>,
    pub exact_node: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub signed: bool,
    pub params: BTreeMap<String, f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xsec_pb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generator_xsec_pb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub factors: Option<LockedFactors>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deferred_recipe: Option<DeferredRecipe>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deferred_brackets: Option<DeferredBrackets>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub terms: Vec<LockedTerm>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub implied_k: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unc: Option<TheoryUnc>,
    pub overridden: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub override_reason: Option<String>,
    pub refs: Vec<String>,
}

fn pow_factor(base: f64, exp: i32) -> Result<f64> {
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

/// Strictly resolve a pinned process reference (`pack@edition:slug` or `pack:slug@edition`)
/// against a [`PackRegistry`] with ZERO fallback to other mounted editions.
pub(crate) fn resolve_pinned_process_strict<'a>(
    proc_ref: &str,
    sqrt_s_gev: u32,
    registry: &'a PackRegistry,
) -> Result<(&'a Pack, &'a Process)> {
    let Some((pack_id, edition, slug)) = parse_process_edition_ref(proc_ref) else {
        return registry.resolve_process(proc_ref, SqrtSGeV::from_gev_unchecked(sqrt_s_gev));
    };
    let pack = registry.get_pack(pack_id, edition).ok_or_else(|| {
        XsecError::InvalidLock(format!(
            "locked process '{proc_ref}' requires pack '{pack_id}@{edition}', which is not mounted in registry"
        ))
    })?;
    let process = pack.find_process(slug, sqrt_s_gev).ok_or_else(|| {
        XsecError::InvalidLock(format!(
            "locked process '{proc_ref}' not found in mounted pack '{pack_id}@{edition}' at {} TeV",
            f64::from(sqrt_s_gev) / 1000.0
        ))
    })?;
    Ok((pack, process))
}

/// Canonical payload hashed to produce `lock_sha256`.
///
/// Every map is a `BTreeMap`, guaranteeing identical key ordering even if another crate in the
/// Cargo workspace enables `serde_json/preserve_order` (RFC Decision 10.3).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockPayload {
    pub schema: String,
    pub packs: BTreeMap<String, LockedPackRef>,
    pub samples: BTreeMap<String, LockedSample>,
    pub sources: BTreeMap<String, SourceEntry>,
    pub suppressed_lints: Vec<SuppressedLint>,
}

/// Complete `xsec-lock/0` file with deterministic SHA-256 over the canonical payload bytes.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockFile {
    pub schema: String,
    pub lock_sha256: String,
    pub payload: LockPayload,
    /// Optional non-hashed extension metadata outside `payload` (does not affect `lock_sha256`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub meta: BTreeMap<String, serde_json::Value>,
}

impl LockFile {
    /// Serialize the canonical payload bytes and compute its SHA-256 hex digest.
    pub fn from_payload(payload: LockPayload) -> Result<Self> {
        Ok(Self {
            schema: LOCK_SCHEMA.to_string(),
            lock_sha256: sha256_hex(&serde_json::to_vec(&payload)?),
            payload,
            meta: BTreeMap::new(),
        })
    }

    /// Deterministic compact canonical JSON bytes (stable across platforms and feature sets).
    pub fn to_canonical_json(&self) -> Result<String> {
        Ok(serde_json::to_string(self)?)
    }

    /// Pretty-printed deterministic JSON.
    pub fn to_pretty_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// Verify that EVERY `(pack@edition, LockedPackRef)` pinned in this lockfile is mounted in
    /// `registry` with an exact matching `content_sha256`.
    pub fn verify_lock_packs(&self, registry: &PackRegistry) -> Result<()> {
        for (pack_ed, pinned) in &self.payload.packs {
            let Some((pack_id, edition)) = split_non_empty(pack_ed, '@') else {
                return invalid(format!(
                    "malformed pack key '{pack_ed}' in lockfile (expected '<pack>@<edition>')"
                ));
            };
            let Some(pack) = registry.get_pack(pack_id, edition) else {
                return invalid(format!(
                    "lockfile pins pack '{pack_ed}', which is not mounted in registry"
                ));
            };
            if pack.content_sha256 != pinned.sha256 {
                return invalid(format!(
                    "pack '{pack_ed}' digest mismatch: lockfile pins {}, mounted pack has {}",
                    pinned.sha256, pack.content_sha256
                ));
            }
        }
        Ok(())
    }

    /// Parse and strictly verify a lockfile's schema, SHA-256 integrity, and semantic invariants.
    pub fn from_json_str(input: &str) -> Result<Self> {
        let val: serde_json::Value = serde_json::from_str(input)
            .map_err(|e| XsecError::InvalidLock(format!("invalid lock JSON: {e}")))?;

        // Check the schemas BEFORE strict `deny_unknown_fields` deserialization so future `/1`
        // schemas always report "unsupported lock schema" rather than "unknown field".
        for (what, path) in [("lock", "/schema"), ("lock payload", "/payload/schema")] {
            let schema = val.pointer(path).and_then(serde_json::Value::as_str);
            if let Some(schema) = schema.filter(|&schema| schema != LOCK_SCHEMA) {
                return invalid(format!(
                    "unsupported {what} schema '{schema}', expected '{LOCK_SCHEMA}'"
                ));
            }
        }

        let lock: Self = serde_json::from_value(val).map_err(|e| {
            XsecError::InvalidLock(format!("strict lock JSON validation failed: {e}"))
        })?;
        let expected = sha256_hex(&serde_json::to_vec(&lock.payload)?);
        if lock.lock_sha256 != expected {
            return invalid(format!(
                "lock_sha256 mismatch: file declares {}, recomputed {expected}",
                lock.lock_sha256
            ));
        }

        lock.payload.validate()?;
        Ok(lock)
    }
}

fn invalid<T>(reason: String) -> Result<T> {
    Err(XsecError::InvalidLock(reason))
}

/// Largest relative difference allowed between recorded numbers that must be equal.
const RECORDED_REL_TOL: f64 = 1e-12;

impl LockPayload {
    fn validate(&self) -> Result<()> {
        for (pack_ed, pinned) in &self.packs {
            if pinned.license.trim().is_empty() {
                return invalid(format!("pinned pack '{pack_ed}' has empty license"));
            }
            if !is_valid_sha256(&pinned.sha256) {
                return invalid(format!(
                    "pinned pack '{pack_ed}' has invalid sha256 '{}'",
                    pinned.sha256
                ));
            }
        }
        for (key, sample) in &self.samples {
            if sample.name.trim().is_empty() || sample.name != *key {
                return invalid(format!(
                    "sample map key '{key}' does not match sample.name '{}'",
                    sample.name
                ));
            }
            sample.validate()?;
        }
        Ok(())
    }
}

impl LockedSample {
    fn invalid(&self, reason: impl std::fmt::Display) -> Result<()> {
        invalid(format!("sample '{}' {reason}", self.name))
    }

    fn validate(&self) -> Result<()> {
        if !(50..=200_000).contains(&self.sqrt_s_gev) {
            return self.invalid(format_args!(
                "has out-of-range sqrt_s_gev={} (expected [50, 200000] GeV)",
                self.sqrt_s_gev
            ));
        }
        let signed = self.signed;
        let is_bad_xsec = |pb: f64| !pb.is_finite() || (!signed && pb <= 0.0);
        if let Some(pb) = self.xsec_pb.filter(|&pb| is_bad_xsec(pb)) {
            return self.invalid(format_args!("has invalid xsec_pb={pb} (signed={signed})"));
        }
        let optional = [
            ("generator_xsec_pb", self.generator_xsec_pb),
            ("implied_k", self.implied_k),
        ];
        for (field, value) in optional {
            if value.is_some_and(|value| !value.is_finite()) {
                return self.invalid(format_args!("has non-finite {field}"));
            }
        }
        if let Some((name, _)) = self.params.iter().find(|(_, value)| !value.is_finite()) {
            return self.invalid(format_args!("has non-finite parameter '{name}'"));
        }
        if let Some(unc) = &self.unc {
            if let Err(e) = unc.validate() {
                return invalid(format!("sample '{}': {e}", self.name));
            }
        }

        let is_bad_factor = |value: f64| !value.is_finite() || value <= 0.0;
        if let Some(factors) = &self.factors {
            if is_bad_xsec(factors.anchor_pb) {
                return self.invalid(format_args!(
                    "has invalid factors.anchor_pb={}",
                    factors.anchor_pb
                ));
            }
            let positive = [
                ("br", factors.br),
                ("filter_eff", factors.filter_eff),
                ("multiplicity", factors.multiplicity),
                ("k_factor", factors.k_factor),
                ("k_ew", factors.k_ew),
            ];
            for (field, value) in positive {
                if is_bad_factor(value) {
                    return self.invalid(format_args!("has invalid factors.{field}={value}"));
                }
            }
            if factors.filter_eff > 1.0 {
                return self.invalid(format_args!(
                    "has factors.filter_eff={} > 1.0",
                    factors.filter_eff
                ));
            }
        }
        if let Some(recipe) = &self.deferred_recipe {
            for (field, value) in recipe.scalars() {
                if is_bad_factor(value) || (field == "filter_eff" && value > 1.0) {
                    return self
                        .invalid(format_args!("has invalid deferred_recipe.{field}={value}"));
                }
            }
            for term in &recipe.br {
                if let BrTerm::Literal(literal) = term {
                    if is_bad_factor(literal.value) || literal.value > 1.0 {
                        return self.invalid(format_args!(
                            "has invalid deferred_recipe BR literal {}",
                            literal.value
                        ));
                    }
                }
            }
        }
        for term in &self.terms {
            let LockedTerm {
                role, value, power, ..
            } = term;
            if role.trim().is_empty() {
                return self.invalid("has term with empty role");
            }
            if *power == 0 {
                return self.invalid(format_args!("has term '{role}' with power=0"));
            }
            let is_xsec = matches!(role.as_str(), "anchor" | "override");
            if is_bad_factor(*value) && (!is_xsec || is_bad_xsec(*value)) {
                return self.invalid(format_args!("has invalid term '{role}' value={value}"));
            }
        }
        if let (Some(xsec_pb), false) = (self.xsec_pb, self.overridden) {
            self.check_products(xsec_pb)?;
        }
        if let Some(brackets) = &self.deferred_brackets {
            if let Some(bracket) = &brackets.process {
                self.check_bracket(bracket, signed)?;
            }
            for bracket in &brackets.brs {
                self.check_bracket(bracket, false)?;
            }
        }
        Ok(())
    }

    /// The recorded cross section must equal both its product of terms and its product of factors.
    fn check_products(&self, xsec_pb: f64) -> Result<()> {
        let agree = |a, b| agrees_within(a, b, RECORDED_REL_TOL);
        if self.terms.is_empty() {
            if self.process.is_some() {
                return self.invalid(
                    "is an exact non-overridden process sample with xsec_pb but empty terms",
                );
            }
        } else {
            let mut product = 1.0;
            for term in &self.terms {
                product *= pow_factor(term.value, term.power)?;
            }
            if !f64::is_finite(product) {
                return self.invalid("term product overflowed finite range");
            }
            if !agree(xsec_pb, product) {
                return self.invalid(format_args!(
                    "xsec_pb ({xsec_pb}) disagrees with product of terms ({product})"
                ));
            }
        }
        let Some(factors) = &self.factors else {
            return Ok(());
        };
        if let Some(anchor) = self.terms.iter().find(|term| term.role == "anchor") {
            if !agree(anchor.value, factors.anchor_pb) {
                return self.invalid(format_args!(
                    "anchor term ({}) disagrees with factors.anchor_pb ({})",
                    anchor.value, factors.anchor_pb
                ));
            }
        }
        let product = factors.product();
        if !product.is_finite() {
            return self.invalid("factors product overflowed finite range");
        }
        if !agree(xsec_pb, product) {
            return self.invalid(format_args!(
                "xsec_pb ({xsec_pb}) disagrees with product of factors ({product})"
            ));
        }
        Ok(())
    }

    fn check_bracket(&self, bracket: &DeferredBracket1D, allow_signed: bool) -> Result<()> {
        let &DeferredBracket1D {
            ref reference,
            ref axis,
            query,
            lo_x,
            hi_x,
            lo_val,
            hi_val,
            power,
            ..
        } = bracket;
        if axis.trim().is_empty() || reference.trim().is_empty() || power == 0 {
            return self.invalid("has malformed deferred bracket");
        }
        if ![query, lo_x, hi_x, lo_val, hi_val]
            .into_iter()
            .all(f64::is_finite)
        {
            return self.invalid(format_args!(
                "has non-finite values in deferred bracket '{reference}'"
            ));
        }
        if lo_x >= hi_x || query < lo_x || query > hi_x {
            return self.invalid(format_args!(
                "has invalid bracket bounds [{lo_x}, {hi_x}] for query {query}"
            ));
        }
        if !allow_signed && (lo_val <= 0.0 || hi_val <= 0.0) {
            return self.invalid(format_args!(
                "has non-positive bracket values in '{reference}'"
            ));
        }
        Ok(())
    }
}
