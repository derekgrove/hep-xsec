use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

use crate::error::{Result, XsecError};
use crate::glob::{CapturePattern, GlobPattern};
use crate::lint::{LintDiagnostic, LintReport, LintRule, SuppressedLint};
use crate::pack::Pack;
use crate::process::{
    BranchingRatio, ChargeConjugate, EvalResult, EwTreatment, IncludeKind, Order, Process,
    ProcessGrid, SourceEntry, SqrtSGeV,
};
use crate::sample::{AnalysisManifest, BrTerm, LintLevel, MatchingScheme, MonotonicityExpect};
use crate::unc::TheoryUnc;
use crate::units::CrossSection;

type PackEntryRef = (String, String, usize);
type ExclusiveSumKey = (String, u32, Option<String>, Option<String>);

/// In-memory registry of mounted `xsec-pack/0` packs with strict alias-uniqueness enforcement.
#[derive(Debug, Clone, Default)]
pub struct PackRegistry {
    packs: BTreeMap<(String, String), Pack>,
    /// Map `(canonical_id_string, sqrt_s_gev)` -> `(pack_id, edition, proc_index)`.
    process_index: BTreeMap<(String, u32), Vec<PackEntryRef>>,
    /// Map `(alias, sqrt_s_gev)` -> list of canonical IDs matching that alias.
    alias_index: BTreeMap<(String, u32), Vec<String>>,
    /// Map `canonical_br_id` -> `(pack_id, edition, br_index)`.
    br_index: BTreeMap<String, Vec<PackEntryRef>>,
}

impl PackRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Mount a validated `Pack` into the registry, checking for alias collisions across packs.
    pub fn mount(&mut self, pack: Pack) -> Result<()> {
        let pack_key = (pack.id.clone(), pack.edition.clone());
        if self.packs.contains_key(&pack_key) {
            return Err(XsecError::InvalidPack {
                pack: format!("{}@{}", pack.id, pack.edition),
                reason: "pack edition already mounted".to_string(),
            });
        }

        for (idx, proc) in pack.processes.iter().enumerate() {
            let cid = proc.id.to_string();
            let e = proc.sqrt_s.gev();
            self.process_index
                .entry((cid.clone(), e))
                .or_default()
                .push((pack.id.clone(), pack.edition.clone(), idx));

            for alias in &proc.aliases {
                let entry = self.alias_index.entry((alias.clone(), e)).or_default();
                if !entry.contains(&cid) {
                    entry.push(cid.clone());
                }
            }
        }

        for (idx, br) in pack.branching_ratios.iter().enumerate() {
            let cid = br.id.to_string();
            self.br_index.entry(cid).or_default().push((
                pack.id.clone(),
                pack.edition.clone(),
                idx,
            ));
        }

        self.packs.insert(pack_key, pack);
        Ok(())
    }

    /// Verify that no alias resolves to more than one process at the same center-of-mass energy.
    pub fn check_alias_uniqueness(&self) -> Result<()> {
        for ((alias, _e), candidates) in &self.alias_index {
            if candidates.len() > 1 {
                let mut sorted = candidates.clone();
                sorted.sort();
                return Err(XsecError::AmbiguousAlias {
                    alias: alias.clone(),
                    candidates: sorted,
                });
            }
        }
        Ok(())
    }

    pub fn mounted_packs(&self) -> impl Iterator<Item = &Pack> {
        self.packs.values()
    }

    /// Resolve a process by canonical ID (`pack:slug`) or unique namespaced alias at `sqrt_s`.
    pub fn resolve_process(&self, query: &str, sqrt_s: SqrtSGeV) -> Result<(&Pack, &Process)> {
        let e = sqrt_s.gev();

        // 1. Check direct canonical ID match.
        if let Some(hits) = self.process_index.get(&(query.to_string(), e)) {
            if hits.len() > 1 {
                let candidates: Vec<String> = hits
                    .iter()
                    .map(|(p, ed, _)| format!("{p}@{ed}:{query}"))
                    .collect();
                return Err(XsecError::AmbiguousMatch {
                    target: query.to_string(),
                    candidates,
                });
            }
            let (p, ed, idx) = &hits[0];
            let pack = &self.packs[&(p.clone(), ed.clone())];
            return Ok((pack, &pack.processes[*idx]));
        }

        // 2. Check alias match (ambiguous alias is ALWAYS a hard error listing candidates).
        if let Some(cids) = self.alias_index.get(&(query.to_string(), e)) {
            if cids.len() > 1 {
                let mut sorted = cids.clone();
                sorted.sort();
                return Err(XsecError::AmbiguousAlias {
                    alias: query.to_string(),
                    candidates: sorted,
                });
            }
            return self.resolve_process(&cids[0], sqrt_s);
        }

        Err(XsecError::UnknownProcess {
            query: query.to_string(),
            sqrt_s_gev: e,
        })
    }

    pub fn lookup(
        &self,
        query: &str,
        sqrt_s: SqrtSGeV,
        params: &BTreeMap<String, f64>,
    ) -> Result<LookupOutcome<'_>> {
        let (pack, proc) = self.resolve_process(query, sqrt_s)?;
        let eval = proc.evaluate(params)?;
        Ok(LookupOutcome {
            pack,
            process: proc,
            eval,
        })
    }

    pub fn resolve_br(&self, br_id: &str) -> Result<(&Pack, &BranchingRatio)> {
        let Some(hits) = self.br_index.get(br_id) else {
            return Err(XsecError::UnknownBranchingRatio {
                query: br_id.to_string(),
            });
        };
        if hits.len() > 1 {
            let candidates: Vec<String> = hits
                .iter()
                .map(|(p, ed, _)| format!("{p}@{ed}:{br_id}"))
                .collect();
            return Err(XsecError::AmbiguousMatch {
                target: br_id.to_string(),
                candidates,
            });
        }
        let (p, ed, idx) = &hits[0];
        let pack = &self.packs[&(p.clone(), ed.clone())];
        Ok((pack, &pack.branching_ratios[*idx]))
    }
}

/// Output of a direct process lookup against a `PackRegistry`.
#[derive(Debug, Clone)]
pub struct LookupOutcome<'a> {
    pub pack: &'a Pack,
    pub process: &'a Process,
    pub eval: EvalResult,
}

/// Options governing lock compilation and linting.
#[derive(Debug, Clone, Copy)]
pub struct LockOptions {
    /// Promote all `warn` diagnostics to `deny`.
    pub strict: bool,
    /// Acceptable `[min, max]` interval for `implied_k = sigma_eff / sigma_gen` (`XS008`).
    pub implied_k_bounds: (f64, f64),
    /// Relative tolerance for `declared_xsec_pb` verification (`XS002`).
    pub formula_rel_tol: f64,
}

impl Default for LockOptions {
    fn default() -> Self {
        Self {
            strict: false,
            implied_k_bounds: (0.5, 3.0),
            formula_rel_tol: 5e-3,
        }
    }
}

/// Exact factor decomposition recorded for a locked sample.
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

/// Exact unevaluated multiplicative factor recipe persisted on deferred off-node locked samples.
///
/// Stores zero transcendental-derived values so `xsec-lock/0` remains bit-identical across
/// platforms while allowing resolved exporters to reconstruct effective cross sections,
/// full factor breakdowns, `implied_k`, and combined uncertainties.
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

/// Locked sample entry inside `xsec-lock/0`.
///
/// Contains **no transcendental-derived numbers** (Decision 10.2): for exact/scalar samples
/// (and explicit user overrides), `xsec_pb` is exact with zero `libm` transcendentals. For
/// deferred off-node grid/BR bindings, `xsec_pb`/`factors`/`implied_k`/`unc` are omitted and
/// `deferred_recipe` records the exact unevaluated factor recipe so lock bytes stay bit-identical
/// across every platform regardless of `libm`.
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
    pub implied_k: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unc: Option<TheoryUnc>,
    pub overridden: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub override_reason: Option<String>,
    pub refs: Vec<String>,
}

/// Canonical payload hashed to produce `lock_sha256`.
///
/// Every map is a `BTreeMap`, guaranteeing identical key ordering even if another crate in the
/// Cargo workspace enables `serde_json/preserve_order` (RFC Decision 10.3).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockPayload {
    pub schema: String,
    pub packs: BTreeMap<String, String>,
    pub samples: BTreeMap<String, LockedSample>,
    pub sources: BTreeMap<String, SourceEntry>,
    pub suppressed_lints: Vec<SuppressedLint>,
}

/// Complete `xsec-lock/0` file with deterministic SHA-256 over the canonical payload bytes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockFile {
    pub schema: String,
    pub lock_sha256: String,
    pub payload: LockPayload,
}

impl LockFile {
    /// Serialize the canonical payload bytes and compute its SHA-256 hex digest.
    pub fn from_payload(payload: LockPayload) -> Result<Self> {
        let canonical_payload = serde_json::to_vec(&payload)?;
        let hash = sha256_hex(&canonical_payload);
        Ok(Self {
            schema: "xsec-lock/0".to_string(),
            lock_sha256: hash,
            payload,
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

    /// Parse and verify a lockfile's SHA-256 integrity.
    pub fn from_json_str(input: &str) -> Result<Self> {
        let lock: Self = serde_json::from_str(input)?;
        if lock.schema != "xsec-lock/0" {
            return Err(XsecError::InvalidLock(format!(
                "unsupported lock schema '{}', expected 'xsec-lock/0'",
                lock.schema
            )));
        }
        let expected = sha256_hex(&serde_json::to_vec(&lock.payload)?);
        if lock.lock_sha256 != expected {
            return Err(XsecError::InvalidLock(format!(
                "lock_sha256 mismatch: file declares {}, recomputed {expected}",
                lock.lock_sha256
            )));
        }
        Ok(lock)
    }
}

/// Result of compiling an `AnalysisManifest` against a `PackRegistry`.
#[derive(Debug, Clone)]
pub struct LockBuildResult {
    pub lock: LockFile,
    pub lint_report: LintReport,
}

/// Compile an `AnalysisManifest` into a deterministic `LockFile` while running all lint rules.
pub fn build_lock(
    manifest: &AnalysisManifest,
    registry: &PackRegistry,
    options: LockOptions,
) -> Result<LockBuildResult> {
    registry.check_alias_uniqueness()?;

    // Validate that every required pack declared in `manifest.packs` is mounted in `registry`.
    for req in &manifest.packs {
        let req_trimmed = req.trim();
        let matched = match req_trimmed.split_once('@') {
            Some((want_id, want_ed)) if !want_id.is_empty() && !want_ed.is_empty() => registry
                .mounted_packs()
                .any(|p| p.id == want_id && p.edition == want_ed),
            _ => !req_trimmed.is_empty() && registry.mounted_packs().any(|p| p.id == req_trimmed),
        };
        if !matched {
            let mounted: Vec<String> = registry
                .mounted_packs()
                .map(|p| format!("{}@{}", p.id, p.edition))
                .collect();
            return Err(XsecError::InvalidAnalysis(format!(
                "manifest declares required pack '{req}', which is not mounted in registry (mounted: [{}])",
                mounted.join(", ")
            )));
        }
    }

    let mut report = LintReport::default();

    // Parse routing globs once.
    let mut compiled_routes = Vec::with_capacity(manifest.routes.len());
    for route in &manifest.routes {
        let glob = GlobPattern::parse(&route.pattern).map_err(XsecError::InvalidAnalysis)?;
        compiled_routes.push((glob, route));
    }

    // Track packs and sources actually used by this analysis (avoiding unrelated pack pollution
    // and preserving multi-edition mounts such as Run 2 yr4 + Run 3 interim-2024).
    let mut used_packs: BTreeSet<(String, String)> = BTreeSet::new();
    let mut all_pack_sources: BTreeMap<String, SourceEntry> = BTreeMap::new();
    for pack in registry.mounted_packs() {
        for (k, v) in &pack.sources {
            all_pack_sources.insert(k.clone(), v.clone());
        }
    }
    let mut used_refs: BTreeSet<String> = BTreeSet::new();

    // Index overrides by sample name; check unused overrides at the end (`XS007`).
    let mut override_map: BTreeMap<&str, &crate::sample::OverrideSpec> = BTreeMap::new();
    for ov in &manifest.overrides {
        if override_map.insert(ov.sample.as_str(), ov).is_some() {
            return Err(XsecError::InvalidAnalysis(format!(
                "duplicate [[override]] for sample '{}'",
                ov.sample
            )));
        }
    }
    let mut used_overrides: BTreeSet<&str> = BTreeSet::new();

    // Cross-sample trackers for BR closure (`XS012`), partitions (`XS014`), mixed inputs (`XS016`).
    let mut locked_samples: BTreeMap<String, LockedSample> = BTreeMap::new();
    let mut seen_partitions: BTreeMap<(String, String), String> = BTreeMap::new();
    let mut pdf_schemes: BTreeSet<String> = BTreeSet::new();
    let mut mtop_values: BTreeSet<i64> = BTreeSet::new();
    let mut exclusive_sums_by_proc: BTreeMap<ExclusiveSumKey, (f64, f64)> = BTreeMap::new();
    let mut resolved_xsec_for_family: BTreeMap<String, f64> = BTreeMap::new();

    for sample in &manifest.samples {
        if locked_samples.contains_key(&sample.name) {
            return Err(XsecError::InvalidAnalysis(format!(
                "duplicate sample name '{}'",
                sample.name
            )));
        }

        let mut used_suppressions: BTreeSet<usize> = BTreeSet::new();
        let sqrt_s_tev = sample
            .sqrt_s_tev
            .or(manifest.defaults.sqrt_s_tev)
            .ok_or_else(|| {
                XsecError::InvalidAnalysis(format!(
                    "sample '{}' has no sqrt_s_tev and manifest has no [defaults].sqrt_s_tev",
                    sample.name
                ))
            })?;
        let sqrt_s = SqrtSGeV::from_tev(sqrt_s_tev)?;

        // Empirical routing check (`XS004`) if sample did not specify an explicit process.
        let mut effective_process = sample.process.clone();
        let mut effective_params = manifest.defaults.params.clone();
        for (k, &v) in &sample.params {
            effective_params.insert(k.clone(), v);
        }

        if effective_process.is_none() && !compiled_routes.is_empty() {
            let match_target = sample.dataset.as_deref().unwrap_or(&sample.name);
            let mut exact_hits = Vec::new();
            let mut glob_hits = Vec::new();
            for (glob, route) in &compiled_routes {
                if glob.matches(match_target) || glob.matches(&sample.name) {
                    if glob.is_exact() {
                        exact_hits.push(*route);
                    } else {
                        glob_hits.push(*route);
                    }
                }
            }
            if exact_hits.len() > 1 {
                let cands: Vec<String> = exact_hits
                    .iter()
                    .map(|r| format!("{} -> {}", r.pattern, r.process))
                    .collect();
                emit_lint_with_tracking(
                    &mut report,
                    LintRule::RoutingAmbiguity,
                    Some(&sample.name),
                    &manifest.lint,
                    &sample.allow_lints,
                    &mut used_suppressions,
                    options.strict,
                    false,
                    format!(
                        "multiple exact routing rules matched sample '{}': {:?}",
                        sample.name, cands
                    ),
                );
            } else if exact_hits.len() == 1 {
                let r = exact_hits[0];
                effective_process = Some(r.process.clone());
                for (k, &v) in &r.params {
                    effective_params.entry(k.clone()).or_insert(v);
                }
            } else if glob_hits.len() > 1 {
                let cands: Vec<String> = glob_hits
                    .iter()
                    .map(|r| format!("{} -> {}", r.pattern, r.process))
                    .collect();
                emit_lint_with_tracking(
                    &mut report,
                    LintRule::RoutingAmbiguity,
                    Some(&sample.name),
                    &manifest.lint,
                    &sample.allow_lints,
                    &mut used_suppressions,
                    options.strict,
                    false,
                    format!(
                        "multiple glob routing rules matched sample '{}': {:?}",
                        sample.name, cands
                    ),
                );
            } else if glob_hits.len() == 1 {
                let r = glob_hits[0];
                effective_process = Some(r.process.clone());
                for (k, &v) in &r.params {
                    effective_params.entry(k.clone()).or_insert(v);
                }
            }
        }

        // Partition overlap check (`XS014`).
        if let (Some(part), Some(reg)) = (&sample.partition, &sample.region) {
            if let Some(prev) =
                seen_partitions.insert((part.clone(), reg.clone()), sample.name.clone())
            {
                emit_lint_with_tracking(
                    &mut report,
                    LintRule::DatasetOverlapDoubleCount,
                    Some(&sample.name),
                    &manifest.lint,
                    &sample.allow_lints,
                    &mut used_suppressions,
                    options.strict,
                    false,
                    format!(
                        "sample '{}' duplicates declared partition ('{}', '{}') already covered by '{}'",
                        sample.name, part, reg, prev
                    ),
                );
            }
        }

        // Charge-conjugate info lint (`XS015`) driven strictly by the `cc` field.
        if sample.cc == Some(ChargeConjugate::Excluded) {
            emit_lint_with_tracking(
                &mut report,
                LintRule::MissingChargeConjugate,
                Some(&sample.name),
                &manifest.lint,
                &sample.allow_lints,
                &mut used_suppressions,
                options.strict,
                false,
                format!(
                    "sample '{}' declares cc='excluded'; ensure conjugate partner sample is present",
                    sample.name
                ),
            );
        }

        // Validate generator witness if provided (`XS009` raw LHE check).
        let gen_xsec: Option<CrossSection> = match &sample.generator {
            Some(gw) => {
                if gw.lhe_level && gw.matching != MatchingScheme::None {
                    emit_lint_with_tracking(
                        &mut report,
                        LintRule::RawLheNormalization,
                        Some(&sample.name),
                        &manifest.lint,
                        &sample.allow_lints,
                        &mut used_suppressions,
                        options.strict,
                        true, // always deny when matching != none!
                        format!(
                            "sample '{}' uses LHE-level cross section with matching={:?}; post-matching cross section is required",
                            sample.name, gw.matching
                        ),
                    );
                }
                match gw.cross_section() {
                    Ok(xs) => Some(xs),
                    Err(XsecError::NonPositiveCrossSection { value, unit }) => {
                        emit_lint_with_tracking(
                            &mut report,
                            LintRule::ZeroOrNonFiniteXsec,
                            Some(&sample.name),
                            &manifest.lint,
                            &sample.allow_lints,
                            &mut used_suppressions,
                            options.strict,
                            false,
                            format!(
                                "sample '{}' has non-positive generator cross section {value} {unit}",
                                sample.name
                            ),
                        );
                        None
                    }
                    Err(e) => return Err(e),
                }
            }
            None => {
                emit_lint_with_tracking(
                    &mut report,
                    LintRule::ProvenanceIncomplete,
                    Some(&sample.name),
                    &manifest.lint,
                    &sample.allow_lints,
                    &mut used_suppressions,
                    options.strict,
                    false,
                    format!(
                        "sample '{}' has no independent generator witness (cannot check implied_k)",
                        sample.name
                    ),
                );
                None
            }
        };

        // Resolve branching ratio product, uncertainties (scaling repeated identical refs linearly
        // for 100% self-correlation, e.g. BR^2 -> 2 * dBR/BR), exactness, and axis parameters.
        let mut br_product = 1.0f64;
        let mut all_br_exact = true;
        let mut br_axis_names: BTreeSet<String> = BTreeSet::new();
        let mut br_ref_uncs: BTreeMap<String, (TheoryUnc, usize)> = BTreeMap::new();
        let mut refs: BTreeSet<String> = BTreeSet::new();
        for term in &sample.br {
            match term {
                BrTerm::Ref(br_id) => {
                    let (br_pack, br_rec) = registry.resolve_br(br_id)?;
                    used_packs.insert((br_pack.id.clone(), br_pack.edition.clone()));
                    if let Some(ax) = br_rec.axis_name() {
                        br_axis_names.insert(ax.to_string());
                    }
                    let (v, u, is_exact) = br_rec.evaluate_exact(&effective_params)?;
                    if !is_exact {
                        all_br_exact = false;
                    }
                    br_product *= v;
                    let canonical_key = format!("{}@{}", br_rec.id, br_pack.edition);
                    br_ref_uncs
                        .entry(canonical_key)
                        .and_modify(|(_, count)| *count += 1)
                        .or_insert((u, 1));
                    refs.insert(br_rec.source.clone());
                }
                BrTerm::Literal(lit) => {
                    if !lit.value.is_finite() || lit.value <= 0.0 || lit.value > 1.0 {
                        return Err(XsecError::InvalidValue {
                            field: "br",
                            value: lit.value,
                            reason: "branching ratio must be in (0, 1]",
                        });
                    }
                    br_product *= lit.value;
                    refs.insert(lit.source.clone());
                }
            }
        }
        let mut br_uncs: Vec<TheoryUnc> = Vec::with_capacity(br_ref_uncs.len());
        for (u, count) in br_ref_uncs.into_values() {
            if count > 1 {
                br_uncs.push(u.scale_linear(count as f64)?);
            } else {
                br_uncs.push(u);
            }
        }
        let has_applied_br = !sample.br.is_empty();
        let filter_eff = sample.filter_eff.unwrap_or(1.0);
        if !filter_eff.is_finite() || filter_eff <= 0.0 || filter_eff > 1.0 {
            return Err(XsecError::InvalidValue {
                field: "filter_eff",
                value: filter_eff,
                reason: "must be finite and in (0, 1]",
            });
        }
        let has_applied_filter = sample.filter_eff.is_some();
        let multiplicity = sample.multiplicity.unwrap_or(1.0);
        if !multiplicity.is_finite() || multiplicity <= 0.0 {
            return Err(XsecError::InvalidValue {
                field: "multiplicity",
                value: multiplicity,
                reason: "must be finite and > 0",
            });
        }
        let has_applied_mult = sample.multiplicity.is_some();
        let k_factor = sample.k_factor.unwrap_or(1.0);
        if !k_factor.is_finite() || k_factor <= 0.0 {
            return Err(XsecError::InvalidValue {
                field: "k_factor",
                value: k_factor,
                reason: "must be finite and > 0",
            });
        }
        let has_applied_k = sample.k_factor.is_some();
        let k_ew = sample.k_ew.unwrap_or(1.0);
        if !k_ew.is_finite() || k_ew <= 0.0 {
            return Err(XsecError::InvalidValue {
                field: "k_ew",
                value: k_ew,
                reason: "must be finite and > 0",
            });
        }
        let has_applied_k_ew = sample.k_ew.is_some();

        // Evaluate either Theory-Anchored or Generator-Anchored binding.
        let (
            bound_proc_id,
            bound_order,
            base_exact_node,
            used_params,
            anchor_xsec,
            anchor_unc,
            baked_includes,
            proc_ew,
        ) = if let Some(proc_query) = &effective_process {
            // Theory-anchored binding: k_factor is NOT an independent input!
            if has_applied_k {
                emit_lint_with_tracking(
                    &mut report,
                    LintRule::DoubleCountedFactor,
                    Some(&sample.name),
                    &manifest.lint,
                    &sample.allow_lints,
                    &mut used_suppressions,
                    options.strict,
                    false,
                    format!(
                        "sample '{}' is theory-anchored to '{}' and also specifies k_factor={}; k is derived, not applied to a theory anchor",
                        sample.name, proc_query, k_factor
                    ),
                );
            }

            // Look up process at sample's sqrt_s; if missing at that sqrt_s, check if it exists at another sqrt_s -> XS005!
            let (pack, proc) = match registry.resolve_process(proc_query, sqrt_s) {
                Ok(found) => found,
                Err(XsecError::UnknownProcess { .. }) => {
                    // Check whether process exists at a different energy to emit XS005 ENERGY_MISMATCH cleanly.
                    let other_e = registry
                        .mounted_packs()
                        .flat_map(|p| p.processes.iter())
                        .find(|p| {
                            p.id.to_string() == *proc_query
                                || p.aliases.iter().any(|a| a == proc_query)
                        })
                        .map(|p| p.sqrt_s);
                    if let Some(found_e) = other_e {
                        emit_lint_with_tracking(
                            &mut report,
                            LintRule::EnergyMismatch,
                            Some(&sample.name),
                            &manifest.lint,
                            &sample.allow_lints,
                            &mut used_suppressions,
                            options.strict,
                            false,
                            format!(
                                "sample '{}' requests sqrt_s={} TeV, but process '{}' is tabulated at {} TeV",
                                sample.name,
                                sqrt_s.tev(),
                                proc_query,
                                found_e.tev()
                            ),
                        );
                        continue;
                    }
                    return Err(XsecError::UnknownProcess {
                        query: proc_query.clone(),
                        sqrt_s_gev: sqrt_s.gev(),
                    });
                }
                Err(e) => return Err(e),
            };

            used_packs.insert((pack.id.clone(), pack.edition.clone()));
            if let Some(pdf) = &proc.inputs.pdf {
                pdf_schemes.insert(pdf.clone());
            }
            if let Some(mt) = proc.inputs.m_top {
                mtop_values.insert(libm::round(mt * 1000.0) as i64);
            }
            refs.insert(proc.source.clone());

            // Restrict params to the process's actual axes (leaving Higgs m_h required with no silent default).
            let mut proc_params = BTreeMap::new();
            for axis_name in proc.axis_names() {
                if let Some(&v) = effective_params.get(axis_name) {
                    proc_params.insert(axis_name.to_string(), v);
                }
            }
            let eval = proc.evaluate(&proc_params)?;
            let baked: BTreeSet<IncludeKind> = proc.includes.iter().map(|t| t.kind).collect();

            if has_applied_br {
                let entry = exclusive_sums_by_proc
                    .entry((
                        proc.id.to_string(),
                        sqrt_s.gev(),
                        sample.campaign.clone(),
                        sample.partition.clone(),
                    ))
                    .or_insert((0.0, eval.xsec.pb()));
                entry.0 += eval.xsec.pb() * br_product * filter_eff * multiplicity;
            }

            let mut stored_params = proc_params;
            for ax in &br_axis_names {
                if let Some(&v) = effective_params.get(ax) {
                    stored_params.insert(ax.clone(), v);
                }
            }
            let proc_exact = eval.exact_node || matches!(proc.grid, ProcessGrid::Scalar(_));

            (
                Some(format!("{}@{}", proc.id, pack.edition)),
                Some(proc.order.clone()),
                proc_exact && all_br_exact,
                stored_params,
                Some(eval.xsec),
                Some(eval.unc),
                baked,
                proc.ew,
            )
        } else if let Some(gw) = &sample.generator {
            refs.insert(gw.source.clone());
            let baked: BTreeSet<IncludeKind> = gw.includes.iter().map(|t| t.kind).collect();
            let ew_treat = if baked.contains(&IncludeKind::Ew) {
                EwTreatment::IncludedMultiplicative
            } else {
                EwTreatment::None
            };
            let mut stored_params = BTreeMap::new();
            for ax in &br_axis_names {
                if let Some(&v) = effective_params.get(ax) {
                    stored_params.insert(ax.clone(), v);
                }
            }
            (
                None,
                None,
                all_br_exact,
                stored_params,
                gen_xsec,
                None,
                baked,
                ew_treat,
            )
        } else {
            return Err(XsecError::InvalidAnalysis(format!(
                "sample '{}' must specify either a theory 'process' (or matching [[route]]) or a 'generator' anchor",
                sample.name
            )));
        };

        // Double-counting matrix (`XS003`): check every applied factor against `includes` and `ew`.
        let check_pairs = [
            (has_applied_br, IncludeKind::Br, "br"),
            (has_applied_filter, IncludeKind::FilterEff, "filter_eff"),
            (has_applied_mult, IncludeKind::Multiplicity, "multiplicity"),
            (has_applied_k, IncludeKind::KFactor, "k_factor"),
            (has_applied_k_ew, IncludeKind::Ew, "k_ew"),
        ];
        for (applied, kind, label) in check_pairs {
            if applied && baked_includes.contains(&kind) {
                emit_lint_with_tracking(
                    &mut report,
                    LintRule::DoubleCountedFactor,
                    Some(&sample.name),
                    &manifest.lint,
                    &sample.allow_lints,
                    &mut used_suppressions,
                    options.strict,
                    false,
                    format!(
                        "sample '{}' applies '{label}', which is already declared in anchor's includes",
                        sample.name
                    ),
                );
            }
        }
        if has_applied_k_ew
            && proc_ew != EwTreatment::None
            && !baked_includes.contains(&IncludeKind::Ew)
        {
            emit_lint_with_tracking(
                &mut report,
                LintRule::DoubleCountedFactor,
                Some(&sample.name),
                &manifest.lint,
                &sample.allow_lints,
                &mut used_suppressions,
                options.strict,
                false,
                format!(
                    "sample '{}' applies k_ew={}, but anchor process already declares ew={:?}",
                    sample.name, k_ew, proc_ew
                ),
            );
        }

        // Compute effective cross section and check overrides (`XS006`), declared check (`XS002`), and witness (`XS008`).
        let mut final_xsec = anchor_xsec
            .map(|ax| ax.checked_scale(br_product * filter_eff * multiplicity * k_factor * k_ew))
            .transpose()?;

        let mut overridden = false;
        let mut override_reason = None;
        if let Some(ov) = override_map.get(sample.name.as_str()) {
            used_overrides.insert(sample.name.as_str());
            if let Some(exp) = &ov.expect {
                let expected_xs = exp.cross_section()?;
                if let Some(base_xs) = final_xsec {
                    let rel_diff =
                        (base_xs.pb() - expected_xs.pb()).abs() / expected_xs.pb().abs().max(1e-30);
                    if rel_diff > ov.expect_rel_tol {
                        emit_lint_with_tracking(
                            &mut report,
                            LintRule::OverrideBaseDrift,
                            Some(&sample.name),
                            &manifest.lint,
                            &sample.allow_lints,
                            &mut used_suppressions,
                            options.strict,
                            false,
                            format!(
                                "override for '{}' expected base {} pb, but resolved {} pb (rel_diff={:.3e})",
                                sample.name,
                                expected_xs.pb(),
                                base_xs.pb(),
                                rel_diff
                            ),
                        );
                    }
                }
            }
            final_xsec = Some(ov.set.cross_section()?);
            overridden = true;
            override_reason = Some(ov.reason.clone());
            refs.insert(ov.source.clone());
        }

        if let (Some(decl_pb), Some(calc_xs)) = (sample.declared_xsec_pb, final_xsec) {
            let rel_diff = (calc_xs.pb() - decl_pb).abs() / decl_pb.abs().max(1e-30);
            if rel_diff > options.formula_rel_tol {
                emit_lint_with_tracking(
                    &mut report,
                    LintRule::FormulaValueMismatch,
                    Some(&sample.name),
                    &manifest.lint,
                    &sample.allow_lints,
                    &mut used_suppressions,
                    options.strict,
                    false,
                    format!(
                        "sample '{}' declared_xsec_pb={decl_pb} disagrees with evaluated {} pb (rel_diff={:.4})",
                        sample.name,
                        calc_xs.pb(),
                        rel_diff
                    ),
                );
            }
        }

        let implied_k = match (final_xsec, gen_xsec) {
            (Some(eff), Some(gen)) if gen.pb() != 0.0 => {
                let ik = eff.pb() / gen.pb();
                let (lo, hi) = options.implied_k_bounds;
                if !overridden && (ik < lo || ik > hi) {
                    emit_lint_with_tracking(
                        &mut report,
                        LintRule::ImpliedKImplausible,
                        Some(&sample.name),
                        &manifest.lint,
                        &sample.allow_lints,
                        &mut used_suppressions,
                        options.strict,
                        false,
                        format!(
                            "sample '{}' has implausible implied_k = {:.4} (effective={} pb vs generator witness={} pb; expected within [{}, {}])",
                            sample.name,
                            ik,
                            eff.pb(),
                            gen.pb(),
                            lo,
                            hi
                        ),
                    );
                    if is_likely_unit_slip(ik) {
                        emit_lint_with_tracking(
                            &mut report,
                            LintRule::UnitSanity,
                            Some(&sample.name),
                            &manifest.lint,
                            &sample.allow_lints,
                            &mut used_suppressions,
                            options.strict,
                            false,
                            format!(
                                "sample '{}' has implied_k = {:.4e}, suspiciously close to an SI unit factor (pb/fb/nb/mb slip?)",
                                sample.name, ik
                            ),
                        );
                    }
                }
                Some(ik)
            }
            _ => None,
        };

        // Unit sanity check (`XS011`) for unphysically large LHC cross sections (> 100 mb = 1e11 pb).
        if let Some(eff) = final_xsec {
            if eff.pb().abs() > 1.0e11 {
                emit_lint_with_tracking(
                    &mut report,
                    LintRule::UnitSanity,
                    Some(&sample.name),
                    &manifest.lint,
                    &sample.allow_lints,
                    &mut used_suppressions,
                    options.strict,
                    false,
                    format!(
                        "sample '{}' effective cross section {:.4e} pb exceeds total pp inelastic cross section (~1e11 pb); check units",
                        sample.name,
                        eff.pb()
                    ),
                );
            }
        }

        // Combine uncertainties across anchor + BRs (independent quadrature; repeated BRs already scaled linearly).
        let combined_unc = combine_anchor_and_br_uncs(anchor_unc, &br_uncs)?;

        // Warn on unused inline suppressions (`XS018`).
        for (idx, sup) in sample.allow_lints.iter().enumerate() {
            if !used_suppressions.contains(&idx) {
                emit_lint(
                    &mut report,
                    LintRule::UnusedSuppression,
                    Some(&sample.name),
                    &manifest.lint,
                    &[],
                    options.strict,
                    false,
                    format!(
                        "unused lint suppression for rule '{}' on sample '{}'",
                        sup.rule, sample.name
                    ),
                );
            }
        }

        if let Some(xs) = final_xsec {
            resolved_xsec_for_family.insert(sample.name.clone(), xs.pb());
        }

        // Decision 10.2: store exact xsec_pb/factors/unc only when zero transcendentals enter the lock!
        // - Overridden samples store the exact user override literal (`exact_node = true`, `deferred_recipe = None`);
        //   if the underlying base process/BR was off-node, omit `factors` and `unc` so zero `libm` floats enter.
        // - Non-overridden off-node samples omit `xsec_pb`, `factors`, `implied_k`, and `unc`, storing `deferred_recipe`.
        let (
            stored_exact_node,
            stored_xsec_pb,
            stored_factors,
            stored_deferred_recipe,
            stored_implied_k,
            stored_unc,
        ) = if overridden {
            (
                true,
                final_xsec.map(|x| x.pb()),
                if base_exact_node {
                    anchor_xsec.map(|ax| LockedFactors {
                        anchor_pb: ax.pb(),
                        br: br_product,
                        filter_eff,
                        multiplicity,
                        k_factor,
                        k_ew,
                    })
                } else {
                    None
                },
                None,
                implied_k,
                if base_exact_node { combined_unc } else { None },
            )
        } else if base_exact_node {
            (
                true,
                final_xsec.map(|x| x.pb()),
                anchor_xsec.map(|ax| LockedFactors {
                    anchor_pb: ax.pb(),
                    br: br_product,
                    filter_eff,
                    multiplicity,
                    k_factor,
                    k_ew,
                }),
                None,
                implied_k,
                combined_unc,
            )
        } else {
            (
                false,
                None,
                None,
                Some(DeferredRecipe {
                    br: sample.br.clone(),
                    filter_eff,
                    multiplicity,
                    k_factor,
                    k_ew,
                }),
                None,
                None,
            )
        };

        for r in &refs {
            used_refs.insert(r.clone());
        }

        locked_samples.insert(
            sample.name.clone(),
            LockedSample {
                name: sample.name.clone(),
                dataset: sample.dataset.clone(),
                campaign: sample.campaign.clone(),
                sqrt_s_gev: sqrt_s.gev(),
                process: bound_proc_id,
                order: bound_order,
                exact_node: stored_exact_node,
                params: used_params,
                xsec_pb: stored_xsec_pb,
                generator_xsec_pb: gen_xsec.map(|g| g.pb()),
                factors: stored_factors,
                deferred_recipe: stored_deferred_recipe,
                implied_k: stored_implied_k,
                unc: stored_unc,
                overridden,
                override_reason,
                refs: refs.into_iter().collect(),
            },
        );
    }

    // Check unused overrides (`XS007`).
    for ov in &manifest.overrides {
        if !used_overrides.contains(ov.sample.as_str()) {
            emit_lint(
                &mut report,
                LintRule::UnusedOverride,
                Some(&ov.sample),
                &manifest.lint,
                &[],
                options.strict,
                false,
                format!(
                    "[[override]] targets unknown sample '{}' (matches no [[sample]] entry)",
                    ov.sample
                ),
            );
        }
    }

    // Check BR closure (`XS012`), scoped per (process, sqrt_s, campaign, partition).
    for ((proc_id, e, campaign, partition), (sum_excl, inclusive)) in exclusive_sums_by_proc {
        if sum_excl > inclusive * 1.005 {
            let mut scope_parts = Vec::new();
            if let Some(c) = campaign {
                scope_parts.push(format!("campaign={c}"));
            }
            if let Some(p) = partition {
                scope_parts.push(format!("partition={p}"));
            }
            let scope = if scope_parts.is_empty() {
                String::new()
            } else {
                format!(", {}", scope_parts.join(", "))
            };
            emit_lint(
                &mut report,
                LintRule::BrClosure,
                None,
                &manifest.lint,
                &[],
                options.strict,
                false,
                format!(
                    "exclusive samples bound to '{proc_id}' ({} TeV{scope}) sum to {sum_excl:.4} pb, exceeding inclusive {inclusive:.4} pb",
                    f64::from(e) / 1000.0
                ),
            );
        }
    }

    // Check opt-in `[[family]]` monotonicity (`XS013`).
    for fam in &manifest.families {
        let pat = CapturePattern::parse(&fam.pattern).map_err(XsecError::InvalidAnalysis)?;
        let mut members: Vec<(f64, &str, f64)> = Vec::new();
        for (sname, &xs_pb) in &resolved_xsec_for_family {
            if let Some(caps) = pat.capture(sname) {
                if let Some(ord_str) = caps.get(&fam.ordered_by) {
                    if let Ok(ord_val) = ord_str.parse::<f64>() {
                        members.push((ord_val, sname.as_str(), xs_pb));
                    }
                }
            }
        }
        members.sort_by(|a, b| a.0.total_cmp(&b.0));
        for pair in members.windows(2) {
            let (x0, n0, s0) = pair[0];
            let (x1, n1, s1) = pair[1];
            let violated = match fam.expect {
                MonotonicityExpect::Decreasing => s1 > s0,
                MonotonicityExpect::Increasing => s1 < s0,
            };
            if violated {
                emit_lint(
                    &mut report,
                    LintRule::MonotonicityOutlier,
                    Some(n1),
                    &manifest.lint,
                    &[],
                    options.strict,
                    false,
                    format!(
                        "family '{}' expected {:?} cross section along '{}': '{n0}' ({x0} -> {s0} pb) followed by '{n1}' ({x1} -> {s1} pb)",
                        fam.name, fam.expect, fam.ordered_by
                    ),
                );
            }
        }
    }

    // Check mixed input schemes (`XS016`).
    if pdf_schemes.len() > 1 || mtop_values.len() > 1 {
        emit_lint(
            &mut report,
            LintRule::MixedInputScheme,
            None,
            &manifest.lint,
            &[],
            options.strict,
            false,
            format!(
                "lock combines mixed theoretical inputs (pdfs={pdf_schemes:?}, m_top_mev={mtop_values:?})"
            ),
        );
    }

    // Record used packs (preserving multi-edition mounts) and emit `XS017` for superseded packs used.
    let mut locked_packs = BTreeMap::new();
    for pack in registry.mounted_packs() {
        let key = (pack.id.clone(), pack.edition.clone());
        if used_packs.contains(&key) {
            locked_packs.insert(
                format!("{}@{}", pack.id, pack.edition),
                pack.license.clone(),
            );
            if let Some(newer) = &pack.superseded_by {
                emit_lint(
                    &mut report,
                    LintRule::StalePackEdition,
                    None,
                    &manifest.lint,
                    &[],
                    options.strict,
                    false,
                    format!(
                        "pack '{}@{}' is superseded by '{}'",
                        pack.id, pack.edition, newer
                    ),
                );
            }
        }
    }

    let mut locked_sources = BTreeMap::new();
    for key in &used_refs {
        if let Some(src) = all_pack_sources.get(key) {
            locked_sources.insert(key.clone(), src.clone());
        }
    }

    // Sort suppressed lints deterministically so lock_sha256 is invariant under manifest sample reordering.
    report.suppressed.sort_by(|a, b| {
        (&a.sample, &a.code, &a.rule, &a.reason).cmp(&(&b.sample, &b.code, &b.rule, &b.reason))
    });

    let payload = LockPayload {
        schema: "xsec-lock/0".to_string(),
        packs: locked_packs,
        samples: locked_samples,
        sources: locked_sources,
        suppressed_lints: report.suppressed.clone(),
    };
    let lock = LockFile::from_payload(payload)?;

    Ok(LockBuildResult {
        lock,
        lint_report: report,
    })
}

pub(crate) fn combine_anchor_and_br_uncs(
    anchor_unc: Option<TheoryUnc>,
    br_uncs: &[TheoryUnc],
) -> Result<Option<TheoryUnc>> {
    match anchor_unc {
        Some(au) => {
            if br_uncs.is_empty() {
                Ok(Some(au))
            } else {
                let mut refs_unc: Vec<&TheoryUnc> = Vec::with_capacity(1 + br_uncs.len());
                refs_unc.push(&au);
                for u in br_uncs {
                    refs_unc.push(u);
                }
                Ok(Some(TheoryUnc::product_independent(&refs_unc)?))
            }
        }
        None => Ok(None),
    }
}

/// Convenience helper that builds a lockfile and returns `Err(XsecError::LintDenied)` if any `Deny` diagnostic fired.
pub fn lock_strict_checked(
    manifest: &AnalysisManifest,
    registry: &PackRegistry,
    options: LockOptions,
) -> Result<LockBuildResult> {
    let out = build_lock(manifest, registry, options)?;
    let denied = out.lint_report.denied_count();
    if denied > 0 {
        return Err(XsecError::LintDenied { denied });
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn emit_lint(
    report: &mut LintReport,
    rule: LintRule,
    sample: Option<&str>,
    global_overrides: &BTreeMap<String, LintLevel>,
    _suppressions: &[crate::sample::LintSuppression],
    strict: bool,
    force_deny: bool,
    message: String,
) {
    let level = rule.effective_level(global_overrides, strict, force_deny);
    if level == LintLevel::Allow {
        return;
    }
    report.diagnostics.push(LintDiagnostic {
        code: rule.code().to_string(),
        rule: rule.name().to_string(),
        level,
        sample: sample.map(str::to_string),
        message,
    });
}

#[allow(clippy::too_many_arguments)]
fn emit_lint_with_tracking(
    report: &mut LintReport,
    rule: LintRule,
    sample: Option<&str>,
    global_overrides: &BTreeMap<String, LintLevel>,
    suppressions: &[crate::sample::LintSuppression],
    used_suppressions: &mut BTreeSet<usize>,
    strict: bool,
    force_deny: bool,
    message: String,
) {
    if let Some(sname) = sample {
        for (idx, sup) in suppressions.iter().enumerate() {
            if rule.matches_token(&sup.rule) && !sup.reason.trim().is_empty() {
                used_suppressions.insert(idx);
                report.suppressed.push(SuppressedLint {
                    code: rule.code().to_string(),
                    rule: rule.name().to_string(),
                    sample: sname.to_string(),
                    reason: sup.reason.clone(),
                });
                return;
            }
        }
    }
    emit_lint(
        report,
        rule,
        sample,
        global_overrides,
        suppressions,
        strict,
        force_deny,
        message,
    );
}

fn is_likely_unit_slip(ratio: f64) -> bool {
    let r = ratio.abs();
    for target in [1e-9, 1e-6, 1e-3, 1e3, 1e6, 1e9] {
        let rel = (r - target).abs() / target;
        if rel <= 0.25 {
            return true;
        }
    }
    false
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}
