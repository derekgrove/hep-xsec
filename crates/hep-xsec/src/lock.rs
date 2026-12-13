use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

use crate::error::{Result, XsecError};
use crate::glob::{CapturePattern, GlobPattern};
use crate::lint::{LintDiagnostic, LintReport, LintRule, SuppressedLint};
use crate::pack::{Pack, SupersessionScope};
use crate::process::{
    AxisScale, BranchingRatio, ChargeConjugate, EvalResult, EwTreatment, IncludeKind, InterpMethod,
    Order, Process, ProcessGrid, SourceEntry, SqrtSGeV,
};
use crate::provenance::{
    Derivation, EntryOrigin, ExplainReport, ProductFactor, UncDerivation, ValueSpace,
};
use crate::sample::{AnalysisManifest, BrTerm, LintLevel, MatchingScheme, MonotonicityExpect};
use crate::unc::TheoryUnc;
use crate::units::{CrossSection, XsecUnit};

type PackEntryRef = (String, String, usize);
type ExclusiveSumKey = (String, u32, Option<String>, Option<String>);
type SubprocessScopeKey = (Option<String>, Option<String>, u32);

/// Parse pinned `"pack@edition:slug"` syntax into `(pack_id, edition, slug)`.
pub(crate) fn parse_pinned_ref(query: &str) -> Option<(&str, &str, &str)> {
    let (head, slug) = query.split_once(':')?;
    if slug.is_empty() {
        return None;
    }
    let (pack_id, edition) = head.split_once('@')?;
    if pack_id.is_empty() || edition.is_empty() {
        return None;
    }
    Some((pack_id, edition, slug))
}

/// Parse either `"pack@edition:slug"` or `"pack:slug@edition"` into `(pack_id, edition, slug)`.
pub(crate) fn parse_process_edition_ref(proc_ref: &str) -> Option<(&str, &str, &str)> {
    if let Some(parts) = parse_pinned_ref(proc_ref) {
        return Some(parts);
    }
    let (canonical, edition) = proc_ref.rsplit_once('@')?;
    if edition.is_empty() {
        return None;
    }
    let (pack_id, slug) = canonical.split_once(':')?;
    if pack_id.is_empty() || slug.is_empty() {
        return None;
    }
    Some((pack_id, edition, slug))
}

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

    /// Look up an exact mounted pack edition by `(id, edition)`.
    pub fn get_pack(&self, id: &str, edition: &str) -> Option<&Pack> {
        self.packs.get(&(id.to_string(), edition.to_string()))
    }

    /// Attach or update structured supersession metadata on an already-mounted pack
    /// strictly outside its `content_sha256`.
    pub fn set_supersession(
        &mut self,
        pack_id: &str,
        edition: &str,
        superseded_by: impl Into<String>,
        scope: SupersessionScope,
    ) -> Result<()> {
        let key = (pack_id.to_string(), edition.to_string());
        let pack = self
            .packs
            .get_mut(&key)
            .ok_or_else(|| XsecError::InvalidPack {
                pack: format!("{pack_id}@{edition}"),
                reason: "cannot set supersession on unmounted pack edition".to_string(),
            })?;
        pack.superseded_by = Some(superseded_by.into());
        pack.supersession_scope = scope;
        Ok(())
    }

    /// Resolve a process with auto-resolution diagnostics listing any superseded editions
    /// filtered out during unpinned disambiguation.
    pub fn resolve_process_detailed(
        &self,
        query: &str,
        sqrt_s: SqrtSGeV,
        pinned: Option<&BTreeMap<String, BTreeSet<String>>>,
    ) -> Result<(&Pack, &Process, Vec<String>)> {
        let e = sqrt_s.gev();

        // 0. Check explicit pinned `pack@edition:slug` syntax.
        if let Some((want_pack, want_ed, want_slug)) = parse_pinned_ref(query) {
            if let Some(pack) = self.get_pack(want_pack, want_ed) {
                if let Some(proc) = pack
                    .processes
                    .iter()
                    .find(|p| p.id.slug == want_slug && p.sqrt_s.gev() == e)
                {
                    return Ok((pack, proc, Vec::new()));
                }
            }
            return Err(XsecError::UnknownProcess {
                query: query.to_string(),
                sqrt_s_gev: e,
            });
        }

        // 1. Check direct canonical ID match (filtered by `pinned` editions if provided).
        if let Some(hits) = self.process_index.get(&(query.to_string(), e)) {
            let filtered: Vec<&PackEntryRef> = hits
                .iter()
                .filter(|(p, ed, _)| match pinned.and_then(|m| m.get(p)) {
                    Some(allowed) => allowed.contains(ed),
                    None => true,
                })
                .collect();

            if filtered.len() > 1 {
                let mut non_superseded: Vec<&PackEntryRef> = Vec::new();
                let mut superseded_refs: Vec<String> = Vec::new();
                for hit in &filtered {
                    let (p, ed, idx) = hit;
                    let pack = &self.packs[&(p.clone(), ed.clone())];
                    let proc = &pack.processes[*idx];
                    if pack.is_process_superseded(&proc.id.slug, sqrt_s) {
                        superseded_refs.push(format!("{p}@{ed}:{}", proc.id.slug));
                    } else {
                        non_superseded.push(hit);
                    }
                }
                if non_superseded.len() == 1 {
                    superseded_refs.sort();
                    let (p, ed, idx) = non_superseded[0];
                    let pack = &self.packs[&(p.clone(), ed.clone())];
                    return Ok((pack, &pack.processes[*idx], superseded_refs));
                }
                let pool = if non_superseded.len() > 1 {
                    &non_superseded
                } else {
                    &filtered
                };
                let mut candidates: Vec<String> = pool
                    .iter()
                    .map(|(p, ed, idx)| {
                        let slug = &self.packs[&(p.clone(), ed.clone())].processes[*idx].id.slug;
                        format!("{p}@{ed}:{slug}")
                    })
                    .collect();
                candidates.sort();
                return Err(XsecError::AmbiguousMatch {
                    target: query.to_string(),
                    candidates,
                });
            }
            if let Some(&(p, ed, idx)) = filtered.first() {
                let pack = &self.packs[&(p.clone(), ed.clone())];
                return Ok((pack, &pack.processes[*idx], Vec::new()));
            }
            return Err(XsecError::UnknownProcess {
                query: query.to_string(),
                sqrt_s_gev: e,
            });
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
            return self.resolve_process_detailed(&cids[0], sqrt_s, pinned);
        }

        Err(XsecError::UnknownProcess {
            query: query.to_string(),
            sqrt_s_gev: e,
        })
    }

    /// Resolve a process by pinned ID (`pack@edition:slug`), canonical ID (`pack:slug`),
    /// or unique namespaced alias at `sqrt_s`, optionally restricting editions via `pinned`.
    pub fn resolve_process_scoped(
        &self,
        query: &str,
        sqrt_s: SqrtSGeV,
        pinned: Option<&BTreeMap<String, BTreeSet<String>>>,
    ) -> Result<(&Pack, &Process)> {
        let (pack, proc, _) = self.resolve_process_detailed(query, sqrt_s, pinned)?;
        Ok((pack, proc))
    }

    /// Resolve a process by pinned ID (`pack@edition:slug`), canonical ID (`pack:slug`), or unique alias at `sqrt_s`.
    pub fn resolve_process(&self, query: &str, sqrt_s: SqrtSGeV) -> Result<(&Pack, &Process)> {
        self.resolve_process_scoped(query, sqrt_s, None)
    }

    pub fn lookup(
        &self,
        query: &str,
        sqrt_s: SqrtSGeV,
        params: &BTreeMap<String, f64>,
    ) -> Result<LookupOutcome<'_>> {
        let (pack, proc, auto_resolved_from) =
            self.resolve_process_detailed(query, sqrt_s, None)?;
        let mut eval = proc.evaluate(params)?;
        eval.provenance = self.expand_derived_derivation(
            pack,
            proc.origin.as_ref(),
            Some(sqrt_s),
            params,
            eval.provenance,
            0,
        );
        Ok(LookupOutcome {
            pack,
            process: proc,
            eval,
            auto_resolved_from,
        })
    }

    /// Build a complete, self-verifying [`ExplainReport`] for a process lookup.
    pub fn explain_process(
        &self,
        query: &str,
        sqrt_s: SqrtSGeV,
        params: &BTreeMap<String, f64>,
    ) -> Result<ExplainReport> {
        let out = self.lookup(query, sqrt_s, params)?;
        let unc = Some(UncDerivation::from_theory_unc(&out.eval.unc, Vec::new())?);
        let mut sources = BTreeMap::new();
        if let Some(src) = out.pack.sources.get(&out.process.source) {
            sources.insert(src.key.clone(), src.clone());
        }
        for mr in &out.process.method_refs {
            if let Some(src) = out.pack.sources.get(mr) {
                sources.insert(src.key.clone(), src.clone());
            }
        }
        let title = format!(
            "{}@{}:{}",
            out.pack.id, out.pack.edition, out.process.id.slug
        );
        ExplainReport::from_derivation(
            title,
            Some(sqrt_s.tev()),
            out.eval.provenance,
            unc,
            sources,
            None,
            BTreeMap::new(),
        )
    }

    /// Build a complete, self-verifying [`ExplainReport`] for a branching-ratio lookup.
    pub fn explain_br(&self, query: &str, params: &BTreeMap<String, f64>) -> Result<ExplainReport> {
        let (pack, br) = self.resolve_br(query)?;
        let (_val, unc, _exact, raw_prov) = br.evaluate_with_provenance(params)?;
        let prov =
            self.expand_derived_derivation(pack, br.origin.as_ref(), None, params, raw_prov, 0);
        let unc_deriv = Some(UncDerivation::from_theory_unc(&unc, Vec::new())?);
        let mut sources = BTreeMap::new();
        if let Some(src) = pack.sources.get(&br.source) {
            sources.insert(src.key.clone(), src.clone());
        }
        for mr in &br.method_refs {
            if let Some(src) = pack.sources.get(mr) {
                sources.insert(src.key.clone(), src.clone());
            }
        }
        let title = format!("{}@{}:{}", pack.id, pack.edition, br.id.slug);
        ExplainReport::from_derivation(title, None, prov, unc_deriv, sources, None, BTreeMap::new())
    }

    /// Resolve a branching ratio with auto-resolution diagnostics listing any superseded
    /// editions filtered out during unpinned disambiguation.
    pub fn resolve_br_detailed(
        &self,
        br_id: &str,
        pinned: Option<&BTreeMap<String, BTreeSet<String>>>,
    ) -> Result<(&Pack, &BranchingRatio, Vec<String>)> {
        if let Some((want_pack, want_ed, want_slug)) = parse_pinned_ref(br_id) {
            if let Some(pack) = self.get_pack(want_pack, want_ed) {
                if let Some(br) = pack
                    .branching_ratios
                    .iter()
                    .find(|b| b.id.slug == want_slug)
                {
                    return Ok((pack, br, Vec::new()));
                }
            }
            return Err(XsecError::UnknownBranchingRatio {
                query: br_id.to_string(),
            });
        }

        let Some(hits) = self.br_index.get(br_id) else {
            return Err(XsecError::UnknownBranchingRatio {
                query: br_id.to_string(),
            });
        };
        let filtered: Vec<&PackEntryRef> = hits
            .iter()
            .filter(|(p, ed, _)| match pinned.and_then(|m| m.get(p)) {
                Some(allowed) => allowed.contains(ed),
                None => true,
            })
            .collect();
        if filtered.is_empty() {
            return Err(XsecError::UnknownBranchingRatio {
                query: br_id.to_string(),
            });
        }
        if filtered.len() > 1 {
            let mut non_superseded: Vec<&PackEntryRef> = Vec::new();
            let mut superseded_refs: Vec<String> = Vec::new();
            for hit in &filtered {
                let (p, ed, idx) = hit;
                let pack = &self.packs[&(p.clone(), ed.clone())];
                let br = &pack.branching_ratios[*idx];
                if pack.is_br_superseded(&br.id.slug) {
                    superseded_refs.push(format!("{p}@{ed}:{}", br.id.slug));
                } else {
                    non_superseded.push(hit);
                }
            }
            if non_superseded.len() == 1 {
                superseded_refs.sort();
                let (p, ed, idx) = non_superseded[0];
                let pack = &self.packs[&(p.clone(), ed.clone())];
                return Ok((pack, &pack.branching_ratios[*idx], superseded_refs));
            }
            let pool = if non_superseded.len() > 1 {
                &non_superseded
            } else {
                &filtered
            };
            let mut candidates: Vec<String> = pool
                .iter()
                .map(|(p, ed, idx)| {
                    let slug = &self.packs[&(p.clone(), ed.clone())].branching_ratios[*idx]
                        .id
                        .slug;
                    format!("{p}@{ed}:{slug}")
                })
                .collect();
            candidates.sort();
            return Err(XsecError::AmbiguousMatch {
                target: br_id.to_string(),
                candidates,
            });
        }
        let (p, ed, idx) = filtered[0];
        let pack = &self.packs[&(p.clone(), ed.clone())];
        Ok((pack, &pack.branching_ratios[*idx], Vec::new()))
    }

    /// Resolve a branching ratio by pinned ID (`pack@edition:slug`) or canonical ID (`pack:slug`),
    /// optionally restricting editions via `pinned`.
    pub fn resolve_br_scoped(
        &self,
        br_id: &str,
        pinned: Option<&BTreeMap<String, BTreeSet<String>>>,
    ) -> Result<(&Pack, &BranchingRatio)> {
        let (pack, br, _) = self.resolve_br_detailed(br_id, pinned)?;
        Ok((pack, br))
    }

    pub fn resolve_br(&self, br_id: &str) -> Result<(&Pack, &BranchingRatio)> {
        self.resolve_br_scoped(br_id, None)
    }

    pub(crate) fn expand_derived_derivation(
        &self,
        pack: &Pack,
        origin: Option<&EntryOrigin>,
        sqrt_s: Option<SqrtSGeV>,
        params: &BTreeMap<String, f64>,
        deriv: Derivation,
        depth: usize,
    ) -> Derivation {
        if depth >= 8 {
            return deriv;
        }
        let Some(EntryOrigin::Derived {
            inputs: ref_ids, ..
        }) = origin
        else {
            return deriv;
        };
        if ref_ids.is_empty() {
            return deriv;
        }
        match deriv {
            Derivation::UnitConversion {
                from,
                to,
                factor,
                inner,
                value,
            } => {
                let expanded_inner =
                    self.expand_derived_derivation(pack, origin, sqrt_s, params, *inner, depth);
                Derivation::UnitConversion {
                    from,
                    to,
                    factor,
                    inner: Box::new(expanded_inner),
                    value,
                }
            }
            Derivation::Derived {
                pack_id,
                edition,
                entry_id,
                op,
                factor,
                inputs: existing_inputs,
                note,
                unit,
                value,
                symbol,
            } if existing_inputs.is_empty() => {
                let mut children = Vec::with_capacity(ref_ids.len());
                for inp in ref_ids {
                    if let Some(child) =
                        self.resolve_derived_input(pack, inp, sqrt_s, params, depth + 1)
                    {
                        children.push(child);
                    } else {
                        children.clear();
                        break;
                    }
                }
                let candidate = Derivation::Derived {
                    pack_id: pack_id.clone(),
                    edition: edition.clone(),
                    entry_id: entry_id.clone(),
                    op,
                    factor,
                    inputs: children,
                    note: note.clone(),
                    unit,
                    value,
                    symbol: symbol.clone(),
                };
                if candidate.recompute_value().is_ok() {
                    candidate
                } else {
                    Derivation::Derived {
                        pack_id,
                        edition,
                        entry_id,
                        op,
                        factor,
                        inputs: Vec::new(),
                        note,
                        unit,
                        value,
                        symbol,
                    }
                }
            }
            other => other,
        }
    }

    fn resolve_derived_input(
        &self,
        current_pack: &Pack,
        input_ref: &str,
        sqrt_s: Option<SqrtSGeV>,
        params: &BTreeMap<String, f64>,
        depth: usize,
    ) -> Option<Derivation> {
        let same_pack_pinned = BTreeMap::from([(
            current_pack.id.clone(),
            BTreeSet::from([current_pack.edition.clone()]),
        )]);
        if let Ok((br_pack, br)) = self
            .resolve_br_scoped(input_ref, Some(&same_pack_pinned))
            .or_else(|_| self.resolve_br(input_ref))
        {
            if let Ok((_, _, _, prov)) = br.evaluate_with_provenance(params) {
                return Some(self.expand_derived_derivation(
                    br_pack,
                    br.origin.as_ref(),
                    None,
                    params,
                    prov,
                    depth,
                ));
            }
        }
        if let Some(e) = sqrt_s {
            if let Ok((p_pack, proc)) = self
                .resolve_process_scoped(input_ref, e, Some(&same_pack_pinned))
                .or_else(|_| self.resolve_process(input_ref, e))
            {
                let mut proc_params = BTreeMap::new();
                for ax in proc.axis_names() {
                    if let Some(&v) = params.get(ax) {
                        proc_params.insert(ax.to_string(), v);
                    }
                }
                if let Ok(eval) = proc.evaluate(&proc_params) {
                    return Some(self.expand_derived_derivation(
                        p_pack,
                        proc.origin.as_ref(),
                        Some(e),
                        params,
                        eval.provenance,
                        depth,
                    ));
                }
            }
        }
        None
    }
}

/// Output of a direct process lookup against a `PackRegistry`.
#[derive(Debug, Clone)]
pub struct LookupOutcome<'a> {
    pub pack: &'a Pack,
    pub process: &'a Process,
    pub eval: EvalResult,
    /// Non-empty sorted list of superseded `"pack@edition:slug"` candidates filtered out
    /// when an unpinned lookup auto-resolved across multiple mounted editions.
    pub auto_resolved_from: Vec<String>,
}

/// Options governing lock compilation and linting.
#[non_exhaustive]
#[derive(Debug, Clone, Copy)]
pub struct LockOptions {
    /// Promote all `warn` diagnostics to `deny`.
    pub strict: bool,
    /// Acceptable `[min, max]` interval for `implied_k = sigma_eff / sigma_gen` (`XS008`).
    pub implied_k_bounds: (f64, f64),
    /// Relative tolerance for `declared_xsec_pb` verification (`XS002`).
    pub formula_rel_tol: f64,
}

impl LockOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_strict(mut self, strict: bool) -> Self {
        self.strict = strict;
        self
    }

    pub fn with_implied_k_bounds(mut self, bounds: (f64, f64)) -> Self {
        self.implied_k_bounds = bounds;
        self
    }

    pub fn with_formula_rel_tol(mut self, tol: f64) -> Self {
        self.formula_rel_tol = tol;
        self
    }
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

impl LockedSample {
    /// Produce a self-verifying [`ExplainReport`] for this locked sample.
    ///
    /// - When `registry` is `Some(reg)`: verifies EVERY pack edition and content SHA-256 in
    ///   `lock.payload.packs` against `reg` and evaluates full PCHIP/N-D derivations.
    /// - When `registry` is `None`: reconstructs the exact equation from `self.terms` (and,
    ///   for off-node 1D grids, from `self.deferred_brackets`) without needing mounted packs.
    pub fn explain(
        &self,
        lock: &LockFile,
        registry: Option<&PackRegistry>,
    ) -> Result<ExplainReport> {
        if let Some(reg) = registry {
            lock.verify_lock_packs(reg)?;
        }

        let mut sources = BTreeMap::new();
        for r in &self.refs {
            if let Some(src) = lock.payload.sources.get(r) {
                sources.insert(src.key.clone(), src.clone());
            }
        }
        let sqrt_s_tev = Some(f64::from(self.sqrt_s_gev) / 1000.0);

        if let Some(reg) = registry {
            return self.explain_with_registry(lock, reg, sources, sqrt_s_tev);
        }

        // Offline lock-only explanation using `terms` and `deferred_brackets`.
        if self.overridden {
            let val = self.xsec_pb.ok_or_else(|| {
                XsecError::InvalidLock(format!(
                    "overridden sample '{}' is missing xsec_pb",
                    self.name
                ))
            })?;
            let ov_term = self.terms.iter().find(|t| t.role == "override");
            let reason = self
                .override_reason
                .clone()
                .or_else(|| ov_term.and_then(|t| t.locator.clone()))
                .unwrap_or_else(|| "explicit override".to_string());
            let source = ov_term
                .and_then(|t| t.reference.clone())
                .or_else(|| self.refs.first().cloned())
                .unwrap_or_else(|| "override".to_string());
            let deriv = Derivation::Override {
                sample: self.name.clone(),
                reason,
                source,
                base: None,
                unit: XsecUnit::Pb,
                value: val,
            };
            let unc = self
                .unc
                .as_ref()
                .map(|u| UncDerivation::from_theory_unc(u, Vec::new()))
                .transpose()?;
            return ExplainReport::from_derivation(
                self.name.clone(),
                sqrt_s_tev,
                deriv,
                unc,
                sources,
                Some(lock.lock_sha256.clone()),
                lock.payload.packs.clone(),
            );
        }

        if let Some(xsec_pb) = self.xsec_pb {
            let deriv = self.derivation_from_terms_only(xsec_pb);
            let unc = self
                .unc
                .as_ref()
                .map(|u| UncDerivation::from_theory_unc(u, Vec::new()))
                .transpose()?;
            return ExplainReport::from_derivation(
                self.name.clone(),
                sqrt_s_tev,
                deriv,
                unc,
                sources,
                Some(lock.lock_sha256.clone()),
                lock.payload.packs.clone(),
            );
        }

        // Deferred off-node sample without registry: use `deferred_brackets` + exact `terms`.
        let Some(brackets) = &self.deferred_brackets else {
            return Err(XsecError::InvalidLock(format!(
                "sample '{}' is deferred off-node without 1D bracketing data; provide a PackRegistry to explain it",
                self.name
            )));
        };

        let has_anchor_term = self.terms.iter().any(|t| t.role == "anchor");
        if (self.process.is_some() || self.generator_xsec_pb.is_some())
            && brackets.process.is_none()
            && !has_anchor_term
        {
            return Err(XsecError::InvalidLock(format!(
                "sample '{}' has an off-node N-D or non-1D anchor without 1D bracketing data; provide a PackRegistry to explain it",
                self.name
            )));
        }

        let mut factors: Vec<ProductFactor> = Vec::new();
        let mut prod = 1.0_f64;

        if let Some(pb_bracket) = &brackets.process {
            let node = derivation_from_bracket(pb_bracket, self.signed)?;
            prod *= node.value();
            factors.push(ProductFactor::new(
                "anchor",
                pb_bracket.reference.clone(),
                1,
                node,
            ));
        }

        for term in &self.terms {
            let node = derivation_from_locked_term(term, self);
            prod *= pow_factor(term.value, term.power)?;
            let label = term.reference.clone().unwrap_or_else(|| term.role.clone());
            factors.push(ProductFactor::new(
                term.role.clone(),
                label,
                term.power,
                node,
            ));
        }

        for br_bracket in &brackets.brs {
            let node = derivation_from_bracket(br_bracket, false)?;
            prod *= pow_factor(node.value(), br_bracket.power)?;
            factors.push(ProductFactor::new(
                "br",
                br_bracket.reference.clone(),
                br_bracket.power,
                node,
            ));
        }

        if factors.is_empty() {
            return Err(XsecError::InvalidLock(format!(
                "deferred sample '{}' has no bracketing or factor terms",
                self.name
            )));
        }

        let deriv = if factors.len() == 1 && factors[0].power == 1 {
            factors.into_iter().next().unwrap().node
        } else {
            Derivation::Product {
                factors,
                unit: Some(XsecUnit::Pb),
                value: prod,
            }
        };

        ExplainReport::from_derivation(
            self.name.clone(),
            sqrt_s_tev,
            deriv,
            None,
            sources,
            Some(lock.lock_sha256.clone()),
            lock.payload.packs.clone(),
        )
    }

    fn derivation_from_terms_only(&self, xsec_pb: f64) -> Derivation {
        if !self.terms.is_empty() {
            if self.terms.len() == 1 && self.terms[0].power == 1 {
                return derivation_from_locked_term(&self.terms[0], self);
            }
            let factors: Vec<ProductFactor> = self
                .terms
                .iter()
                .map(|t| {
                    let label = t.reference.clone().unwrap_or_else(|| t.role.clone());
                    let node = derivation_from_locked_term(t, self);
                    ProductFactor::new(t.role.clone(), label, t.power, node)
                })
                .collect();
            return Derivation::Product {
                factors,
                unit: Some(XsecUnit::Pb),
                value: xsec_pb,
            };
        }

        // Fallback for synthetic lockfiles constructed without `terms`.
        if let Some(proc_ref) = &self.process {
            let (pack_id, edition, slug) = parse_process_edition_ref(proc_ref)
                .map(|(p, e, s)| (p.to_string(), e.to_string(), s.to_string()))
                .unwrap_or_else(|| (String::new(), String::new(), proc_ref.clone()));
            let entry_id = if pack_id.is_empty() {
                slug
            } else {
                format!("{pack_id}:{slug}")
            };
            Derivation::Transcribed {
                pack_id,
                edition,
                entry_id,
                coords: self.params.clone(),
                source_key: self.refs.first().cloned().unwrap_or_default(),
                locator: None,
                printed: None,
                unit: Some(XsecUnit::Pb),
                value: xsec_pb,
                symbol: None,
            }
        } else {
            let matching = self
                .terms
                .iter()
                .find(|t| t.role == "anchor")
                .and_then(|t| t.matching)
                .unwrap_or(MatchingScheme::Unknown);
            Derivation::GeneratorAnchor {
                sample: self.name.clone(),
                source: self
                    .refs
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "generator".to_string()),
                matching,
                includes: Vec::new(),
                unit: XsecUnit::Pb,
                value: xsec_pb,
            }
        }
    }

    fn explain_with_registry(
        &self,
        lock: &LockFile,
        reg: &PackRegistry,
        mut sources: BTreeMap<String, SourceEntry>,
        sqrt_s_tev: Option<f64>,
    ) -> Result<ExplainReport> {
        // Resolve anchor derivation & uncertainty from registry if theory-anchored.
        let mut anchor_node: Option<(String, Derivation)> = None;
        let mut anchor_unc: Option<TheoryUnc> = None;

        if let Some(proc_ref) = &self.process {
            let (pack, proc) = resolve_pinned_process_strict(proc_ref, self.sqrt_s_gev, reg)?;
            if let Some(src) = pack.sources.get(&proc.source) {
                sources
                    .entry(src.key.clone())
                    .or_insert_with(|| src.clone());
            }
            for mr in &proc.method_refs {
                if let Some(src) = pack.sources.get(mr) {
                    sources
                        .entry(src.key.clone())
                        .or_insert_with(|| src.clone());
                }
            }
            let mut proc_params = BTreeMap::new();
            for ax in proc.axis_names() {
                if let Some(&v) = self.params.get(ax) {
                    proc_params.insert(ax.to_string(), v);
                }
            }
            let eval = proc.evaluate(&proc_params)?;
            let prov = reg.expand_derived_derivation(
                pack,
                proc.origin.as_ref(),
                Some(proc.sqrt_s),
                &self.params,
                eval.provenance,
                0,
            );
            let label = format!("{}@{}:{}", pack.id, pack.edition, proc.id.slug);
            anchor_node = Some((label, prov));
            anchor_unc = Some(eval.unc);
        } else if let Some(gen_pb) = self.generator_xsec_pb {
            let anchor_term = self.terms.iter().find(|t| t.role == "anchor");
            let src_label = anchor_term
                .and_then(|t| t.reference.clone())
                .or_else(|| self.refs.first().cloned())
                .unwrap_or_else(|| "generator".to_string());
            let matching = anchor_term
                .and_then(|t| t.matching)
                .unwrap_or(MatchingScheme::Unknown);
            anchor_node = Some((
                format!("sigma_gen({})", self.name),
                Derivation::GeneratorAnchor {
                    sample: self.name.clone(),
                    source: src_label,
                    matching,
                    includes: Vec::new(),
                    unit: XsecUnit::Pb,
                    value: gen_pb,
                },
            ));
        }

        // If overridden, build `Override` node with optional `base` from anchor.
        if self.overridden {
            let val = self.xsec_pb.ok_or_else(|| {
                XsecError::InvalidLock(format!(
                    "overridden sample '{}' is missing xsec_pb",
                    self.name
                ))
            })?;
            let ov_term = self.terms.iter().find(|t| t.role == "override");
            let reason = self
                .override_reason
                .clone()
                .or_else(|| ov_term.and_then(|t| t.locator.clone()))
                .unwrap_or_else(|| "explicit override".to_string());
            let source = ov_term
                .and_then(|t| t.reference.clone())
                .or_else(|| self.refs.first().cloned())
                .unwrap_or_else(|| "override".to_string());
            let base = anchor_node.map(|(_, d)| Box::new(d));
            let deriv = Derivation::Override {
                sample: self.name.clone(),
                reason,
                source,
                base,
                unit: XsecUnit::Pb,
                value: val,
            };
            let unc = self
                .unc
                .as_ref()
                .map(|u| UncDerivation::from_theory_unc(u, Vec::new()))
                .transpose()?;
            return ExplainReport::from_derivation(
                self.name.clone(),
                sqrt_s_tev,
                deriv,
                unc,
                sources,
                Some(lock.lock_sha256.clone()),
                lock.payload.packs.clone(),
            );
        }

        // Non-overridden: build full product factors using registry for both exact and deferred samples.
        let mut factors: Vec<ProductFactor> = Vec::new();
        let mut prod = 1.0_f64;
        let mut anchor_eval_pb: Option<f64> = None;
        let mut br_eval_prod = 1.0_f64;
        if let Some((label, node)) = anchor_node {
            let av = node.value();
            anchor_eval_pb = Some(av);
            prod *= av;
            factors.push(ProductFactor::new("anchor", label, 1, node));
        }

        let mut br_ref_uncs: BTreeMap<String, (TheoryUnc, usize)> = BTreeMap::new();
        let mut unc_notes: Vec<String> = Vec::new();

        if let Some(recipe) = &self.deferred_recipe {
            // Group identical BR refs while preserving deterministic order.
            let mut br_ref_order: Vec<String> = Vec::new();
            let mut br_ref_counts: BTreeMap<String, usize> = BTreeMap::new();
            let mut literal_brs: Vec<&crate::sample::BrLiteral> = Vec::new();
            for term in &recipe.br {
                match term {
                    BrTerm::Ref(br_id) => {
                        if !br_ref_counts.contains_key(br_id) {
                            br_ref_order.push(br_id.clone());
                        }
                        *br_ref_counts.entry(br_id.clone()).or_insert(0) += 1;
                    }
                    BrTerm::Literal(lit) => literal_brs.push(lit),
                }
            }
            for br_id in br_ref_order {
                let count = br_ref_counts[&br_id];
                let (br_pack, br_rec) = reg.resolve_br(&br_id)?;
                if let Some(src) = br_pack.sources.get(&br_rec.source) {
                    sources
                        .entry(src.key.clone())
                        .or_insert_with(|| src.clone());
                }
                for mr in &br_rec.method_refs {
                    if let Some(src) = br_pack.sources.get(mr) {
                        sources
                            .entry(src.key.clone())
                            .or_insert_with(|| src.clone());
                    }
                }
                let (v, u, _, raw_prov) = br_rec.evaluate_with_provenance(&self.params)?;
                let prov = reg.expand_derived_derivation(
                    br_pack,
                    br_rec.origin.as_ref(),
                    None,
                    &self.params,
                    raw_prov,
                    0,
                );
                let label = format!("{}@{}:{}", br_pack.id, br_pack.edition, br_rec.id.slug);
                let br_pow = pow_factor(v, count as i32)?;
                br_eval_prod *= br_pow;
                prod *= br_pow;
                factors.push(ProductFactor::new("br", label.clone(), count as i32, prov));
                if count > 1 {
                    unc_notes.push(format!(
                        "{label}^{count}: self-correlated BR uncertainty scaled linearly by {count}x"
                    ));
                }
                br_ref_uncs.insert(label, (u, count));
            }
            for lit in literal_brs {
                br_eval_prod *= lit.value;
                prod *= lit.value;
                factors.push(ProductFactor::new(
                    "br",
                    format!("BR({})", lit.source),
                    1,
                    Derivation::Transcribed {
                        pack_id: String::new(),
                        edition: String::new(),
                        entry_id: "br".to_string(),
                        coords: BTreeMap::new(),
                        source_key: lit.source.clone(),
                        locator: Some(format!("literal BR ({})", lit.source)),
                        printed: Some(format!("{}", lit.value)),
                        unit: None,
                        value: lit.value,
                        symbol: None,
                    },
                ));
            }
            for (role, val) in [
                ("filter_eff", recipe.filter_eff),
                ("multiplicity", recipe.multiplicity),
                ("k_factor", recipe.k_factor),
                ("k_ew", recipe.k_ew),
            ] {
                if (val - 1.0).abs() > 1e-15 {
                    prod *= val;
                    factors.push(ProductFactor::new(
                        role,
                        role,
                        1,
                        manifest_scalar_derivation(role, val),
                    ));
                }
            }
        } else {
            // Exact sample: enrich BR and scalar factors from `self.terms` using `reg`.
            for term in &self.terms {
                if term.role == "anchor" {
                    continue;
                }
                if term.role == "br" {
                    if let Some(br_ref) = &term.reference {
                        if let Ok((br_pack, br_rec)) = reg.resolve_br(br_ref) {
                            if let Some(src) = br_pack.sources.get(&br_rec.source) {
                                sources
                                    .entry(src.key.clone())
                                    .or_insert_with(|| src.clone());
                            }
                            for mr in &br_rec.method_refs {
                                if let Some(src) = br_pack.sources.get(mr) {
                                    sources
                                        .entry(src.key.clone())
                                        .or_insert_with(|| src.clone());
                                }
                            }
                            let (v, u, _, raw_prov) =
                                br_rec.evaluate_with_provenance(&self.params)?;
                            let prov = reg.expand_derived_derivation(
                                br_pack,
                                br_rec.origin.as_ref(),
                                None,
                                &self.params,
                                raw_prov,
                                0,
                            );
                            let label =
                                format!("{}@{}:{}", br_pack.id, br_pack.edition, br_rec.id.slug);
                            let br_pow = pow_factor(v, term.power)?;
                            br_eval_prod *= br_pow;
                            prod *= br_pow;
                            factors.push(ProductFactor::new("br", label.clone(), term.power, prov));
                            if term.power > 1 {
                                unc_notes.push(format!(
                                    "{label}^{}: self-correlated BR uncertainty scaled linearly by {}x",
                                    term.power, term.power
                                ));
                            }
                            br_ref_uncs
                                .entry(label)
                                .and_modify(|(_, c)| *c += term.power.max(1) as usize)
                                .or_insert((u, term.power.max(1) as usize));
                            continue;
                        }
                    }
                }
                let node = derivation_from_locked_term(term, self);
                let term_pow = pow_factor(term.value, term.power)?;
                if term.role == "br" {
                    br_eval_prod *= term_pow;
                }
                prod *= term_pow;
                let label = term.reference.clone().unwrap_or_else(|| term.role.clone());
                factors.push(ProductFactor::new(
                    term.role.clone(),
                    label,
                    term.power,
                    node,
                ));
            }
        }

        let final_val = self.xsec_pb.unwrap_or(prod);
        let xsec_mismatch = self.xsec_pb.is_some_and(|rec| {
            let denom = prod.abs().max(rec.abs()).max(1e-30);
            !rec.is_finite() || !prod.is_finite() || (prod - rec).abs() / denom > 1e-9
        });
        let factors_mismatch = if let Some(f) = &self.factors {
            let anchor_bad = anchor_eval_pb.is_some_and(|a_pb| {
                let denom = a_pb.abs().max(f.anchor_pb.abs()).max(1e-30);
                (a_pb - f.anchor_pb).abs() / denom > 1e-9
            });
            let br_bad = {
                let denom = br_eval_prod.abs().max(f.br.abs()).max(1e-30);
                (br_eval_prod - f.br).abs() / denom > 1e-9
            };
            let f_prod = f.anchor_pb * f.br * f.filter_eff * f.multiplicity * f.k_factor * f.k_ew;
            let prod_bad = self.xsec_pb.is_some_and(|rec| {
                let denom = f_prod.abs().max(rec.abs()).max(1e-30);
                !f_prod.is_finite() || (f_prod - rec).abs() / denom > 1e-9
            });
            anchor_bad || br_bad || prod_bad
        } else {
            false
        };
        let has_drift = xsec_mismatch || factors_mismatch;

        let deriv = if !has_drift && factors.len() == 1 && factors[0].power == 1 {
            factors.into_iter().next().unwrap().node
        } else {
            Derivation::Product {
                factors,
                unit: Some(XsecUnit::Pb),
                // Keep the derivation tree internally consistent with the recomputed pack
                // factors so `ExplainReport::from_derivation` succeeds and we can explicitly
                // surface `value = final_val` vs `check_recomputed = prod` with `DRIFT` status.
                value: prod,
            }
        };

        let mut br_scaled: Vec<(String, TheoryUnc)> = Vec::with_capacity(br_ref_uncs.len());
        for (br_ref, (u, count)) in br_ref_uncs {
            let scaled = if count > 1 {
                u.scale_linear(count as f64)?
            } else {
                u
            };
            br_scaled.push((br_ref, scaled));
        }
        let br_factors: Vec<(&str, &TheoryUnc)> =
            br_scaled.iter().map(|(k, u)| (k.as_str(), u)).collect();
        let eff_unc = match &self.unc {
            Some(u) => Some(u.clone()),
            None => crate::unc::combine_labelled_sample_uncs(
                self.process.as_deref(),
                anchor_unc.as_ref(),
                &br_factors,
            )?,
        };
        let unc_deriv = eff_unc
            .as_ref()
            .map(|u| UncDerivation::from_theory_unc(u, unc_notes))
            .transpose()?;

        let mut report = ExplainReport::from_derivation(
            self.name.clone(),
            sqrt_s_tev,
            deriv,
            unc_deriv,
            sources,
            Some(lock.lock_sha256.clone()),
            lock.payload.packs.clone(),
        )?;
        if has_drift {
            report.value = final_val;
            report.check_recomputed = prod;
            report.check_exact = false;
        }
        Ok(report)
    }
}

fn manifest_scalar_derivation(role: &str, value: f64) -> Derivation {
    Derivation::Transcribed {
        pack_id: String::new(),
        edition: String::new(),
        entry_id: role.to_string(),
        coords: BTreeMap::new(),
        source_key: String::new(),
        locator: None,
        printed: None,
        unit: None,
        value,
        symbol: None,
    }
}

fn derivation_from_locked_term(term: &LockedTerm, sample: &LockedSample) -> Derivation {
    if term.role == "anchor" && sample.process.is_none() {
        return Derivation::GeneratorAnchor {
            sample: sample.name.clone(),
            source: term
                .reference
                .clone()
                .unwrap_or_else(|| "generator".to_string()),
            matching: term.matching.unwrap_or(MatchingScheme::Unknown),
            includes: Vec::new(),
            unit: term.unit.unwrap_or(XsecUnit::Pb),
            value: term.value,
        };
    }
    if let Some(r) = &term.reference {
        if let Some((pack_id, edition, slug)) = parse_pinned_ref(r) {
            return Derivation::Transcribed {
                pack_id: pack_id.to_string(),
                edition: edition.to_string(),
                entry_id: format!("{pack_id}:{slug}"),
                coords: if term.role == "anchor" {
                    sample.params.clone()
                } else {
                    BTreeMap::new()
                },
                source_key: String::new(),
                locator: term.locator.clone(),
                printed: term.printed.clone(),
                unit: term.unit,
                value: term.value,
                symbol: None,
            };
        }
    }
    Derivation::Transcribed {
        pack_id: String::new(),
        edition: String::new(),
        entry_id: term.role.clone(),
        coords: BTreeMap::new(),
        source_key: term.reference.clone().unwrap_or_default(),
        locator: term.locator.clone(),
        printed: term.printed.clone(),
        unit: term.unit,
        value: term.value,
        symbol: None,
    }
}

fn derivation_from_bracket(bracket: &DeferredBracket1D, signed: bool) -> Result<Derivation> {
    if bracket.method == InterpMethod::Pchip {
        return Err(XsecError::InvalidLock(format!(
            "cannot explain PCHIP interpolated bracket for '{}' without a PackRegistry (full grid knots are required for cubic Hermite slopes)",
            bracket.reference
        )));
    }
    if bracket.method == InterpMethod::None {
        return Err(XsecError::InvalidLock(format!(
            "cannot interpolate off-node bracket for '{}' with interp='none'",
            bracket.reference
        )));
    }
    let (pack_id, edition, slug) = parse_pinned_ref(&bracket.reference)
        .map(|(p, e, s)| (p.to_string(), e.to_string(), s.to_string()))
        .unwrap_or_else(|| (String::new(), String::new(), bracket.reference.clone()));
    let entry_id = if pack_id.is_empty() {
        slug
    } else {
        format!("{pack_id}:{slug}")
    };
    let u_lo = match bracket.scale {
        AxisScale::Log => libm::log(bracket.lo_x),
        AxisScale::Linear => bracket.lo_x,
    };
    let u_hi = match bracket.scale {
        AxisScale::Log => libm::log(bracket.hi_x),
        AxisScale::Linear => bracket.hi_x,
    };
    let u_q = match bracket.scale {
        AxisScale::Log => libm::log(bracket.query),
        AxisScale::Linear => bracket.query,
    };
    let h = u_hi - u_lo;
    if !h.is_finite() || h <= 0.0 {
        return Err(XsecError::InvalidLock(format!(
            "invalid deferred bracket interval [{}, {}] for '{}'",
            bracket.lo_x, bracket.hi_x, bracket.reference
        )));
    }
    let t = (u_q - u_lo) / h;
    let use_linear_space = signed || bracket.lo_val <= 0.0 || bracket.hi_val <= 0.0;
    let value = if use_linear_space {
        bracket.lo_val + t * (bracket.hi_val - bracket.lo_val)
    } else {
        libm::exp(
            libm::log(bracket.lo_val) + t * (libm::log(bracket.hi_val) - libm::log(bracket.lo_val)),
        )
    };

    let lower = Derivation::Transcribed {
        pack_id: pack_id.clone(),
        edition: edition.clone(),
        entry_id: entry_id.clone(),
        coords: BTreeMap::from([(bracket.axis.clone(), bracket.lo_x)]),
        source_key: bracket.source_key.clone().unwrap_or_default(),
        locator: bracket.locator.clone(),
        printed: None,
        unit: bracket.unit,
        value: bracket.lo_val,
        symbol: None,
    };
    let upper = Derivation::Transcribed {
        pack_id: pack_id.clone(),
        edition: edition.clone(),
        entry_id: entry_id.clone(),
        coords: BTreeMap::from([(bracket.axis.clone(), bracket.hi_x)]),
        source_key: bracket.source_key.clone().unwrap_or_default(),
        locator: bracket.locator.clone(),
        printed: None,
        unit: bracket.unit,
        value: bracket.hi_val,
        symbol: None,
    };
    Ok(Derivation::Interpolated {
        pack_id,
        edition,
        entry_id,
        method: InterpMethod::Linear,
        axis: bracket.axis.clone(),
        query: bracket.query,
        scale: bracket.scale,
        t,
        lower: Box::new(lower),
        upper: Box::new(upper),
        pchip_slopes: None,
        value_space: Some(if use_linear_space {
            ValueSpace::Linear
        } else {
            ValueSpace::Log
        }),
        unit: bracket.unit,
        value,
        symbol: None,
    })
}

fn pow_factor(base: f64, exp: i32) -> Result<f64> {
    if exp == 1 {
        return Ok(base);
    }
    if exp == 0 {
        return Ok(1.0);
    }
    if exp < 0 && base == 0.0 {
        return Err(XsecError::InvalidValue {
            field: "factor_power",
            value: base,
            reason: "cannot raise zero to a negative power",
        });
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
        return Err(XsecError::InvalidValue {
            field: "factor_power",
            value: out,
            reason: "factor power overflowed finite f64 range",
        });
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
    if let Some((pack_id, edition, slug)) = parse_process_edition_ref(proc_ref) {
        let pack = registry.get_pack(pack_id, edition).ok_or_else(|| {
            XsecError::InvalidLock(format!(
                "locked process '{proc_ref}' requires pack '{pack_id}@{edition}', which is not mounted in registry"
            ))
        })?;
        let proc = pack
            .processes
            .iter()
            .find(|p| p.id.slug == slug && p.sqrt_s.gev() == sqrt_s_gev)
            .ok_or_else(|| {
                XsecError::InvalidLock(format!(
                    "locked process '{proc_ref}' not found in mounted pack '{pack_id}@{edition}' at {} TeV",
                    f64::from(sqrt_s_gev) / 1000.0
                ))
            })?;
        return Ok((pack, proc));
    }

    registry.resolve_process(proc_ref, SqrtSGeV::from_gev_unchecked(sqrt_s_gev))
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
        let canonical_payload = serde_json::to_vec(&payload)?;
        let hash = sha256_hex(&canonical_payload);
        Ok(Self {
            schema: "xsec-lock/0".to_string(),
            lock_sha256: hash,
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
        for (pack_ed, pinned_ref) in &self.payload.packs {
            let Some((pack_id, edition)) = pack_ed.split_once('@') else {
                return Err(XsecError::InvalidLock(format!(
                    "malformed pack key '{pack_ed}' in lockfile (expected '<pack>@<edition>')"
                )));
            };
            if pack_id.is_empty() || edition.is_empty() {
                return Err(XsecError::InvalidLock(format!(
                    "malformed pack key '{pack_ed}' in lockfile (expected '<pack>@<edition>')"
                )));
            }
            let pack = registry.get_pack(pack_id, edition).ok_or_else(|| {
                XsecError::InvalidLock(format!(
                    "lockfile pins pack '{pack_ed}', which is not mounted in registry"
                ))
            })?;
            if pack.content_sha256 != pinned_ref.sha256 {
                return Err(XsecError::InvalidLock(format!(
                    "pack '{pack_ed}' digest mismatch: lockfile pins {}, mounted pack has {}",
                    pinned_ref.sha256, pack.content_sha256
                )));
            }
        }
        Ok(())
    }

    /// Parse and strictly verify a lockfile's schema, SHA-256 integrity, and semantic invariants.
    pub fn from_json_str(input: &str) -> Result<Self> {
        let val: serde_json::Value = serde_json::from_str(input)
            .map_err(|e| XsecError::InvalidLock(format!("invalid lock JSON: {e}")))?;

        // Peek schema BEFORE strict `deny_unknown_fields` deserialization so future `/1`
        // schemas always report "unsupported lock schema" rather than "unknown field".
        if let Some(schema_str) = val.get("schema").and_then(serde_json::Value::as_str) {
            if schema_str != "xsec-lock/0" {
                return Err(XsecError::InvalidLock(format!(
                    "unsupported lock schema '{schema_str}', expected 'xsec-lock/0'"
                )));
            }
        }
        if let Some(payload_schema) = val
            .get("payload")
            .and_then(|p| p.get("schema"))
            .and_then(serde_json::Value::as_str)
        {
            if payload_schema != "xsec-lock/0" {
                return Err(XsecError::InvalidLock(format!(
                    "unsupported lock payload schema '{payload_schema}', expected 'xsec-lock/0'"
                )));
            }
        }

        let lock: Self = serde_json::from_value(val).map_err(|e| {
            XsecError::InvalidLock(format!("strict lock JSON validation failed: {e}"))
        })?;
        if lock.schema != "xsec-lock/0" {
            return Err(XsecError::InvalidLock(format!(
                "unsupported lock schema '{}', expected 'xsec-lock/0'",
                lock.schema
            )));
        }
        if lock.payload.schema != "xsec-lock/0" {
            return Err(XsecError::InvalidLock(format!(
                "unsupported lock payload schema '{}', expected 'xsec-lock/0'",
                lock.payload.schema
            )));
        }
        let expected = sha256_hex(&serde_json::to_vec(&lock.payload)?);
        if lock.lock_sha256 != expected {
            return Err(XsecError::InvalidLock(format!(
                "lock_sha256 mismatch: file declares {}, recomputed {expected}",
                lock.lock_sha256
            )));
        }

        validate_lock_semantics(&lock)?;
        Ok(lock)
    }
}

fn validate_lock_semantics(lock: &LockFile) -> Result<()> {
    for (pack_ed, pref) in &lock.payload.packs {
        if pref.license.trim().is_empty() {
            return Err(XsecError::InvalidLock(format!(
                "pinned pack '{pack_ed}' has empty license"
            )));
        }
        let valid_sha = pref.sha256.len() == 64
            && pref
                .sha256
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !valid_sha {
            return Err(XsecError::InvalidLock(format!(
                "pinned pack '{pack_ed}' has invalid sha256 '{}'",
                pref.sha256
            )));
        }
    }

    for (key, s) in &lock.payload.samples {
        if s.name.trim().is_empty() || s.name != *key {
            return Err(XsecError::InvalidLock(format!(
                "sample map key '{key}' does not match sample.name '{}'",
                s.name
            )));
        }
        if !(50..=200_000).contains(&s.sqrt_s_gev) {
            return Err(XsecError::InvalidLock(format!(
                "sample '{}' has out-of-range sqrt_s_gev={} (expected [50, 200000] GeV)",
                s.name, s.sqrt_s_gev
            )));
        }
        if let Some(xs) = s.xsec_pb {
            if !xs.is_finite() || (!s.signed && xs <= 0.0) {
                return Err(XsecError::InvalidLock(format!(
                    "sample '{}' has invalid xsec_pb={} (signed={})",
                    s.name, xs, s.signed
                )));
            }
        }
        if let Some(g) = s.generator_xsec_pb {
            if !g.is_finite() {
                return Err(XsecError::InvalidLock(format!(
                    "sample '{}' has non-finite generator_xsec_pb",
                    s.name
                )));
            }
        }
        if let Some(ik) = s.implied_k {
            if !ik.is_finite() {
                return Err(XsecError::InvalidLock(format!(
                    "sample '{}' has non-finite implied_k",
                    s.name
                )));
            }
        }
        for (pk, &pv) in &s.params {
            if !pv.is_finite() {
                return Err(XsecError::InvalidLock(format!(
                    "sample '{}' has non-finite parameter '{pk}'",
                    s.name
                )));
            }
        }
        if let Some(u) = &s.unc {
            u.validate()
                .map_err(|e| XsecError::InvalidLock(format!("sample '{}': {e}", s.name)))?;
        }
        if let Some(f) = &s.factors {
            let positive_factors = [
                ("br", f.br),
                ("filter_eff", f.filter_eff),
                ("multiplicity", f.multiplicity),
                ("k_factor", f.k_factor),
                ("k_ew", f.k_ew),
            ];
            if !f.anchor_pb.is_finite() || (!s.signed && f.anchor_pb <= 0.0) {
                return Err(XsecError::InvalidLock(format!(
                    "sample '{}' has invalid factors.anchor_pb={}",
                    s.name, f.anchor_pb
                )));
            }
            for (fname, fv) in positive_factors {
                if !fv.is_finite() || fv <= 0.0 {
                    return Err(XsecError::InvalidLock(format!(
                        "sample '{}' has invalid factors.{fname}={fv}",
                        s.name
                    )));
                }
            }
            if f.filter_eff > 1.0 {
                return Err(XsecError::InvalidLock(format!(
                    "sample '{}' has factors.filter_eff={} > 1.0",
                    s.name, f.filter_eff
                )));
            }
        }
        if let Some(r) = &s.deferred_recipe {
            if !r.filter_eff.is_finite() || r.filter_eff <= 0.0 || r.filter_eff > 1.0 {
                return Err(XsecError::InvalidLock(format!(
                    "sample '{}' has invalid deferred_recipe.filter_eff={}",
                    s.name, r.filter_eff
                )));
            }
            for (fname, fv) in [
                ("multiplicity", r.multiplicity),
                ("k_factor", r.k_factor),
                ("k_ew", r.k_ew),
            ] {
                if !fv.is_finite() || fv <= 0.0 {
                    return Err(XsecError::InvalidLock(format!(
                        "sample '{}' has invalid deferred_recipe.{fname}={fv}",
                        s.name
                    )));
                }
            }
            for term in &r.br {
                if let BrTerm::Literal(lit) = term {
                    if !lit.value.is_finite() || lit.value <= 0.0 || lit.value > 1.0 {
                        return Err(XsecError::InvalidLock(format!(
                            "sample '{}' has invalid deferred_recipe BR literal {}",
                            s.name, lit.value
                        )));
                    }
                }
            }
        }
        for term in &s.terms {
            if term.role.trim().is_empty() {
                return Err(XsecError::InvalidLock(format!(
                    "sample '{}' has term with empty role",
                    s.name
                )));
            }
            if term.power == 0 {
                return Err(XsecError::InvalidLock(format!(
                    "sample '{}' has term '{}' with power=0",
                    s.name, term.role
                )));
            }
            let allow_non_pos = s.signed && matches!(term.role.as_str(), "anchor" | "override");
            if !term.value.is_finite() || (!allow_non_pos && term.value <= 0.0) {
                return Err(XsecError::InvalidLock(format!(
                    "sample '{}' has invalid term '{}' value={}",
                    s.name, term.role, term.value
                )));
            }
        }
        if let Some(xs) = s.xsec_pb {
            if !s.overridden && s.process.is_some() && s.terms.is_empty() {
                return Err(XsecError::InvalidLock(format!(
                    "sample '{}' is an exact non-overridden process sample with xsec_pb but empty terms",
                    s.name
                )));
            }
            if !s.terms.is_empty() && !s.overridden {
                let mut prod = 1.0_f64;
                for term in &s.terms {
                    prod *= pow_factor(term.value, term.power)?;
                }
                if !prod.is_finite() {
                    return Err(XsecError::InvalidLock(format!(
                        "sample '{}' term product overflowed finite range",
                        s.name
                    )));
                }
                let denom = xs.abs().max(prod.abs()).max(1e-30);
                if (xs - prod).abs() / denom > 1e-12 {
                    return Err(XsecError::InvalidLock(format!(
                        "sample '{}' xsec_pb ({xs}) disagrees with product of terms ({prod})",
                        s.name
                    )));
                }
            }
            if let Some(f) = &s.factors {
                if !s.overridden {
                    if let Some(anchor_term) = s.terms.iter().find(|t| t.role == "anchor") {
                        let a_denom = anchor_term.value.abs().max(f.anchor_pb.abs()).max(1e-30);
                        if (anchor_term.value - f.anchor_pb).abs() / a_denom > 1e-12 {
                            return Err(XsecError::InvalidLock(format!(
                                "sample '{}' anchor term ({}) disagrees with factors.anchor_pb ({})",
                                s.name, anchor_term.value, f.anchor_pb
                            )));
                        }
                    }
                    let prod =
                        f.anchor_pb * f.br * f.filter_eff * f.multiplicity * f.k_factor * f.k_ew;
                    if !prod.is_finite() {
                        return Err(XsecError::InvalidLock(format!(
                            "sample '{}' factors product overflowed finite range",
                            s.name
                        )));
                    }
                    let denom = xs.abs().max(prod.abs()).max(1e-30);
                    if (xs - prod).abs() / denom > 1e-12 {
                        return Err(XsecError::InvalidLock(format!(
                            "sample '{}' xsec_pb ({xs}) disagrees with product of factors ({prod})",
                            s.name
                        )));
                    }
                }
            }
        }
        if let Some(db) = &s.deferred_brackets {
            if let Some(pb_b) = &db.process {
                validate_deferred_bracket(&s.name, pb_b, s.signed)?;
            }
            for br_b in &db.brs {
                validate_deferred_bracket(&s.name, br_b, false)?;
            }
        }
    }
    Ok(())
}

fn validate_deferred_bracket(
    sample_name: &str,
    b: &DeferredBracket1D,
    allow_signed: bool,
) -> Result<()> {
    if b.axis.trim().is_empty() || b.reference.trim().is_empty() || b.power == 0 {
        return Err(XsecError::InvalidLock(format!(
            "sample '{sample_name}' has malformed deferred bracket"
        )));
    }
    if !b.query.is_finite()
        || !b.lo_x.is_finite()
        || !b.hi_x.is_finite()
        || !b.lo_val.is_finite()
        || !b.hi_val.is_finite()
    {
        return Err(XsecError::InvalidLock(format!(
            "sample '{sample_name}' has non-finite values in deferred bracket '{}'",
            b.reference
        )));
    }
    if !(b.lo_x < b.hi_x && b.lo_x <= b.query && b.query <= b.hi_x) {
        return Err(XsecError::InvalidLock(format!(
            "sample '{sample_name}' has invalid bracket bounds [{}, {}] for query {}",
            b.lo_x, b.hi_x, b.query
        )));
    }
    if !allow_signed && (b.lo_val <= 0.0 || b.hi_val <= 0.0) {
        return Err(XsecError::InvalidLock(format!(
            "sample '{sample_name}' has non-positive bracket values in '{}'",
            b.reference
        )));
    }
    Ok(())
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

    // Validate every required pack declared in `manifest.packs` and collect edition pins (`pack@edition`).
    let mut pinned_editions: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for req in &manifest.packs {
        let req_trimmed = req.trim();
        let matched = match req_trimmed.split_once('@') {
            Some((want_id, want_ed)) if !want_id.is_empty() && !want_ed.is_empty() => {
                let ok = registry
                    .mounted_packs()
                    .any(|p| p.id == want_id && p.edition == want_ed);
                if ok {
                    pinned_editions
                        .entry(want_id.to_string())
                        .or_default()
                        .insert(want_ed.to_string());
                }
                ok
            }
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
    let pinned_scope = if pinned_editions.is_empty() {
        None
    } else {
        Some(&pinned_editions)
    };

    let mut report = LintReport::default();

    // Parse routing globs once.
    let mut compiled_routes = Vec::with_capacity(manifest.routes.len());
    for route in &manifest.routes {
        let glob = GlobPattern::parse(&route.pattern).map_err(XsecError::InvalidAnalysis)?;
        compiled_routes.push((glob, route));
    }

    // Track packs and sources actually used by this analysis.
    // Track `used_superseded_packs` in a scope-aware manner (`pack.is_process_superseded` /
    // `pack.is_br_superseded`) so `XS017 STALE_PACK_EDITION` respects `SupersessionScope`.
    let mut used_packs: BTreeSet<(String, String)> = BTreeSet::new();
    let mut used_superseded_packs: BTreeSet<(String, String)> = BTreeSet::new();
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

    // Cross-sample trackers for BR closure (`XS012`), partitions & subprocess overlap (`XS014`),
    // mixed inputs (`XS016`), and deferred `XS018` unused-suppression checks.
    let mut locked_samples: BTreeMap<String, LockedSample> = BTreeMap::new();
    let mut seen_partitions: BTreeMap<(String, String), String> = BTreeMap::new();
    let mut bound_procs_by_scope: BTreeMap<SubprocessScopeKey, Vec<(String, String, Vec<String>)>> =
        BTreeMap::new();
    let mut used_suppressions_by_sample: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
    let mut sample_specs_by_name: BTreeMap<&str, &crate::sample::SampleSpec> = BTreeMap::new();
    let mut pdf_schemes: BTreeSet<String> = BTreeSet::new();
    let mut mtop_values: BTreeSet<i64> = BTreeSet::new();
    let mut exclusive_sums_by_proc: BTreeMap<ExclusiveSumKey, (f64, f64)> = BTreeMap::new();
    let mut resolved_xsec_for_family: BTreeMap<String, f64> = BTreeMap::new();

    for sample in &manifest.samples {
        if sample.name.trim().is_empty() {
            return Err(XsecError::InvalidAnalysis(
                "sample 'name' must be non-empty".to_string(),
            ));
        }
        if locked_samples.contains_key(&sample.name) {
            return Err(XsecError::InvalidAnalysis(format!(
                "duplicate sample name '{}'",
                sample.name
            )));
        }
        sample_specs_by_name.insert(sample.name.as_str(), sample);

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
        let mut explicit_sample_params: BTreeSet<String> = BTreeSet::new();
        for (k, &v) in &sample.params {
            effective_params.insert(k.clone(), v);
            explicit_sample_params.insert(k.clone());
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
                    explicit_sample_params.insert(k.clone());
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
                    explicit_sample_params.insert(k.clone());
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

        // Pre-resolve BR entries and theory process so we know the exact set of consumed axis
        // parameter names before evaluation (Fix 10: reject unknown sample/route `params`).
        let mut resolved_br_entries: Vec<Option<(&Pack, &BranchingRatio, Vec<String>)>> =
            Vec::with_capacity(sample.br.len());
        let mut br_axis_names: BTreeSet<String> = BTreeSet::new();
        for term in &sample.br {
            match term {
                BrTerm::Ref(br_id) => {
                    let (br_pack, br_rec, auto_from) =
                        registry.resolve_br_detailed(br_id, pinned_scope)?;
                    if let Some(ax) = br_rec.axis_name() {
                        br_axis_names.insert(ax.to_string());
                    }
                    resolved_br_entries.push(Some((br_pack, br_rec, auto_from)));
                }
                BrTerm::Literal(_) => {
                    resolved_br_entries.push(None);
                }
            }
        }

        let resolved_proc_opt: Option<(&Pack, &Process, Vec<String>)> = if let Some(proc_query) =
            &effective_process
        {
            match registry.resolve_process_detailed(proc_query, sqrt_s, pinned_scope) {
                Ok(found) => Some(found),
                Err(XsecError::UnknownProcess { .. }) => {
                    // Check whether process exists at a different energy to emit XS005 ENERGY_MISMATCH cleanly.
                    let other_e = find_process_at_other_energy(registry, proc_query, pinned_scope);
                    if let Some(found_e) = other_e {
                        emit_lint_with_tracking(
                            &mut report,
                            LintRule::EnergyMismatch,
                            Some(&sample.name),
                            &manifest.lint,
                            &sample.allow_lints,
                            &mut used_suppressions,
                            options.strict,
                            true, // force_deny: never allow silently dropping a sample from a passing lock!
                            format!(
                                "sample '{}' requests sqrt_s={} TeV, but process '{}' is tabulated at {} TeV",
                                sample.name,
                                sqrt_s.tev(),
                                proc_query,
                                found_e.tev()
                            ),
                        );
                        used_suppressions_by_sample.insert(sample.name.clone(), used_suppressions);
                        continue;
                    }
                    return Err(XsecError::UnknownProcess {
                        query: proc_query.clone(),
                        sqrt_s_gev: sqrt_s.gev(),
                    });
                }
                Err(e) => return Err(e),
            }
        } else {
            None
        };

        // Fix 10: Every key explicitly supplied in `sample.params` or `route.params` MUST be
        // consumed by the bound process or one of the bound BRs!
        let mut consumed_axes: BTreeSet<String> = br_axis_names.clone();
        if let Some((_, proc, _)) = &resolved_proc_opt {
            for ax in proc.axis_names() {
                consumed_axes.insert(ax.to_string());
            }
        }
        for key in &explicit_sample_params {
            if !consumed_axes.contains(key) {
                let target = resolved_proc_opt
                    .as_ref()
                    .map(|(_, p, _)| p.id.to_string())
                    .or_else(|| effective_process.clone())
                    .unwrap_or_else(|| sample.name.clone());
                return Err(XsecError::UnexpectedParameter {
                    process: target,
                    param: key.clone(),
                });
            }
        }

        // Evaluate branching ratio product, uncertainties (scaling repeated identical refs linearly
        // for 100% self-correlation, e.g. BR^2 -> 2 * dBR/BR), pinned DeferredRecipe terms,
        // exact LockedTerms, and 1D deferred brackets.
        let mut br_product = 1.0f64;
        let mut all_br_exact = true;
        let mut br_ref_uncs: BTreeMap<String, (TheoryUnc, usize)> = BTreeMap::new();
        let mut pinned_br_terms: Vec<BrTerm> = Vec::with_capacity(sample.br.len());
        let mut refs: BTreeSet<String> = BTreeSet::new();

        // Grouped BR tracking for LockedTerms & DeferredBrackets (preserving first-seen order).
        struct BrTermAcc {
            pinned_ref: String,
            value: f64,
            exact: bool,
            count: i32,
            locator: Option<String>,
            printed: Option<String>,
            bracket: Option<DeferredBracket1D>,
        }
        let mut br_term_order: Vec<String> = Vec::new();
        let mut br_term_acc: BTreeMap<String, BrTermAcc> = BTreeMap::new();
        let mut literal_br_terms: Vec<LockedTerm> = Vec::new();
        let mut warned_missing_origin_brs: BTreeSet<String> = BTreeSet::new();
        let mut warned_auto_resolved_brs: BTreeSet<String> = BTreeSet::new();

        for (term, resolved) in sample.br.iter().zip(resolved_br_entries.into_iter()) {
            match (term, resolved) {
                (BrTerm::Ref(br_id), Some((br_pack, br_rec, br_auto_from))) => {
                    used_packs.insert((br_pack.id.clone(), br_pack.edition.clone()));
                    if br_pack.is_br_superseded(&br_rec.id.slug) {
                        used_superseded_packs.insert((br_pack.id.clone(), br_pack.edition.clone()));
                    }
                    let pinned_ref =
                        format!("{}@{}:{}", br_pack.id, br_pack.edition, br_rec.id.slug);
                    pinned_br_terms.push(BrTerm::Ref(pinned_ref.clone()));

                    if !br_auto_from.is_empty()
                        && warned_auto_resolved_brs.insert(pinned_ref.clone())
                    {
                        emit_lint_with_tracking(
                            &mut report,
                            LintRule::EditionAutoResolved,
                            Some(&sample.name),
                            &manifest.lint,
                            &sample.allow_lints,
                            &mut used_suppressions,
                            options.strict,
                            false,
                            format!(
                                "sample '{}' unpinned branching ratio '{}' auto-resolved to '{}' (filtered superseded editions: [{}]); pin explicitly or suppress XS025",
                                sample.name,
                                br_id,
                                pinned_ref,
                                br_auto_from.join(", ")
                            ),
                        );
                    }

                    if br_rec.origin.is_none()
                        && warned_missing_origin_brs.insert(pinned_ref.clone())
                    {
                        emit_lint_with_tracking(
                            &mut report,
                            LintRule::ProvenanceLocatorMissing,
                            Some(&sample.name),
                            &manifest.lint,
                            &sample.allow_lints,
                            &mut used_suppressions,
                            options.strict,
                            false,
                            format!(
                                "sample '{}' uses branching ratio '{}' which has no origin/locator recorded in pack '{}'",
                                sample.name, pinned_ref, br_pack.id
                            ),
                        );
                    }

                    let (v, u, is_exact, prov) =
                        br_rec.evaluate_with_provenance(&effective_params)?;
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
                    for mr in &br_rec.method_refs {
                        refs.insert(mr.clone());
                    }

                    if let Some(acc) = br_term_acc.get_mut(&pinned_ref) {
                        acc.count += 1;
                        if let Some(b) = &mut acc.bracket {
                            b.power = acc.count;
                        }
                    } else {
                        let (locator, printed) =
                            extract_origin_locator_printed(br_rec.origin.as_ref());
                        let bracket = if !is_exact {
                            extract_bracket_1d(&prov, &pinned_ref, &br_rec.source, None, 1)
                        } else {
                            None
                        };
                        br_term_order.push(pinned_ref.clone());
                        br_term_acc.insert(
                            pinned_ref.clone(),
                            BrTermAcc {
                                pinned_ref,
                                value: v,
                                exact: is_exact,
                                count: 1,
                                locator,
                                printed,
                                bracket,
                            },
                        );
                    }
                }
                (BrTerm::Literal(lit), _) => {
                    if !lit.value.is_finite() || lit.value <= 0.0 || lit.value > 1.0 {
                        return Err(XsecError::InvalidValue {
                            field: "br",
                            value: lit.value,
                            reason: "branching ratio must be in (0, 1]",
                        });
                    }
                    br_product *= lit.value;
                    refs.insert(lit.source.clone());
                    pinned_br_terms.push(BrTerm::Literal(lit.clone()));
                    literal_br_terms.push(LockedTerm {
                        role: "br".to_string(),
                        reference: Some(lit.source.clone()),
                        value: lit.value,
                        unit: None,
                        power: 1,
                        locator: None,
                        printed: None,
                        matching: None,
                    });
                }
                _ => unreachable!(),
            }
        }

        let mut br_scaled: Vec<(String, TheoryUnc)> = Vec::with_capacity(br_ref_uncs.len());
        for (br_key, (u, count)) in br_ref_uncs {
            let scaled = if count > 1 {
                u.scale_linear(count as f64)?
            } else {
                u
            };
            br_scaled.push((br_key, scaled));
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
        let mut anchor_term_exact: Option<LockedTerm> = None;
        let mut proc_bracket_1d: Option<DeferredBracket1D> = None;

        let (
            bound_proc_id,
            bound_order,
            base_exact_node,
            used_params,
            anchor_xsec,
            anchor_unc,
            baked_includes,
            proc_ew,
        ) = if let Some((pack, proc, proc_auto_from)) = resolved_proc_opt {
            let proc_query = effective_process.as_deref().unwrap_or("");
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

            used_packs.insert((pack.id.clone(), pack.edition.clone()));
            if pack.is_process_superseded(&proc.id.slug, proc.sqrt_s) {
                used_superseded_packs.insert((pack.id.clone(), pack.edition.clone()));
            }
            if let Some(pdf) = &proc.inputs.pdf {
                pdf_schemes.insert(pdf.clone());
            }
            if let Some(mt) = proc.inputs.m_top {
                mtop_values.insert(libm::round(mt * 1000.0) as i64);
            }
            refs.insert(proc.source.clone());
            for mr in &proc.method_refs {
                refs.insert(mr.clone());
            }

            let pinned_proc_ref = format!("{}@{}:{}", pack.id, pack.edition, proc.id.slug);
            if !proc_auto_from.is_empty() {
                emit_lint_with_tracking(
                    &mut report,
                    LintRule::EditionAutoResolved,
                    Some(&sample.name),
                    &manifest.lint,
                    &sample.allow_lints,
                    &mut used_suppressions,
                    options.strict,
                    false,
                    format!(
                        "sample '{}' unpinned process '{}' auto-resolved to '{}' (filtered superseded editions: [{}]); pin explicitly or suppress XS025",
                        sample.name,
                        proc_query,
                        pinned_proc_ref,
                        proc_auto_from.join(", ")
                    ),
                );
            }
            if proc.origin.is_none() {
                emit_lint_with_tracking(
                    &mut report,
                    LintRule::ProvenanceLocatorMissing,
                    Some(&sample.name),
                    &manifest.lint,
                    &sample.allow_lints,
                    &mut used_suppressions,
                    options.strict,
                    false,
                    format!(
                        "sample '{}' binds process '{}' which has no origin/locator recorded in pack '{}'",
                        sample.name, pinned_proc_ref, pack.id
                    ),
                );
            }

            // Record subprocess declarations for cross-sample XS014 overlap check.
            let subprocs: Vec<String> = proc
                .includes
                .iter()
                .filter(|t| t.kind == IncludeKind::Subprocess)
                .filter_map(|t| t.detail.clone())
                .collect();
            bound_procs_by_scope
                .entry((
                    sample.campaign.clone(),
                    sample.partition.clone(),
                    sqrt_s.gev(),
                ))
                .or_default()
                .push((sample.name.clone(), proc.id.to_string(), subprocs));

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
            let proc_exact_node = eval.exact_node || matches!(proc.grid, ProcessGrid::Scalar(_));

            if proc_exact_node {
                let (locator, printed) = extract_origin_locator_printed(proc.origin.as_ref());
                anchor_term_exact = Some(LockedTerm {
                    role: "anchor".to_string(),
                    reference: Some(pinned_proc_ref),
                    value: eval.xsec.pb(),
                    unit: Some(XsecUnit::Pb),
                    power: 1,
                    locator,
                    printed,
                    matching: None,
                });
            } else {
                proc_bracket_1d = extract_bracket_1d(
                    &eval.provenance,
                    &pinned_proc_ref,
                    &proc.source,
                    Some(XsecUnit::Pb),
                    1,
                );
            }

            (
                Some(format!("{}@{}", proc.id, pack.edition)),
                Some(proc.order.clone()),
                proc_exact_node && all_br_exact,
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
            if let Some(gx) = gen_xsec {
                anchor_term_exact = Some(LockedTerm {
                    role: "anchor".to_string(),
                    reference: Some(gw.source.clone()),
                    value: gx.pb(),
                    unit: Some(XsecUnit::Pb),
                    power: 1,
                    locator: None,
                    printed: None,
                    matching: if gw.matching != MatchingScheme::Unknown {
                        Some(gw.matching)
                    } else {
                        None
                    },
                });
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
        let mut override_source = None;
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
            override_source = Some(ov.source.clone());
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

        // Combine uncertainties across anchor + labelled BRs (independent quadrature; repeated BRs already
        // scaled linearly; implicit pack-derived correlation tags attached at lock-sample finalisation).
        let br_factors: Vec<(&str, &TheoryUnc)> =
            br_scaled.iter().map(|(k, u)| (k.as_str(), u)).collect();
        let combined_unc = crate::unc::combine_labelled_sample_uncs(
            bound_proc_id.as_deref(),
            anchor_unc.as_ref(),
            &br_factors,
        )?;

        // Save suppression tracking for deferred XS018 check after cross-sample lints.
        used_suppressions_by_sample.insert(sample.name.clone(), used_suppressions);

        if let Some(xs) = final_xsec {
            resolved_xsec_for_family.insert(sample.name.clone(), xs.pb());
        }

        // Assemble exact non-transcendental `terms` and optional `deferred_brackets`.
        let mut exact_terms: Vec<LockedTerm> = Vec::new();
        if let Some(at) = anchor_term_exact {
            exact_terms.push(at);
        }
        let mut offnode_br_brackets: Vec<DeferredBracket1D> = Vec::new();
        for key in &br_term_order {
            if let Some(acc) = br_term_acc.remove(key) {
                if acc.exact {
                    exact_terms.push(LockedTerm {
                        role: "br".to_string(),
                        reference: Some(acc.pinned_ref),
                        value: acc.value,
                        unit: None,
                        power: acc.count,
                        locator: acc.locator,
                        printed: acc.printed,
                        matching: None,
                    });
                } else if let Some(b) = acc.bracket {
                    offnode_br_brackets.push(b);
                }
            }
        }
        exact_terms.extend(literal_br_terms);
        if has_applied_filter {
            exact_terms.push(LockedTerm {
                role: "filter_eff".to_string(),
                reference: None,
                value: filter_eff,
                unit: None,
                power: 1,
                locator: None,
                printed: None,
                matching: None,
            });
        }
        if has_applied_mult {
            exact_terms.push(LockedTerm {
                role: "multiplicity".to_string(),
                reference: None,
                value: multiplicity,
                unit: None,
                power: 1,
                locator: None,
                printed: None,
                matching: None,
            });
        }
        if has_applied_k {
            exact_terms.push(LockedTerm {
                role: "k_factor".to_string(),
                reference: None,
                value: k_factor,
                unit: None,
                power: 1,
                locator: None,
                printed: None,
                matching: None,
            });
        }
        if has_applied_k_ew {
            exact_terms.push(LockedTerm {
                role: "k_ew".to_string(),
                reference: None,
                value: k_ew,
                unit: None,
                power: 1,
                locator: None,
                printed: None,
                matching: None,
            });
        }

        let sample_signed = final_xsec.is_some_and(|x| x.is_signed());

        // Decision 10.2: store exact xsec_pb/factors/unc only when zero transcendentals enter the lock!
        // - Overridden samples store the exact user override literal (`exact_node = true`, `factors = None`
        //   so factors never disagree with `xsec_pb`, `deferred_recipe = None`, and single `override` term).
        // - Non-overridden off-node samples omit `xsec_pb`, `factors`, `implied_k`, and `unc`, storing
        //   pinned `deferred_recipe`, zero-transcendental `deferred_brackets`, and exact non-interpolated `terms`.
        let (
            stored_exact_node,
            stored_xsec_pb,
            stored_factors,
            stored_deferred_recipe,
            stored_deferred_brackets,
            stored_terms,
            stored_implied_k,
            stored_unc,
        ) = if overridden {
            let ov_terms = final_xsec
                .map(|x| {
                    vec![LockedTerm {
                        role: "override".to_string(),
                        reference: override_source,
                        value: x.pb(),
                        unit: Some(XsecUnit::Pb),
                        power: 1,
                        locator: override_reason.clone(),
                        printed: None,
                        matching: None,
                    }]
                })
                .unwrap_or_default();
            (
                true,
                final_xsec.map(|x| x.pb()),
                None,
                None,
                None,
                ov_terms,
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
                None,
                exact_terms,
                implied_k,
                combined_unc,
            )
        } else {
            let brackets = if proc_bracket_1d.is_some() || !offnode_br_brackets.is_empty() {
                Some(DeferredBrackets {
                    process: proc_bracket_1d,
                    brs: offnode_br_brackets,
                })
            } else {
                None
            };
            (
                false,
                None,
                None,
                Some(DeferredRecipe {
                    br: pinned_br_terms,
                    filter_eff,
                    multiplicity,
                    k_factor,
                    k_ew,
                }),
                brackets,
                exact_terms,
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
                signed: sample_signed,
                params: used_params,
                xsec_pb: stored_xsec_pb,
                generator_xsec_pb: gen_xsec.map(|g| g.pb()),
                factors: stored_factors,
                deferred_recipe: stored_deferred_recipe,
                deferred_brackets: stored_deferred_brackets,
                terms: stored_terms,
                implied_k: stored_implied_k,
                unc: stored_unc,
                overridden,
                override_reason,
                refs: refs.into_iter().collect(),
            },
        );
    }

    // Check cross-sample subprocess inclusion overlap (`XS014`, e.g. inclusive `zh` + `ggzh` in same scope).
    let mut emitted_subproc_pairs: BTreeSet<(String, String)> = BTreeSet::new();
    for entries in bound_procs_by_scope.values() {
        for (incl_sample, incl_proc_id, subprocs) in entries {
            for sub_target in subprocs {
                let norm_sub = normalize_process_id_str(sub_target);
                for (sub_sample, sub_proc_id, _) in entries {
                    if sub_sample == incl_sample {
                        continue;
                    }
                    if *sub_proc_id == norm_sub
                        && emitted_subproc_pairs.insert((incl_sample.clone(), sub_sample.clone()))
                    {
                        let spec = sample_specs_by_name[sub_sample.as_str()];
                        let used = used_suppressions_by_sample
                            .entry(sub_sample.clone())
                            .or_default();
                        emit_lint_with_tracking(
                            &mut report,
                            LintRule::DatasetOverlapDoubleCount,
                            Some(sub_sample),
                            &manifest.lint,
                            &spec.allow_lints,
                            used,
                            options.strict,
                            false,
                            format!(
                                "sample '{sub_sample}' ({sub_proc_id}) overlaps with inclusive sample '{incl_sample}' ({incl_proc_id}, which already includes 'subprocess:{sub_target}')"
                            ),
                        );
                    }
                }
            }
        }
    }

    // Warn on unused inline suppressions (`XS018`) after all per-sample lints have run.
    for sample in &manifest.samples {
        let used = used_suppressions_by_sample
            .get(&sample.name)
            .cloned()
            .unwrap_or_default();
        for (idx, sup) in sample.allow_lints.iter().enumerate() {
            if !used.contains(&idx) {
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

    // Record used packs (with content SHA-256 pinning) and emit `XS017` ONLY for packs where
    // an actually used process or branching ratio falls within the pack's `SupersessionScope`.
    let mut locked_packs = BTreeMap::new();
    for pack in registry.mounted_packs() {
        let key = (pack.id.clone(), pack.edition.clone());
        if used_packs.contains(&key) {
            locked_packs.insert(
                format!("{}@{}", pack.id, pack.edition),
                LockedPackRef {
                    license: pack.license.clone(),
                    sha256: pack.content_sha256.clone(),
                },
            );
            if used_superseded_packs.contains(&key) {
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

fn find_process_at_other_energy(
    registry: &PackRegistry,
    proc_query: &str,
    pinned: Option<&BTreeMap<String, BTreeSet<String>>>,
) -> Option<SqrtSGeV> {
    if let Some((want_pack, want_ed, want_slug)) = parse_pinned_ref(proc_query) {
        return registry
            .get_pack(want_pack, want_ed)
            .and_then(|pack| pack.processes.iter().find(|p| p.id.slug == want_slug))
            .map(|p| p.sqrt_s);
    }
    registry
        .mounted_packs()
        .filter(|pack| match pinned.and_then(|m| m.get(&pack.id)) {
            Some(allowed) => allowed.contains(&pack.edition),
            None => true,
        })
        .flat_map(|p| p.processes.iter())
        .find(|p| p.id.to_string() == proc_query || p.aliases.iter().any(|a| a == proc_query))
        .map(|p| p.sqrt_s)
}

fn normalize_process_id_str(raw: &str) -> String {
    if let Some((pack_id, _, slug)) = parse_process_edition_ref(raw) {
        format!("{pack_id}:{slug}")
    } else {
        raw.to_string()
    }
}

fn extract_origin_locator_printed(
    origin: Option<&EntryOrigin>,
) -> (Option<String>, Option<String>) {
    match origin {
        Some(EntryOrigin::Transcribed {
            locator,
            printed,
            printed_unit,
        }) => {
            let printed_full = match printed_unit {
                Some(u) => format!("{printed} {u}"),
                None => printed.clone(),
            };
            (Some(locator.clone()), Some(printed_full))
        }
        Some(EntryOrigin::Imported { file, location, .. }) => {
            (Some(format!("{file} ({location})")), None)
        }
        Some(EntryOrigin::Derived { note, .. }) => (note.clone(), None),
        None => (None, None),
    }
}

fn extract_bracket_1d(
    prov: &Derivation,
    pinned_ref: &str,
    source_key: &str,
    target_unit: Option<XsecUnit>,
    power: i32,
) -> Option<DeferredBracket1D> {
    let (inner, conv_factor) = match prov {
        Derivation::UnitConversion { factor, inner, .. } => (inner.as_ref(), *factor),
        other => (other, 1.0),
    };
    let Derivation::Interpolated {
        method,
        axis,
        query,
        scale,
        lower,
        upper,
        ..
    } = inner
    else {
        return None;
    };
    let is_1d_leaf = |node: &Derivation| -> bool {
        match node {
            Derivation::Transcribed { coords, .. } => coords.len() == 1,
            Derivation::UnitConversion { inner, .. } => {
                matches!(inner.as_ref(), Derivation::Transcribed { coords, .. } if coords.len() == 1)
            }
            _ => false,
        }
    };
    if !is_1d_leaf(lower) || !is_1d_leaf(upper) {
        return None;
    }
    let lo_x = lower.coord(axis)?;
    let hi_x = upper.coord(axis)?;
    let locator = match lower.as_ref() {
        Derivation::Transcribed { locator, .. } => locator.clone(),
        _ => None,
    };
    // Exact tabulated node values (algebraic unit factor only — zero transcendentals!).
    let lo_val = lower.value() * conv_factor;
    let hi_val = upper.value() * conv_factor;
    Some(DeferredBracket1D {
        reference: pinned_ref.to_string(),
        axis: axis.clone(),
        scale: *scale,
        method: *method,
        query: *query,
        lo_x,
        lo_val,
        hi_x,
        hi_val,
        unit: target_unit,
        power,
        locator,
        source_key: if source_key.is_empty() {
            None
        } else {
            Some(source_key.to_string())
        },
    })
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
    if !force_deny {
        if let Some(sname) = sample {
            for (idx, sup) in suppressions.iter().enumerate() {
                let sample_matches = sup.sample.as_deref().is_none_or(|target| target == sname);
                if sample_matches && rule.matches_token(&sup.rule) && !sup.reason.trim().is_empty()
                {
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
