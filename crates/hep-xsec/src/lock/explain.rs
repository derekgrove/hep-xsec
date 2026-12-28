//! Self-verifying explanations of locked samples, with or without the packs they were built from.

use std::collections::BTreeMap;

use super::{
    parse_pinned_ref, parse_process_edition_ref, resolve_pinned_process_strict, DeferredBracket1D,
    DeferredRecipe, LockFile, LockedSample, LockedTerm, PackRegistry,
};
use crate::error::{Result, XsecError};
use crate::pack::Pack;
use crate::process::{BranchingRatio, InterpMethod, SourceEntry};
use crate::provenance::{Derivation, ExplainReport, ProductFactor, UncDerivation, ValueSpace};
use crate::sample::{BrTerm, MatchingScheme};
use crate::unc::{combine_repeated_brs, TheoryUnc};
use crate::units::XsecUnit;
use crate::util::{agrees_within, powi};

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
        let mut sources: BTreeMap<String, SourceEntry> = self
            .refs
            .iter()
            .filter_map(|key| lock.payload.sources.get(key))
            .map(|source| (source.key.clone(), source.clone()))
            .collect();
        let anchor = match registry {
            Some(reg) => {
                lock.verify_lock_packs(reg)?;
                self.anchor_from_registry(reg, &mut sources)?
            }
            None => None,
        };

        let mut drift = None;
        let (derivation, unc) = if self.overridden {
            let base = anchor.map(|anchor| Box::new(anchor.derivation));
            (self.override_derivation(base)?, self.recorded_unc()?)
        } else if let Some(reg) = registry {
            let rebuilt = self.rebuild_from_registry(reg, anchor, &mut sources)?;
            drift = rebuilt.drift;
            (rebuilt.derivation, rebuilt.unc)
        } else if let Some(xsec_pb) = self.xsec_pb {
            (self.derivation_from_terms(xsec_pb), self.recorded_unc()?)
        } else {
            (self.derivation_from_brackets()?, None)
        };

        let mut report = ExplainReport::from_derivation(
            self.name.clone(),
            Some(f64::from(self.sqrt_s_gev) / 1000.0),
            derivation,
            unc,
            sources,
            Some(lock.lock_sha256.clone()),
            lock.payload.packs.clone(),
        )?;
        if let Some(Drift {
            recorded,
            recomputed,
        }) = drift
        {
            report.value = recorded;
            report.check_recomputed = recomputed;
            report.check_exact = false;
        }
        Ok(report)
    }

    fn recorded_unc(&self) -> Result<Option<UncDerivation>> {
        self.unc
            .as_ref()
            .map(|unc| UncDerivation::from_theory_unc(unc, Vec::new()))
            .transpose()
    }

    fn term(&self, role: &str) -> Option<&LockedTerm> {
        self.terms.iter().find(|term| term.role == role)
    }

    fn override_derivation(&self, base: Option<Box<Derivation>>) -> Result<Derivation> {
        let value = self.xsec_pb.ok_or_else(|| {
            XsecError::InvalidLock(format!(
                "overridden sample '{}' is missing xsec_pb",
                self.name
            ))
        })?;
        let term = self.term("override");
        let reason = self
            .override_reason
            .as_ref()
            .or_else(|| term?.locator.as_ref());
        let source = term
            .and_then(|term| term.reference.as_ref())
            .or_else(|| self.refs.first());
        Ok(Derivation::Override {
            sample: self.name.clone(),
            reason: reason.map_or("explicit override", String::as_str).into(),
            source: source.map_or("override", String::as_str).into(),
            base,
            unit: XsecUnit::Pb,
            value,
        })
    }

    fn generator_derivation(
        &self,
        source: Option<&String>,
        matching: Option<MatchingScheme>,
        unit: XsecUnit,
        value: f64,
    ) -> Derivation {
        Derivation::GeneratorAnchor {
            sample: self.name.clone(),
            source: source.map_or("generator", String::as_str).into(),
            matching: matching.unwrap_or_default(),
            includes: Vec::new(),
            unit,
            value,
        }
    }

    fn term_derivation(&self, term: &LockedTerm) -> Derivation {
        let is_anchor = term.role == "anchor";
        if is_anchor && self.process.is_none() {
            return self.generator_derivation(
                term.reference.as_ref(),
                term.matching,
                term.unit.unwrap_or(XsecUnit::Pb),
                term.value,
            );
        }
        let pinned = term.reference.as_deref().and_then(parse_pinned_ref);
        let (pack_id, edition, entry_id, source_key) = match pinned {
            Some((pack_id, edition, slug)) => {
                (pack_id, edition, format!("{pack_id}:{slug}"), String::new())
            }
            None => (
                "",
                "",
                term.role.clone(),
                term.reference.clone().unwrap_or_default(),
            ),
        };
        Derivation::Transcribed {
            pack_id: pack_id.to_string(),
            edition: edition.to_string(),
            entry_id,
            coords: if is_anchor && pinned.is_some() {
                self.params.clone()
            } else {
                BTreeMap::new()
            },
            source_key,
            locator: term.locator.clone(),
            printed: term.printed.clone(),
            unit: term.unit,
            value: term.value,
            symbol: None,
        }
    }

    fn derivation_from_terms(&self, xsec_pb: f64) -> Derivation {
        match &self.terms[..] {
            [] => self.derivation_without_terms(xsec_pb),
            [term] if term.power == 1 => self.term_derivation(term),
            terms => Derivation::Product {
                factors: terms
                    .iter()
                    .map(|term| {
                        let node = self.term_derivation(term);
                        ProductFactor::new(&*term.role, term.label(), term.power, node)
                    })
                    .collect(),
                unit: Some(XsecUnit::Pb),
                value: xsec_pb,
            },
        }
    }

    /// Fallback for synthetic lockfiles constructed without `terms`.
    fn derivation_without_terms(&self, xsec_pb: f64) -> Derivation {
        let Some(reference) = &self.process else {
            return self.generator_derivation(self.refs.first(), None, XsecUnit::Pb, xsec_pb);
        };
        let (pack_id, edition, entry_id) =
            split_reference(reference, parse_process_edition_ref(reference));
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
    }

    /// Explain a deferred off-node sample from its recorded brackets and exact terms alone.
    fn derivation_from_brackets(&self) -> Result<Derivation> {
        let invalid =
            |reason: &str| XsecError::InvalidLock(format!("sample '{}' {reason}", self.name));
        let brackets = self.deferred_brackets.as_ref().ok_or_else(|| {
            invalid("is deferred off-node without 1D bracketing data; provide a PackRegistry to explain it")
        })?;
        let has_anchor = self.process.is_some() || self.generator_xsec_pb.is_some();
        if has_anchor && brackets.process.is_none() && self.term("anchor").is_none() {
            return Err(invalid(
                "has an off-node N-D or non-1D anchor without 1D bracketing data; provide a PackRegistry to explain it",
            ));
        }

        let mut product = FactorProduct::default();
        if let Some(bracket) = &brackets.process {
            let node = bracket_derivation(bracket, self.signed)?;
            product.push("anchor", &bracket.reference, 1, node)?;
        }
        for term in &self.terms {
            product.push(
                &term.role,
                term.label(),
                term.power,
                self.term_derivation(term),
            )?;
        }
        for bracket in &brackets.brs {
            let node = bracket_derivation(bracket, false)?;
            product.push("br", &bracket.reference, bracket.power, node)?;
        }
        if product.factors.is_empty() {
            return Err(XsecError::InvalidLock(format!(
                "deferred sample '{}' has no bracketing or factor terms",
                self.name
            )));
        }
        Ok(product.into_derivation())
    }

    fn anchor_from_registry(
        &self,
        reg: &PackRegistry,
        sources: &mut BTreeMap<String, SourceEntry>,
    ) -> Result<Option<Anchor>> {
        if let Some(reference) = &self.process {
            let (pack, process) = resolve_pinned_process_strict(reference, self.sqrt_s_gev, reg)?;
            add_missing(
                sources,
                pack.cited_sources(&process.source, &process.method_refs),
            );
            let mut eval = process.evaluate(&process.select_params(&self.params))?;
            reg.expand_process(pack, process, &self.params, &mut eval.provenance);
            return Ok(Some(Anchor {
                label: pack.pinned_ref(&process.id.slug),
                derivation: eval.provenance,
                unc: Some(eval.unc),
            }));
        }
        Ok(self.generator_xsec_pb.map(|value| {
            let term = self.term("anchor");
            let source = term
                .and_then(|term| term.reference.as_ref())
                .or_else(|| self.refs.first());
            let matching = term.and_then(|term| term.matching);
            Anchor {
                label: format!("sigma_gen({})", self.name),
                derivation: self.generator_derivation(source, matching, XsecUnit::Pb, value),
                unc: None,
            }
        }))
    }

    /// Re-evaluate every factor from the mounted packs and compare with the recorded numbers.
    fn rebuild_from_registry(
        &self,
        reg: &PackRegistry,
        anchor: Option<Anchor>,
        sources: &mut BTreeMap<String, SourceEntry>,
    ) -> Result<Rebuilt> {
        let mut product = FactorProduct::default();
        let mut anchor_pb = None;
        let mut anchor_unc = None;
        if let Some(anchor) = anchor {
            anchor_pb = Some(anchor.derivation.value());
            anchor_unc = anchor.unc;
            product.push("anchor", &anchor.label, 1, anchor.derivation)?;
        }

        let mut brs = PackBrFactors {
            reg,
            params: &self.params,
            sources,
            uncs: BTreeMap::new(),
            notes: Vec::new(),
        };
        match &self.deferred_recipe {
            Some(recipe) => push_recipe(recipe, &mut product, &mut brs)?,
            // Exact sample: enrich the recorded BR terms with their pack derivations.
            None => {
                for term in self.terms.iter().filter(|term| term.role != "anchor") {
                    let br = (term.role == "br")
                        .then(|| reg.resolve_br(term.reference.as_deref()?).ok())
                        .flatten();
                    match br {
                        Some((pack, br)) => brs.push(pack, br, term.power, &mut product)?,
                        None => {
                            let node = self.term_derivation(term);
                            product.push(&term.role, term.label(), term.power, node)?;
                        }
                    }
                }
            }
        }

        let (uncs, notes) = (brs.uncs, brs.notes);
        let unc = match &self.unc {
            Some(unc) => Some(unc.clone()),
            None => combine_repeated_brs(self.process.as_deref(), anchor_unc.as_ref(), uncs)?,
        };
        let unc = unc
            .map(|unc| UncDerivation::from_theory_unc(&unc, notes))
            .transpose()?;

        let recomputed = product.value;
        let drifted = !self.agrees_with(anchor_pb, &product);
        Ok(Rebuilt {
            // A drifted product keeps the recomputed pack factors, so that the derivation tree
            // stays self-consistent and the report can show recorded against recomputed.
            derivation: if drifted {
                product.into_product()
            } else {
                product.into_derivation()
            },
            unc,
            drift: drifted.then(|| Drift {
                recorded: self.xsec_pb.unwrap_or(recomputed),
                recomputed,
            }),
        })
    }

    /// Whether the recorded cross section and factors match the ones recomputed from the packs.
    fn agrees_with(&self, anchor_pb: Option<f64>, product: &FactorProduct) -> bool {
        const TOLERANCE: f64 = 1e-9;
        let matches_record = |value: f64| {
            self.xsec_pb
                .is_none_or(|xsec| agrees_within(value, xsec, TOLERANCE))
        };
        matches_record(product.value)
            && self.factors.as_ref().is_none_or(|factors| {
                anchor_pb.is_none_or(|pb| agrees_within(pb, factors.anchor_pb, TOLERANCE))
                    && agrees_within(product.br_value, factors.br, TOLERANCE)
                    && matches_record(factors.product())
            })
    }
}

/// The re-evaluated anchor of a locked sample.
struct Anchor {
    label: String,
    derivation: Derivation,
    unc: Option<TheoryUnc>,
}

struct Rebuilt {
    derivation: Derivation,
    unc: Option<UncDerivation>,
    drift: Option<Drift>,
}

/// Recorded and recomputed cross sections that no longer agree.
struct Drift {
    recorded: f64,
    recomputed: f64,
}

/// Product of factors, with the branching-ratio part also tracked on its own.
struct FactorProduct {
    factors: Vec<ProductFactor>,
    value: f64,
    br_value: f64,
}

impl Default for FactorProduct {
    fn default() -> Self {
        Self {
            factors: Vec::new(),
            value: 1.0,
            br_value: 1.0,
        }
    }
}

impl FactorProduct {
    fn push(&mut self, role: &str, label: &str, power: i32, node: Derivation) -> Result<()> {
        let value = powi(node.value(), power)?;
        self.value *= value;
        if role == "br" {
            self.br_value *= value;
        }
        self.factors
            .push(ProductFactor::new(role, label, power, node));
        Ok(())
    }

    /// Returns the sole factor directly when `factors` has length 1 with `power == 1`, otherwise
    /// wraps all factors in `Derivation::Product`.
    fn into_derivation(mut self) -> Derivation {
        match &self.factors[..] {
            [factor] if factor.power == 1 => self.factors.remove(0).node,
            _ => self.into_product(),
        }
    }

    fn into_product(self) -> Derivation {
        Derivation::Product {
            factors: self.factors,
            unit: Some(XsecUnit::Pb),
            value: self.value,
        }
    }
}

/// Collects the uncertainties, notes, and sources of branching ratios taken from mounted packs.
struct PackBrFactors<'a> {
    reg: &'a PackRegistry,
    params: &'a BTreeMap<String, f64>,
    sources: &'a mut BTreeMap<String, SourceEntry>,
    /// Pinned reference to the ratio's uncertainty and the number of times it is applied.
    uncs: BTreeMap<String, (TheoryUnc, usize)>,
    notes: Vec<String>,
}

impl PackBrFactors<'_> {
    fn push(
        &mut self,
        pack: &Pack,
        br: &BranchingRatio,
        power: i32,
        product: &mut FactorProduct,
    ) -> Result<()> {
        add_missing(
            self.sources,
            pack.cited_sources(&br.source, &br.method_refs),
        );
        let (_, unc, _, mut derivation) = br.evaluate_with_provenance(self.params)?;
        self.reg.expand_br(pack, br, self.params, &mut derivation);
        let label = pack.pinned_ref(&br.id.slug);
        product.push("br", &label, power, derivation)?;
        if power > 1 {
            self.notes.push(format!(
                "{label}^{power}: self-correlated BR uncertainty scaled linearly by {power}x"
            ));
        }
        self.uncs.entry(label).or_insert((unc, 0)).1 += power.max(1) as usize;
        Ok(())
    }
}

/// Multiply in the factors of a deferred recipe: pack ratios (repeats grouped, in first-seen
/// order), then literal ratios, then every scalar that differs from one.
fn push_recipe(
    recipe: &DeferredRecipe,
    product: &mut FactorProduct,
    brs: &mut PackBrFactors<'_>,
) -> Result<()> {
    let mut references: Vec<(&str, i32)> = Vec::new();
    let mut literals = Vec::new();
    for term in &recipe.br {
        match term {
            BrTerm::Ref(id) => match references.iter_mut().find(|(seen, _)| seen == id) {
                Some((_, count)) => *count += 1,
                None => references.push((id, 1)),
            },
            BrTerm::Literal(literal) => literals.push(literal),
        }
    }
    for (id, count) in references {
        let (pack, br) = brs.reg.resolve_br(id)?;
        brs.push(pack, br, count, product)?;
    }
    for literal in literals {
        let node = Derivation::Transcribed {
            pack_id: String::new(),
            edition: String::new(),
            entry_id: "br".to_string(),
            coords: BTreeMap::new(),
            source_key: literal.source.clone(),
            locator: Some(format!("literal BR ({})", literal.source)),
            printed: Some(literal.value.to_string()),
            unit: None,
            value: literal.value,
            symbol: None,
        };
        product.push("br", &format!("BR({})", literal.source), 1, node)?;
    }
    for (role, value) in recipe.scalars() {
        if (value - 1.0).abs() > 1e-15 {
            product.push(role, role, 1, scalar_derivation(role, value))?;
        }
    }
    Ok(())
}

fn add_missing<'a>(
    sources: &mut BTreeMap<String, SourceEntry>,
    cited: impl Iterator<Item = &'a SourceEntry>,
) {
    for source in cited {
        sources
            .entry(source.key.clone())
            .or_insert_with(|| source.clone());
    }
}

fn scalar_derivation(role: &str, value: f64) -> Derivation {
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

/// Splits a parsed reference into `(pack_id, edition, entry_id)`, falling back to `("", "", reference)`
/// if unparsed.
fn split_reference(
    reference: &str,
    parsed: Option<(&str, &str, &str)>,
) -> (String, String, String) {
    match parsed {
        Some((pack_id, edition, slug)) => (
            pack_id.to_string(),
            edition.to_string(),
            format!("{pack_id}:{slug}"),
        ),
        None => (String::new(), String::new(), reference.to_string()),
    }
}

/// Interpolate linearly between the two recorded knots of an off-node 1D grid.
fn bracket_derivation(bracket: &DeferredBracket1D, signed: bool) -> Result<Derivation> {
    let reference = &bracket.reference;
    match bracket.method {
        InterpMethod::Linear => {}
        InterpMethod::Pchip => {
            return Err(XsecError::InvalidLock(format!(
                "cannot explain PCHIP interpolated bracket for '{reference}' without a PackRegistry (full grid knots are required for cubic Hermite slopes)"
            )))
        }
        InterpMethod::None => {
            return Err(XsecError::InvalidLock(format!(
                "cannot interpolate off-node bracket for '{reference}' with interp='none'"
            )))
        }
    }
    let scale = bracket.scale;
    let u_lo = scale.transform(bracket.lo_x);
    let h = scale.transform(bracket.hi_x) - u_lo;
    if !h.is_finite() || h <= 0.0 {
        return Err(XsecError::InvalidLock(format!(
            "invalid deferred bracket interval [{}, {}] for '{reference}'",
            bracket.lo_x, bracket.hi_x
        )));
    }
    let t = (scale.transform(bracket.query) - u_lo) / h;
    let lerp = |lo: f64, hi: f64| lo + t * (hi - lo);
    let (value_space, value) = if signed || bracket.lo_val <= 0.0 || bracket.hi_val <= 0.0 {
        (ValueSpace::Linear, lerp(bracket.lo_val, bracket.hi_val))
    } else {
        let log_value = lerp(libm::log(bracket.lo_val), libm::log(bracket.hi_val));
        (ValueSpace::Log, libm::exp(log_value))
    };

    let (pack_id, edition, entry_id) = split_reference(reference, parse_pinned_ref(reference));
    let knot = |x: f64, value: f64| {
        Box::new(Derivation::Transcribed {
            pack_id: pack_id.clone(),
            edition: edition.clone(),
            entry_id: entry_id.clone(),
            coords: BTreeMap::from([(bracket.axis.clone(), x)]),
            source_key: bracket.source_key.clone().unwrap_or_default(),
            locator: bracket.locator.clone(),
            printed: None,
            unit: bracket.unit,
            value,
            symbol: None,
        })
    };
    Ok(Derivation::Interpolated {
        method: InterpMethod::Linear,
        axis: bracket.axis.clone(),
        query: bracket.query,
        scale,
        t,
        lower: knot(bracket.lo_x, bracket.lo_val),
        upper: knot(bracket.hi_x, bracket.hi_val),
        pchip_slopes: None,
        value_space: Some(value_space),
        unit: bracket.unit,
        value,
        symbol: None,
        pack_id,
        edition,
        entry_id,
    })
}
