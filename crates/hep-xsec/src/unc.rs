use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

use crate::error::{Result, XsecError};
use crate::units::CrossSection;

/// Asymmetric relative uncertainty with non-negative magnitudes.
///
/// For example, `+4.6% / -6.7%` is stored as `AsymRel { down: 0.067, up: 0.046 }`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AsymRel {
    pub down: f64,
    pub up: f64,
}

/// pyhf `normsys` modifier payload (`{"hi": 1 + up, "lo": 1 - down}`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PyhfNormSys {
    pub hi: f64,
    pub lo: f64,
}

impl AsymRel {
    pub fn new(down: f64, up: f64) -> Result<Self> {
        if !down.is_finite() || down < 0.0 {
            return Err(XsecError::InvalidUncertainty(format!(
                "uncertainty down magnitude must be finite and >= 0 (got {down})"
            )));
        }
        if !up.is_finite() || up < 0.0 {
            return Err(XsecError::InvalidUncertainty(format!(
                "uncertainty up magnitude must be finite and >= 0 (got {up})"
            )));
        }
        Ok(Self { down, up })
    }

    pub const fn zero() -> Self {
        Self { down: 0.0, up: 0.0 }
    }

    pub fn symmetric(rel: f64) -> Result<Self> {
        Self::new(rel, rel)
    }

    /// Convert to Combine asymmetric `lnN` pair `(kappa_down, kappa_up) = (1 - down, 1 + up)`.
    /// Never symmetrizes asymmetric uncertainties (e.g. HH `+7.3% / -21.0%` stays `(0.790, 1.073)`).
    /// Rejects non-physical downward uncertainties (`down >= 1.0`, which would emit `kappa_down <= 0`).
    pub fn to_combine_lnn(self) -> Result<(f64, f64)> {
        let valid = Self::new(self.down, self.up)?;
        if valid.down >= 1.0 {
            return Err(XsecError::InvalidUncertainty(format!(
                "cannot convert down relative uncertainty {} (>= 1.0) to Combine lnN: kappa_down = {} <= 0",
                valid.down,
                1.0 - valid.down
            )));
        }
        let kappa_down = 1.0 - valid.down;
        let kappa_up = 1.0 + valid.up;
        if !kappa_down.is_finite() || kappa_down <= 0.0 || !kappa_up.is_finite() {
            return Err(XsecError::InvalidUncertainty(format!(
                "non-physical Combine lnN pair ({kappa_down}, {kappa_up})"
            )));
        }
        Ok((kappa_down, kappa_up))
    }

    /// Convert to a `pyhf` `normsys` dictionary payload (`{"hi": 1 + up, "lo": 1 - down}`).
    /// Rejects non-physical downward uncertainties (`down >= 1.0`, which would emit `lo <= 0`).
    pub fn to_pyhf_normsys(self) -> Result<PyhfNormSys> {
        let (lo, hi) = self.to_combine_lnn()?;
        Ok(PyhfNormSys { hi, lo })
    }
}

/// How uncertainty numbers are expressed in a pack table or scalar record.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UncKind {
    /// Fractional relative magnitude (`0.05` = `5%`).
    Rel,
    /// Percent relative magnitude (`5.0` = `5%`).
    RelPercent,
    /// Absolute magnitude in the record's own cross-section unit.
    Abs,
}

impl UncKind {
    /// Convert a raw `(down, up)` pair into fractional relative `AsymRel`.
    pub fn to_asym_rel(self, down: f64, up: f64, central_in_same_unit: f64) -> Result<AsymRel> {
        if !down.is_finite() || down < 0.0 || !up.is_finite() || up < 0.0 {
            return Err(XsecError::InvalidUncertainty(format!(
                "raw uncertainty components must be finite and non-negative (down={down}, up={up})"
            )));
        }
        match self {
            Self::Rel => AsymRel::new(down, up),
            Self::RelPercent => AsymRel::new(down * 0.01, up * 0.01),
            Self::Abs => {
                let denom = central_in_same_unit.abs();
                if !denom.is_finite() || denom == 0.0 {
                    return Err(XsecError::InvalidUncertainty(
                        "cannot convert absolute uncertainty to relative when central value is zero"
                            .to_string(),
                    ));
                }
                AsymRel::new(down / denom, up / denom)
            }
        }
    }
}

/// Working-group prescription for combining uncertainty components into a total.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TotalRule {
    /// Add components in quadrature: `sqrt(sum_i delta_i^2)` separately for down and up.
    Quadrature,
    /// Add components linearly: `sum_i delta_i` (e.g. LHCHWG HH scale + m_t).
    Linear,
    /// Take the envelope `max_i delta_i` separately for down and up.
    Envelope,
    /// Return the working group's explicitly quoted total stored in `given_total`.
    Given,
}

/// One named relative uncertainty component with an optional correlation tag.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UncComponent {
    pub down: f64,
    pub up: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation: Option<String>,
}

impl UncComponent {
    pub fn new(down: f64, up: f64, correlation: Option<String>) -> Result<Self> {
        let rel = AsymRel::new(down, up)?;
        Ok(Self {
            down: rel.down,
            up: rel.up,
            correlation,
        })
    }

    pub fn asym_rel(&self) -> AsymRel {
        AsymRel {
            down: self.down,
            up: self.up,
        }
    }
}

/// Structured, asymmetric theoretical uncertainty with declared combination rule and correlation tags.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TheoryUnc {
    pub total_rule: TotalRule,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub given_total: Option<AsymRel>,
    #[serde(default)]
    pub components: BTreeMap<String, UncComponent>,
}

impl TheoryUnc {
    pub fn new(
        total_rule: TotalRule,
        given_total: Option<AsymRel>,
        components: BTreeMap<String, UncComponent>,
    ) -> Result<Self> {
        let unc = Self {
            total_rule,
            given_total,
            components,
        };
        unc.validate()?;
        Ok(unc)
    }

    pub fn zero() -> Self {
        Self {
            total_rule: TotalRule::Quadrature,
            given_total: None,
            components: BTreeMap::new(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        for (name, c) in &self.components {
            if !c.down.is_finite() || c.down < 0.0 || !c.up.is_finite() || c.up < 0.0 {
                return Err(XsecError::InvalidUncertainty(format!(
                    "component '{name}' has invalid bounds (down={}, up={})",
                    c.down, c.up
                )));
            }
        }
        if let Some(gt) = self.given_total {
            AsymRel::new(gt.down, gt.up)?;
        }
        if self.total_rule == TotalRule::Given && self.given_total.is_none() {
            return Err(XsecError::InvalidUncertainty(
                "total_rule = 'given' requires a non-empty given_total".to_string(),
            ));
        }
        let has_pdf = self.components.contains_key("pdf");
        let has_alphas = self.components.contains_key("alphas");
        let has_pdf_alphas = self.components.contains_key("pdf_alphas");
        if has_pdf_alphas && (has_pdf || has_alphas) {
            return Err(XsecError::InvalidUncertainty(
                "cannot declare 'pdf_alphas' alongside separate 'pdf' or 'alphas' components"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// Compute the total relative uncertainty according to this record's declared `total_rule`.
    pub fn total(&self) -> Result<AsymRel> {
        self.validate()?;
        match self.total_rule {
            TotalRule::Given => self.given_total.ok_or_else(|| {
                XsecError::InvalidUncertainty("missing given_total for total_rule=given".into())
            }),
            TotalRule::Quadrature => {
                let mut sum_dn2 = 0.0;
                let mut sum_up2 = 0.0;
                for c in self.components.values() {
                    sum_dn2 += c.down * c.down;
                    sum_up2 += c.up * c.up;
                }
                AsymRel::new(libm::sqrt(sum_dn2), libm::sqrt(sum_up2))
            }
            TotalRule::Linear => {
                let mut sum_dn = 0.0;
                let mut sum_up = 0.0;
                for c in self.components.values() {
                    sum_dn += c.down;
                    sum_up += c.up;
                }
                AsymRel::new(sum_dn, sum_up)
            }
            TotalRule::Envelope => {
                let mut max_dn: f64 = 0.0;
                let mut max_up: f64 = 0.0;
                for c in self.components.values() {
                    if c.down > max_dn {
                        max_dn = c.down;
                    }
                    if c.up > max_up {
                        max_up = c.up;
                    }
                }
                AsymRel::new(max_dn, max_up)
            }
        }
    }

    pub fn to_combine_lnn(&self) -> Result<(f64, f64)> {
        self.total()?.to_combine_lnn()
    }

    pub fn to_pyhf_normsys(&self) -> Result<PyhfNormSys> {
        self.total()?.to_pyhf_normsys()
    }

    /// Scale all relative uncertainties linearly by a non-negative finite factor.
    ///
    /// Used when an identical uncertain factor is raised to an integer power (e.g. `BR^2`
    /// where `d(BR^2)/BR^2 = 2 * dBR/BR`, 100% self-correlated).
    pub fn scale_linear(&self, factor: f64) -> Result<Self> {
        self.validate()?;
        if !factor.is_finite() || factor < 0.0 {
            return Err(XsecError::InvalidUncertainty(format!(
                "linear uncertainty scale factor must be finite and >= 0 (got {factor})"
            )));
        }
        let given_total = self
            .given_total
            .map(|gt| AsymRel::new(gt.down * factor, gt.up * factor))
            .transpose()?;
        let mut components = BTreeMap::new();
        for (k, c) in &self.components {
            components.insert(
                k.clone(),
                UncComponent::new(c.down * factor, c.up * factor, c.correlation.clone())?,
            );
        }
        TheoryUnc::new(self.total_rule, given_total, components)
    }

    /// Combine uncertainties for a sum of processes (e.g. `W+H + W-H` or `Slep_L + Slep_R`).
    ///
    /// Rules (RFC §3.2):
    /// - Components sharing the same correlation tag add **linearly** in absolute cross section.
    /// - Components with different tags (or untagged within the same pack) add in **quadrature**.
    /// - Summing processes from **different packs** requires explicit correlation declarations:
    ///   either a `correlation` tag on each component (added linearly when matching), or listing
    ///   the component name in `declared_cross_pack_tags` to acknowledge it is explicitly
    ///   uncorrelated across packs (summed in quadrature).
    /// - Empty-component `TotalRule::Given` terms are folded via an explicit untagged `"total"`
    ///   component (and subject to the cross-pack guard unless `"total"` is declared).
    /// - When terms mix `pdf_alphas` with separate `pdf`/`alphas`, `pdf`/`alphas` are coalesced
    ///   into `pdf_alphas` (preserving `pdf`'s correlation tag) before aggregation.
    /// - When mixing `TotalRule` semantics (e.g. `Linear` + `Quadrature`, `Envelope`, or
    ///   component-bearing `Given`), the exact combined total is preserved in `TotalRule::Given`
    ///   so `total()` never silently underestimates while keeping per-component breakdowns intact.
    pub fn sum_processes(
        terms: &[ProcessSumTerm<'_>],
        declared_cross_pack_tags: &BTreeSet<String>,
    ) -> Result<(CrossSection, TheoryUnc)> {
        if terms.is_empty() {
            return Err(XsecError::InvalidUncertainty(
                "cannot sum an empty list of processes".to_string(),
            ));
        }

        let mut total_xsec = terms[0].xsec;
        for term in &terms[1..] {
            total_xsec = total_xsec.checked_add(term.xsec)?;
        }
        let total_pb = total_xsec.pb().abs();
        if total_pb == 0.0 {
            return Err(XsecError::InvalidUncertainty(
                "summed cross section is zero; cannot normalize relative uncertainties".to_string(),
            ));
        }

        let any_has_pdf_alphas = terms
            .iter()
            .any(|t| t.unc.components.contains_key("pdf_alphas"));
        let any_has_split_pdf = terms.iter().any(|t| {
            t.unc.components.contains_key("pdf") || t.unc.components.contains_key("alphas")
        });
        let coalesce_pdf_alphas = any_has_pdf_alphas && any_has_split_pdf;

        struct NormalizedTerm<'a> {
            pack_id: &'a str,
            abs_xsec_pb: f64,
            total_rule: TotalRule,
            term_total: AsymRel,
            quadrature_exact: bool,
            components: BTreeMap<String, UncComponent>,
            coalesced_from_pdf: bool,
            coalesced_from_alphas: bool,
        }

        let mut norm_terms = Vec::with_capacity(terms.len());
        for term in terms {
            let term_total = term.unc.total()?;
            let mut comps = term.unc.components.clone();
            let mut quadrature_exact = term.unc.total_rule == TotalRule::Quadrature;

            // (a) Fold empty-component `TotalRule::Given` terms into an explicit untagged `"total"` component.
            if term.unc.total_rule == TotalRule::Given && comps.is_empty() {
                if term_total.down > 0.0 || term_total.up > 0.0 {
                    comps.insert(
                        "total".to_string(),
                        UncComponent::new(term_total.down, term_total.up, None)?,
                    );
                }
                quadrature_exact = true;
            }

            // (b) Coalesce `pdf`/`alphas` into `pdf_alphas` when mixed across terms.
            let mut coalesced_from_pdf = false;
            let mut coalesced_from_alphas = false;
            if coalesce_pdf_alphas && !comps.contains_key("pdf_alphas") {
                let pdf_opt = comps.remove("pdf");
                let alphas_opt = comps.remove("alphas");
                if pdf_opt.is_some() || alphas_opt.is_some() {
                    coalesced_from_pdf = pdf_opt.is_some();
                    coalesced_from_alphas = alphas_opt.is_some();
                    let (pd, pu, pcorr) = match pdf_opt {
                        Some(c) => (c.down, c.up, c.correlation),
                        None => (0.0, 0.0, None),
                    };
                    let (ad, au, acorr) = match alphas_opt {
                        Some(c) => (c.down, c.up, c.correlation),
                        None => (0.0, 0.0, None),
                    };
                    let (dn, up) = match term.unc.total_rule {
                        TotalRule::Linear => (pd + ad, pu + au),
                        TotalRule::Envelope => (pd.max(ad), pu.max(au)),
                        TotalRule::Quadrature | TotalRule::Given => {
                            (libm::sqrt(pd * pd + ad * ad), libm::sqrt(pu * pu + au * au))
                        }
                    };
                    let corr = pcorr.or(acorr);
                    comps.insert("pdf_alphas".to_string(), UncComponent::new(dn, up, corr)?);
                }
            }

            norm_terms.push(NormalizedTerm {
                pack_id: term.pack_id,
                abs_xsec_pb: term.xsec.pb().abs(),
                total_rule: term.unc.total_rule,
                term_total,
                quadrature_exact,
                components: comps,
                coalesced_from_pdf,
                coalesced_from_alphas,
            });
        }

        // Cross-pack correlation safety check: if distinct packs appear, every component present
        // across normalized terms (including `"total"` from empty-component Given terms) must have
        // an explicit correlation tag or be listed in `declared_cross_pack_tags`.
        let unique_packs: BTreeSet<&str> = terms.iter().map(|t| t.pack_id).collect();
        let cross_pack = unique_packs.len() > 1;
        if cross_pack {
            let first_pack = terms[0].pack_id;
            for nt in &norm_terms {
                for (comp_name, comp) in &nt.components {
                    let mut declared =
                        comp.correlation.is_some() || declared_cross_pack_tags.contains(comp_name);
                    if !declared && comp_name == "pdf_alphas" {
                        if nt.coalesced_from_pdf && nt.coalesced_from_alphas {
                            declared = declared_cross_pack_tags.contains("pdf")
                                && declared_cross_pack_tags.contains("alphas");
                        } else if nt.coalesced_from_pdf {
                            declared = declared_cross_pack_tags.contains("pdf");
                        } else if nt.coalesced_from_alphas {
                            declared = declared_cross_pack_tags.contains("alphas");
                        }
                    }
                    if !declared {
                        let other = unique_packs
                            .iter()
                            .copied()
                            .find(|&p| p != nt.pack_id)
                            .unwrap_or(first_pack);
                        return Err(XsecError::UncorrelatedCrossPackSum {
                            left_pack: nt.pack_id.to_string(),
                            right_pack: other.to_string(),
                            component: comp_name.clone(),
                        });
                    }
                }
            }
        }

        // Aggregate per component name:
        // Within each component name, group contributions by correlation tag:
        //   Some(tag) -> sum linearly in absolute pb
        //   None      -> each term is an independent quadrature group
        // Then combine distinct correlation groups in quadrature.
        let mut all_names: BTreeSet<String> = BTreeSet::new();
        for nt in &norm_terms {
            for name in nt.components.keys() {
                all_names.insert(name.clone());
            }
        }

        let mut combined_components = BTreeMap::new();
        let mut corr_excess_dn2 = 0.0;
        let mut corr_excess_up2 = 0.0;

        for name in &all_names {
            let mut tagged_abs: BTreeMap<String, (f64, f64)> = BTreeMap::new();
            let mut tagged_sq_abs: BTreeMap<String, (f64, f64)> = BTreeMap::new();
            let mut untagged_abs: Vec<(f64, f64)> = Vec::new();
            let mut single_tag: Option<Option<&str>> = None;

            for nt in &norm_terms {
                if let Some(comp) = nt.components.get(name) {
                    let abs_dn = nt.abs_xsec_pb * comp.down;
                    let abs_up = nt.abs_xsec_pb * comp.up;
                    match &comp.correlation {
                        Some(tag) => {
                            let entry = tagged_abs.entry(tag.clone()).or_insert((0.0, 0.0));
                            entry.0 += abs_dn;
                            entry.1 += abs_up;
                            let sq_entry = tagged_sq_abs.entry(tag.clone()).or_insert((0.0, 0.0));
                            sq_entry.0 += abs_dn * abs_dn;
                            sq_entry.1 += abs_up * abs_up;
                            single_tag = match single_tag {
                                None => Some(Some(tag.as_str())),
                                Some(Some(prev)) if prev == tag => Some(Some(prev)),
                                _ => Some(None),
                            };
                        }
                        None => {
                            untagged_abs.push((abs_dn, abs_up));
                            single_tag = Some(None);
                        }
                    }
                }
            }

            let mut dn2 = 0.0;
            let mut up2 = 0.0;
            for (tag, (d, u)) in &tagged_abs {
                dn2 += d * d;
                up2 += u * u;
                let (sq_d, sq_u) = tagged_sq_abs[tag];
                corr_excess_dn2 += (d * d - sq_d).max(0.0);
                corr_excess_up2 += (u * u - sq_u).max(0.0);
            }
            for (d, u) in &untagged_abs {
                dn2 += d * d;
                up2 += u * u;
            }
            let preserved_tag = single_tag.flatten().map(str::to_string);
            combined_components.insert(
                name.clone(),
                UncComponent::new(
                    libm::sqrt(dn2) / total_pb,
                    libm::sqrt(up2) / total_pb,
                    preserved_tag,
                )?,
            );
        }

        // (c) Preserve exact combination rule semantics:
        // - All Linear -> Linear
        // - All Quadrature (including folded empty-component Given) -> Quadrature
        // - Mixed rules / Envelope / component-bearing Given -> Given with exact total preserving
        //   each term's true total() plus all cross-term positive correlation covariances.
        let all_linear = norm_terms.iter().all(|t| t.total_rule == TotalRule::Linear);
        let all_quad_exact = norm_terms.iter().all(|t| t.quadrature_exact);

        let unc = if all_linear {
            TheoryUnc::new(TotalRule::Linear, None, combined_components)?
        } else if all_quad_exact {
            TheoryUnc::new(TotalRule::Quadrature, None, combined_components)?
        } else {
            let mut tot_dn2 = corr_excess_dn2;
            let mut tot_up2 = corr_excess_up2;
            for nt in &norm_terms {
                let ad = nt.abs_xsec_pb * nt.term_total.down;
                let au = nt.abs_xsec_pb * nt.term_total.up;
                tot_dn2 += ad * ad;
                tot_up2 += au * au;
            }
            let given = AsymRel::new(
                libm::sqrt(tot_dn2) / total_pb,
                libm::sqrt(tot_up2) / total_pb,
            )?;
            TheoryUnc::new(TotalRule::Given, Some(given), combined_components)?
        };
        Ok((total_xsec, unc))
    }

    /// Combine relative uncertainties of independent multiplicative factors in quadrature
    /// (separately up and down — the standard HEP convention for `sigma * BR * eps`).
    ///
    /// Returns `TotalRule::Quadrature` when every non-zero factor is strictly
    /// `TotalRule::Quadrature` with non-empty components; otherwise returns `TotalRule::Given`
    /// carrying the exact quadrature-combined total alongside all merged components so
    /// `TotalRule::Given`, `Linear`, and `Envelope` factors are never dropped or degraded.
    pub fn product_independent(factors: &[&TheoryUnc]) -> Result<TheoryUnc> {
        let mut dn2 = 0.0;
        let mut up2 = 0.0;
        let mut components: BTreeMap<String, UncComponent> = BTreeMap::new();
        let mut all_pure_quadrature = true;

        for unc in factors {
            let tot = unc.total()?;
            dn2 += tot.down * tot.down;
            up2 += tot.up * tot.up;

            let is_zero_empty = tot.down == 0.0 && tot.up == 0.0 && unc.components.is_empty();
            let is_pure_quad =
                unc.total_rule == TotalRule::Quadrature && !unc.components.is_empty();
            if !is_pure_quad && !is_zero_empty {
                all_pure_quadrature = false;
            }

            for (k, v) in &unc.components {
                components
                    .entry(k.clone())
                    .and_modify(|existing| {
                        existing.down = libm::sqrt(existing.down * existing.down + v.down * v.down);
                        existing.up = libm::sqrt(existing.up * existing.up + v.up * v.up);
                        if existing.correlation != v.correlation {
                            existing.correlation = None;
                        }
                    })
                    .or_insert_with(|| v.clone());
            }
        }

        if components.contains_key("pdf_alphas")
            && (components.contains_key("pdf") || components.contains_key("alphas"))
        {
            let pdf = components.remove("pdf");
            let alphas = components.remove("alphas");
            if let Some(entry) = components.get_mut("pdf_alphas") {
                for extra in [pdf, alphas].into_iter().flatten() {
                    entry.down = libm::sqrt(entry.down * entry.down + extra.down * extra.down);
                    entry.up = libm::sqrt(entry.up * entry.up + extra.up * extra.up);
                    if entry.correlation != extra.correlation {
                        entry.correlation = None;
                    }
                }
            }
        }

        let given = AsymRel::new(libm::sqrt(dn2), libm::sqrt(up2))?;
        if all_pure_quadrature && !components.is_empty() {
            TheoryUnc::new(TotalRule::Quadrature, None, components)
        } else {
            TheoryUnc::new(TotalRule::Given, Some(given), components)
        }
    }
}

/// One term in a correlated process sum (`TheoryUnc::sum_processes`).
pub struct ProcessSumTerm<'a> {
    pub pack_id: &'a str,
    pub xsec: CrossSection,
    pub unc: &'a TheoryUnc,
}

/// One term with full [`crate::provenance::Derivation`] provenance for [`TheoryUnc::sum_processes_with_provenance`].
pub struct ProvenanceSumTerm<'a> {
    pub pack_id: &'a str,
    pub xsec: CrossSection,
    pub unc: &'a TheoryUnc,
    pub derivation: &'a crate::provenance::Derivation,
}

/// Combined cross section, correlated uncertainty, and self-verifying `Derivation::Sum` provenance.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub struct ProcessSumResult {
    pub xsec: CrossSection,
    pub unc: TheoryUnc,
    pub derivation: crate::provenance::Derivation,
    pub unc_derivation: crate::provenance::UncDerivation,
}

impl TheoryUnc {
    /// Combine processes via [`Self::sum_processes`] and emit a verified [`crate::provenance::Derivation::Sum`]
    /// plus correlation-tag uncertainty breakdown in [`ProcessSumResult`].
    pub fn sum_processes_with_provenance(
        terms: &[ProvenanceSumTerm<'_>],
        declared_cross_pack_tags: &BTreeSet<String>,
    ) -> Result<ProcessSumResult> {
        let plain: Vec<ProcessSumTerm<'_>> = terms
            .iter()
            .map(|t| ProcessSumTerm {
                pack_id: t.pack_id,
                xsec: t.xsec,
                unc: t.unc,
            })
            .collect();
        let (xsec, unc) = Self::sum_processes(&plain, declared_cross_pack_tags)?;
        let deriv_terms = terms.iter().map(|t| t.derivation.clone()).collect();
        let derivation = crate::provenance::Derivation::Sum {
            terms: deriv_terms,
            unit: Some(crate::units::XsecUnit::Pb),
            value: xsec.pb(),
        };
        let _ = derivation.recompute_value()?;
        let unc_derivation = crate::provenance::UncDerivation::from_theory_unc(&unc, Vec::new())?;
        Ok(ProcessSumResult {
            xsec,
            unc,
            derivation,
            unc_derivation,
        })
    }
}
