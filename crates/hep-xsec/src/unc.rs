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

impl TotalRule {
    /// The spelling used in serialized files, reports, and the CLI and Python APIs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Quadrature => "quadrature",
            Self::Linear => "linear",
            Self::Envelope => "envelope",
            Self::Given => "given",
        }
    }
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
        if let Some(tag) = &correlation {
            if tag.trim().is_empty() {
                return Err(XsecError::InvalidUncertainty(
                    "uncertainty correlation tag must be non-empty when specified".to_string(),
                ));
            }
        }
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
            if let Some(tag) = &c.correlation {
                if tag.trim().is_empty() {
                    return Err(XsecError::InvalidUncertainty(format!(
                        "component '{name}' has an empty or whitespace-only correlation tag"
                    )));
                }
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

        struct NormalizedTerm {
            xsec_pb: f64,
            total_rule: TotalRule,
            term_total: AsymRel,
            quadrature_exact: bool,
            components: BTreeMap<String, UncComponent>,
        }

        let unique_packs: BTreeSet<&str> = terms.iter().map(|t| t.pack_id).collect();
        let cross_pack = unique_packs.len() > 1;
        let first_pack = terms[0].pack_id;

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

            // (b) Cross-pack correlation safety check BEFORE coalescing `pdf`/`alphas` into
            // `pdf_alphas` so an untagged `alphas` can never piggyback on `pdf`'s tag.
            if cross_pack {
                for (comp_name, comp) in &comps {
                    let declared = comp.correlation.is_some()
                        || declared_cross_pack_tags.contains(comp_name)
                        || (coalesce_pdf_alphas
                            && matches!(comp_name.as_str(), "pdf" | "alphas")
                            && declared_cross_pack_tags.contains("pdf_alphas"));
                    if !declared {
                        let other = unique_packs
                            .iter()
                            .copied()
                            .find(|&p| p != term.pack_id)
                            .unwrap_or(first_pack);
                        return Err(XsecError::UncorrelatedCrossPackSum {
                            left_pack: term.pack_id.to_string(),
                            right_pack: other.to_string(),
                            component: comp_name.clone(),
                        });
                    }
                }
            }

            // (c) Coalesce `pdf`/`alphas` into `pdf_alphas` when mixed across terms.
            // Only preserve a correlation tag when both agree (or only one of the two exists) —
            // never promote an untagged or differently-tagged `alphas` to `pdf`'s tag.
            if coalesce_pdf_alphas && !comps.contains_key("pdf_alphas") {
                let pdf_opt = comps.remove("pdf");
                let alphas_opt = comps.remove("alphas");
                if pdf_opt.is_some() || alphas_opt.is_some() {
                    let corr = match (&pdf_opt, &alphas_opt) {
                        (Some(p), Some(a)) => {
                            if p.correlation == a.correlation {
                                p.correlation.clone()
                            } else {
                                None
                            }
                        }
                        (Some(p), None) => p.correlation.clone(),
                        (None, Some(a)) => a.correlation.clone(),
                        (None, None) => None,
                    };
                    let (pd, pu) = match pdf_opt {
                        Some(c) => (c.down, c.up),
                        None => (0.0, 0.0),
                    };
                    let (ad, au) = match alphas_opt {
                        Some(c) => (c.down, c.up),
                        None => (0.0, 0.0),
                    };
                    let (dn, up) = match term.unc.total_rule {
                        TotalRule::Linear => (pd + ad, pu + au),
                        TotalRule::Envelope => (pd.max(ad), pu.max(au)),
                        TotalRule::Quadrature | TotalRule::Given => {
                            (libm::sqrt(pd * pd + ad * ad), libm::sqrt(pu * pu + au * au))
                        }
                    };
                    comps.insert("pdf_alphas".to_string(), UncComponent::new(dn, up, corr)?);
                }
            }

            norm_terms.push(NormalizedTerm {
                xsec_pb: term.xsec.pb(),
                total_rule: term.unc.total_rule,
                term_total,
                quadrature_exact,
                components: comps,
            });
        }

        // Aggregate per component name using SIGNED `xsec_pb` so correlated opposite-sign
        // interference terms cancel linearly within each correlation tag:
        //   Some(tag) -> sum signed `xsec_pb * rel` linearly
        //   None      -> each term is an independent quadrature group
        // Then combine distinct correlation groups in quadrature.
        let mut all_names: BTreeSet<String> = BTreeSet::new();
        let mut tag_comp_names: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut tag_term_counts: BTreeMap<String, usize> = BTreeMap::new();
        for nt in &norm_terms {
            let mut seen_in_term: BTreeSet<&str> = BTreeSet::new();
            for (name, comp) in &nt.components {
                all_names.insert(name.clone());
                if let Some(tag) = &comp.correlation {
                    tag_comp_names
                        .entry(tag.clone())
                        .or_default()
                        .insert(name.clone());
                    if seen_in_term.insert(tag.as_str()) {
                        *tag_term_counts.entry(tag.clone()).or_insert(0) += 1;
                    }
                }
            }
        }
        let has_cross_name_tag = tag_comp_names.values().any(|names| names.len() > 1);
        let multi_term_tags: BTreeSet<String> = tag_term_counts
            .into_iter()
            .filter_map(|(tag, cnt)| (cnt > 1).then_some(tag))
            .collect();

        let mut combined_components = BTreeMap::new();
        let mut any_split_component = false;
        for name in &all_names {
            let mut tagged_signed: BTreeMap<String, (f64, f64)> = BTreeMap::new();
            let mut untagged_signed: Vec<(f64, f64)> = Vec::new();

            for nt in &norm_terms {
                if let Some(comp) = nt.components.get(name) {
                    let signed_dn = nt.xsec_pb * comp.down;
                    let signed_up = nt.xsec_pb * comp.up;
                    match &comp.correlation {
                        Some(tag) => {
                            let entry = tagged_signed.entry(tag.clone()).or_insert((0.0, 0.0));
                            entry.0 += signed_dn;
                            entry.1 += signed_up;
                        }
                        None => {
                            untagged_signed.push((signed_dn, signed_up));
                        }
                    }
                }
            }

            if tagged_signed.len() <= 1 && (tagged_signed.is_empty() || untagged_signed.is_empty())
            {
                // Single tag or purely untagged: preserve component key directly.
                let (dn, up, preserved_tag) =
                    if let Some((tag, (d, u))) = tagged_signed.into_iter().next() {
                        (d.abs(), u.abs(), Some(tag))
                    } else {
                        let mut dn2 = 0.0;
                        let mut up2 = 0.0;
                        for (d, u) in &untagged_signed {
                            dn2 += d * d;
                            up2 += u * u;
                        }
                        (libm::sqrt(dn2), libm::sqrt(up2), None)
                    };
                combined_components.insert(
                    name.clone(),
                    UncComponent::new(dn / total_pb, up / total_pb, preserved_tag)?,
                );
            } else {
                // Mixed correlation tags (or tagged + untagged) under the same component name:
                // aggregate per `(name, tag)` so every correlation tag survives into downstream
                // ledger/Combine/correctionlib exports without collapsing into an opaque residual.
                any_split_component = true;
                for (tag, (d, u)) in tagged_signed {
                    let base_key = format!("{name}__{}", sanitize_nuisance_token(&tag));
                    let mut key = base_key.clone();
                    let mut suffix = 2usize;
                    while combined_components.contains_key(&key) {
                        key = format!("{base_key}_{suffix}");
                        suffix += 1;
                    }
                    combined_components.insert(
                        key,
                        UncComponent::new(d.abs() / total_pb, u.abs() / total_pb, Some(tag))?,
                    );
                }
                if !untagged_signed.is_empty() {
                    let mut dn2 = 0.0;
                    let mut up2 = 0.0;
                    for (d, u) in &untagged_signed {
                        dn2 += d * d;
                        up2 += u * u;
                    }
                    let mut key = name.clone();
                    if combined_components.contains_key(&key) {
                        key = format!("{name}__untagged");
                        let mut suffix = 2usize;
                        while combined_components.contains_key(&key) {
                            key = format!("{name}__untagged_{suffix}");
                            suffix += 1;
                        }
                    }
                    combined_components.insert(
                        key,
                        UncComponent::new(
                            libm::sqrt(dn2) / total_pb,
                            libm::sqrt(up2) / total_pb,
                            None,
                        )?,
                    );
                }
            }
        }

        // Global per-tag signed shifts across all terms & components (for Envelope, Linear with
        // cross-name tags, and ensuring any combined total dominates every single nuisance tag).
        let mut all_tag_signed: BTreeMap<String, (f64, f64)> = BTreeMap::new();
        for nt in &norm_terms {
            for comp in nt.components.values() {
                if let Some(tag) = &comp.correlation {
                    let e = all_tag_signed.entry(tag.clone()).or_insert((0.0, 0.0));
                    e.0 += nt.xsec_pb * comp.down;
                    e.1 += nt.xsec_pb * comp.up;
                }
            }
        }
        let max_tag_dn = all_tag_signed
            .values()
            .map(|(d, _)| d.abs())
            .fold(0.0_f64, f64::max);
        let max_tag_up = all_tag_signed
            .values()
            .map(|(_, u)| u.abs())
            .fold(0.0_f64, f64::max);

        // (d) Preserve exact combination rule semantics:
        // - All Linear -> Linear (or exact Given if a correlation tag spans distinct component names)
        // - All Envelope -> Envelope (or exact Given if cross-name tags / distinct untagged names)
        // - All Quadrature (including folded empty-component Given, without cross-name tags) -> Quadrature
        // - Mixed rules / component-bearing Given -> Given with signed cross-term covariances
        //   (never clamping individual signed covariances and never injecting inactive Envelope terms).
        let active_rules: Vec<TotalRule> = norm_terms
            .iter()
            .filter(|t| {
                t.term_total.down > 0.0 || t.term_total.up > 0.0 || !t.components.is_empty()
            })
            .map(|t| t.total_rule)
            .collect();
        let all_linear = if active_rules.is_empty() {
            norm_terms.iter().all(|t| t.total_rule == TotalRule::Linear)
        } else {
            active_rules.iter().all(|&r| r == TotalRule::Linear)
        };
        let all_envelope =
            !active_rules.is_empty() && active_rules.iter().all(|&r| r == TotalRule::Envelope);
        let all_quad_exact = norm_terms.iter().all(|t| t.quadrature_exact) && !has_cross_name_tag;

        let unc = if all_linear && !has_cross_name_tag && !any_split_component {
            TheoryUnc::new(TotalRule::Linear, None, combined_components)?
        } else if all_linear {
            let mut lin_dn: f64 = all_tag_signed.values().map(|(d, _)| d.abs()).sum();
            let mut lin_up: f64 = all_tag_signed.values().map(|(_, u)| u.abs()).sum();
            let mut untagged_dn2 = 0.0_f64;
            let mut untagged_up2 = 0.0_f64;
            for nt in &norm_terms {
                let mut u_dn = 0.0_f64;
                let mut u_up = 0.0_f64;
                for comp in nt.components.values() {
                    if comp.correlation.is_none() {
                        u_dn += nt.xsec_pb * comp.down;
                        u_up += nt.xsec_pb * comp.up;
                    }
                }
                untagged_dn2 += u_dn * u_dn;
                untagged_up2 += u_up * u_up;
            }
            lin_dn += libm::sqrt(untagged_dn2);
            lin_up += libm::sqrt(untagged_up2);
            let given = AsymRel::new(lin_dn / total_pb, lin_up / total_pb)?;
            TheoryUnc::new(TotalRule::Given, Some(given), combined_components)?
        } else if all_envelope {
            // Exact envelope over correlated nuisance groups + quadrature of per-term untagged envelopes.
            let mut untagged_dn2 = 0.0_f64;
            let mut untagged_up2 = 0.0_f64;
            for nt in &norm_terms {
                let mut u_dn = 0.0_f64;
                let mut u_up = 0.0_f64;
                for comp in nt.components.values() {
                    if comp.correlation.is_none() {
                        u_dn = u_dn.max((nt.xsec_pb * comp.down).abs());
                        u_up = u_up.max((nt.xsec_pb * comp.up).abs());
                    }
                }
                untagged_dn2 += u_dn * u_dn;
                untagged_up2 += u_up * u_up;
            }
            let env_dn_rel = max_tag_dn.max(libm::sqrt(untagged_dn2)) / total_pb;
            let env_up_rel = max_tag_up.max(libm::sqrt(untagged_up2)) / total_pb;
            let candidate = TheoryUnc::new(TotalRule::Envelope, None, combined_components.clone())?;
            let cand_tot = candidate.total()?;
            if (cand_tot.down - env_dn_rel).abs() <= 1e-12
                && (cand_tot.up - env_up_rel).abs() <= 1e-12
            {
                candidate
            } else {
                let given = AsymRel::new(env_dn_rel, env_up_rel)?;
                TheoryUnc::new(TotalRule::Given, Some(given), combined_components)?
            }
        } else if all_quad_exact {
            TheoryUnc::new(TotalRule::Quadrature, None, combined_components)?
        } else {
            // Mixed rules, component-bearing Given, or cross-name correlation tags:
            // compute signed cross-term covariances without clamping individual cross-terms,
            // and never allow inactive Envelope components to inject covariance.
            let mut cov_tag_dn: BTreeMap<String, f64> = BTreeMap::new();
            let mut cov_tag_dn_sq: BTreeMap<String, f64> = BTreeMap::new();
            let mut cov_tag_up: BTreeMap<String, f64> = BTreeMap::new();
            let mut cov_tag_up_sq: BTreeMap<String, f64> = BTreeMap::new();
            let mut tot_dn2 = 0.0_f64;
            let mut tot_up2 = 0.0_f64;

            for nt in &norm_terms {
                let ad = nt.xsec_pb * nt.term_total.down;
                let au = nt.xsec_pb * nt.term_total.up;
                tot_dn2 += ad * ad;
                tot_up2 += au * au;

                match nt.total_rule {
                    TotalRule::Envelope => {
                        if let Some(tag) = active_envelope_tag(
                            &nt.components,
                            nt.term_total.down,
                            false,
                            &multi_term_tags,
                        ) {
                            *cov_tag_dn.entry(tag.clone()).or_insert(0.0) += ad;
                            *cov_tag_dn_sq.entry(tag).or_insert(0.0) += ad * ad;
                        }
                        if let Some(tag) = active_envelope_tag(
                            &nt.components,
                            nt.term_total.up,
                            true,
                            &multi_term_tags,
                        ) {
                            *cov_tag_up.entry(tag.clone()).or_insert(0.0) += au;
                            *cov_tag_up_sq.entry(tag).or_insert(0.0) += au * au;
                        }
                    }
                    TotalRule::Linear | TotalRule::Given => {
                        let mut term_tag_dn: BTreeMap<String, f64> = BTreeMap::new();
                        let mut term_tag_up: BTreeMap<String, f64> = BTreeMap::new();
                        for comp in nt.components.values() {
                            if let Some(tag) = &comp.correlation {
                                *term_tag_dn.entry(tag.clone()).or_insert(0.0) +=
                                    nt.xsec_pb * comp.down;
                                *term_tag_up.entry(tag.clone()).or_insert(0.0) +=
                                    nt.xsec_pb * comp.up;
                            }
                        }
                        for (tag, d) in term_tag_dn {
                            *cov_tag_dn.entry(tag.clone()).or_insert(0.0) += d;
                            *cov_tag_dn_sq.entry(tag).or_insert(0.0) += d * d;
                        }
                        for (tag, u) in term_tag_up {
                            *cov_tag_up.entry(tag.clone()).or_insert(0.0) += u;
                            *cov_tag_up_sq.entry(tag).or_insert(0.0) += u * u;
                        }
                    }
                    TotalRule::Quadrature => {
                        for comp in nt.components.values() {
                            if let Some(tag) = &comp.correlation {
                                let d = nt.xsec_pb * comp.down;
                                let u = nt.xsec_pb * comp.up;
                                *cov_tag_dn.entry(tag.clone()).or_insert(0.0) += d;
                                *cov_tag_dn_sq.entry(tag.clone()).or_insert(0.0) += d * d;
                                *cov_tag_up.entry(tag.clone()).or_insert(0.0) += u;
                                *cov_tag_up_sq.entry(tag.clone()).or_insert(0.0) += u * u;
                            }
                        }
                    }
                }
            }

            for (tag, d_sum) in &cov_tag_dn {
                let sq_d = cov_tag_dn_sq[tag];
                tot_dn2 += d_sum * d_sum - sq_d;
            }
            for (tag, u_sum) in &cov_tag_up {
                let sq_u = cov_tag_up_sq[tag];
                tot_up2 += u_sum * u_sum - sq_u;
            }

            let final_dn = libm::sqrt(tot_dn2.max(0.0)).max(max_tag_dn);
            let final_up = libm::sqrt(tot_up2.max(0.0)).max(max_tag_up);
            let given = AsymRel::new(final_dn / total_pb, final_up / total_pb)?;
            TheoryUnc::new(TotalRule::Given, Some(given), combined_components)?
        };
        Ok((total_xsec, unc))
    }

    /// Combine relative uncertainties of independent multiplicative factors in quadrature
    /// (separately up and down — the standard HEP convention for `sigma * BR * eps`).
    ///
    /// Thin wrapper over [`Self::product_factors`] for unlabelled factor slices (assigning the
    /// first factor [`UncFactorRole::Anchor`] and subsequent factors [`UncFactorRole::Br`] with
    /// `entry_ref: None` so distinct factors never collide or merge under a single key).
    pub fn product_independent(factors: &[&TheoryUnc]) -> Result<TheoryUnc> {
        let labelled: Vec<UncFactor<'_>> = factors
            .iter()
            .enumerate()
            .map(|(idx, &unc)| UncFactor {
                role: if idx == 0 {
                    UncFactorRole::Anchor
                } else {
                    UncFactorRole::Br
                },
                entry_ref: None,
                unc,
            })
            .collect();
        Self::product_factors(&labelled)
    }
}

/// Return the correlation tag of the active (envelope-defining) component for a `TotalRule::Envelope`
/// record in either the `down` (`is_up == false`) or `up` (`is_up == true`) direction.
///
/// Inactive components strictly smaller than `target` return `None` so they never inject spurious
/// cross-term covariance in mixed-rule aggregations. If multiple tagged components tie for the exact
/// maximum, prefers the first tag (in deterministic `BTreeMap` order) that participates in a multi-term
/// correlation group, otherwise the first active tag.
pub(crate) fn active_envelope_tag(
    components: &BTreeMap<String, UncComponent>,
    target: f64,
    is_up: bool,
    multi_term_tags: &BTreeSet<String>,
) -> Option<String> {
    if target <= 0.0 {
        return None;
    }
    let tol = 1e-15 * target.max(1.0);
    let mut first_active_tag: Option<String> = None;
    for comp in components.values() {
        let val = if is_up { comp.up } else { comp.down };
        if (val - target).abs() <= tol {
            if let Some(tag) = &comp.correlation {
                if multi_term_tags.contains(tag) {
                    return Some(tag.clone());
                }
                if first_active_tag.is_none() {
                    first_active_tag = Some(tag.clone());
                }
            }
        }
    }
    first_active_tag
}

/// Role of a factor inside [`TheoryUnc::product_factors`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UncFactorRole {
    Anchor,
    Br,
}

/// Labelled factor input for [`TheoryUnc::product_factors`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy)]
pub struct UncFactor<'a> {
    pub role: UncFactorRole,
    pub entry_ref: Option<&'a str>,
    pub unc: &'a TheoryUnc,
}

impl<'a> UncFactor<'a> {
    pub fn new(role: UncFactorRole, entry_ref: Option<&'a str>, unc: &'a TheoryUnc) -> Self {
        Self {
            role,
            entry_ref,
            unc,
        }
    }

    pub fn anchor(entry_ref: Option<&'a str>, unc: &'a TheoryUnc) -> Self {
        Self::new(UncFactorRole::Anchor, entry_ref, unc)
    }

    pub fn br(entry_ref: Option<&'a str>, unc: &'a TheoryUnc) -> Self {
        Self::new(UncFactorRole::Br, entry_ref, unc)
    }
}

/// Sanitize an arbitrary correlation key or identifier into a Combine / `correctionlib`-safe ASCII token.
pub fn sanitize_nuisance_token(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_underscore = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            prev_underscore = false;
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "nuis".to_string()
    } else if !trimmed.as_bytes()[0].is_ascii_alphabetic() {
        format!("n_{trimmed}")
    } else {
        trimmed.to_string()
    }
}

/// Canonical `(pack, slug)` stripped of `@edition` from `"pack@edition:slug"`, `"pack:slug@edition"`, or `"pack:slug"`.
pub fn canonical_pack_slug(entry_ref: &str) -> Option<(&str, &str)> {
    if let Some((pack, _ed, slug)) = crate::lock::parse_process_edition_ref(entry_ref) {
        return Some((pack, slug));
    }
    let (pack, slug) = entry_ref.split_once(':')?;
    if pack.is_empty() || slug.is_empty() {
        None
    } else {
        Some((pack, slug))
    }
}

/// Shared canonical correlation identity across `NormLedger`, Combine/`pyhf`, and `correctionlib`.
///
/// - Explicit non-empty `correlation` tag wins verbatim.
/// - Untagged component on a process-anchored sample (`sample_process = Some(...)`) resolves to
///   `<pack>:<slug>/<comp_name>` (no edition, no `sqrt_s`, no `params`).
/// - Untagged component on a generator-only sample (`sample_process = None`) returns `None`.
pub fn effective_correlation_key(
    sample_process: Option<&str>,
    comp_name: &str,
    explicit_correlation: Option<&str>,
) -> Option<String> {
    if let Some(tag) = explicit_correlation
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        return Some(tag.to_string());
    }
    let proc_ref = sample_process?;
    let (pack, slug) = canonical_pack_slug(proc_ref)?;
    Some(format!("{pack}:{slug}/{comp_name}"))
}

/// Canonical Combine & `correctionlib` nuisance prefix derived from a correlation key (`xsec_<token>`).
pub fn nuisance_name_from_correlation_key(key: &str) -> String {
    format!("xsec_{}", sanitize_nuisance_token(key))
}

/// One resolved nuisance contribution from [`effective_nuisance_components`], shared identically
/// across `NormLedger`, Combine/`pyhf`, and `correctionlib`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub struct EffectiveNuisance {
    /// Component name within the sample (e.g. `"thu"`, `"br_w_to_lnu"`, `"total"`, `"residual"`).
    pub component_name: String,
    /// Shared canonical correlation key (`Some(...)` for tagged or pack-derived components; `None`
    /// only for untagged generator-only samples without a pack `process`).
    pub correlation_key: Option<String>,
    /// Positive relative downward uncertainty magnitude (`0.05` = `-5%`).
    pub down_rel: f64,
    /// Positive relative upward uncertainty magnitude (`0.04` = `+4%`).
    pub up_rel: f64,
}

/// Return `true` if [`effective_nuisance_components`] falls back to the legacy `v0.1.0`
/// residual-quadrature decomposition (where missing BR/scale components were folded into a
/// per-sample `residual` nuisance rather than individually labelled components).
pub fn uses_legacy_residual_decomposition(sample_process: Option<&str>, unc: &TheoryUnc) -> bool {
    effective_nuisance_components(sample_process, unc)
        .map(|effs| effs.iter().any(|n| n.component_name == "residual"))
        .unwrap_or(false)
}

/// Decompose a sample's [`TheoryUnc`] into independent nuisance contributions using the unified
/// cross-sample correlation model shared by `NormLedger`, Combine/`pyhf`, and `correctionlib`.
pub fn effective_nuisance_components(
    sample_process: Option<&str>,
    unc: &TheoryUnc,
) -> Result<Vec<EffectiveNuisance>> {
    let mut out = Vec::new();
    match unc.total_rule {
        TotalRule::Quadrature if !unc.components.is_empty() => {
            for (name, comp) in &unc.components {
                if comp.down == 0.0 && comp.up == 0.0 {
                    continue;
                }
                out.push(EffectiveNuisance {
                    component_name: name.clone(),
                    correlation_key: effective_correlation_key(
                        sample_process,
                        name,
                        comp.correlation.as_deref(),
                    ),
                    down_rel: comp.down,
                    up_rel: comp.up,
                });
            }
            Ok(out)
        }
        TotalRule::Given => {
            let tot = unc.total()?;
            if unc.components.is_empty() {
                if tot.down > 0.0 || tot.up > 0.0 {
                    out.push(EffectiveNuisance {
                        component_name: "total".to_string(),
                        correlation_key: effective_correlation_key(sample_process, "total", None),
                        down_rel: tot.down,
                        up_rel: tot.up,
                    });
                }
                return Ok(out);
            }
            let mut grouped_tagged: BTreeMap<&str, (f64, f64, usize)> = BTreeMap::new();
            let mut untagged_dn2 = 0.0_f64;
            let mut untagged_up2 = 0.0_f64;
            let mut has_explicit_tag = false;
            for c in unc.components.values() {
                if let Some(tag) = c
                    .correlation
                    .as_deref()
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                {
                    has_explicit_tag = true;
                    let entry = grouped_tagged.entry(tag).or_insert((0.0, 0.0, 0));
                    entry.0 += c.down;
                    entry.1 += c.up;
                    entry.2 += 1;
                } else {
                    untagged_dn2 += c.down * c.down;
                    untagged_up2 += c.up * c.up;
                }
            }
            let has_shared_tag = grouped_tagged.values().any(|&(_, _, count)| count > 1);
            let mut grouped_dn2 = untagged_dn2;
            let mut grouped_up2 = untagged_up2;
            for &(gd, gu, _) in grouped_tagged.values() {
                grouped_dn2 += gd * gd;
                grouped_up2 += gu * gu;
            }
            let gq_dn = libm::sqrt(grouped_dn2);
            let gq_up = libm::sqrt(grouped_up2);
            // When two or more components share an explicit correlation tag (e.g. LHCHWG Report 5
            // `ggf` where `thu` + `pdf_th` share `higgs_ggf_thu` and `sqrt((thu+pdf_th)^2 + pdf^2
            // + alphas^2) == total` to ~0.008%), allow 5e-4 (0.05%) printed-table rounding. When
            // all tags are distinct (e.g. legacy v0.1.0 `ttbar * w_to_lnu^2`), keep strict 1e-9
            // so genuine quadrature residuals are never swallowed!
            let match_tol = if has_shared_tag { 5e-4 } else { 1e-9 };
            if (gq_dn - tot.down).abs() <= match_tol
                && (gq_up - tot.up).abs() <= match_tol
                && (tot.down > 0.0 || gq_dn == 0.0)
                && (tot.up > 0.0 || gq_up == 0.0)
            {
                for (name, comp) in &unc.components {
                    if comp.down == 0.0 && comp.up == 0.0 {
                        continue;
                    }
                    out.push(EffectiveNuisance {
                        component_name: name.clone(),
                        correlation_key: effective_correlation_key(
                            sample_process,
                            name,
                            comp.correlation.as_deref(),
                        ),
                        down_rel: comp.down,
                        up_rel: comp.up,
                    });
                }
                return Ok(out);
            }
            if has_explicit_tag && tot.down + 1e-12 >= gq_dn && tot.up + 1e-12 >= gq_up {
                // Legacy v0.1.0 compatibility (e.g. ttbar * w_to_lnu^2): preserve tagged components
                // with identical nuisance names as v0.2.0 and add exact quadrature residual.
                for (name, comp) in &unc.components {
                    if comp.down == 0.0 && comp.up == 0.0 {
                        continue;
                    }
                    out.push(EffectiveNuisance {
                        component_name: name.clone(),
                        correlation_key: effective_correlation_key(
                            sample_process,
                            name,
                            comp.correlation.as_deref(),
                        ),
                        down_rel: comp.down,
                        up_rel: comp.up,
                    });
                }
                let res_dn = libm::sqrt((tot.down * tot.down - grouped_dn2).max(0.0));
                let res_up = libm::sqrt((tot.up * tot.up - grouped_up2).max(0.0));
                if res_dn > 1e-12 || res_up > 1e-12 {
                    out.push(EffectiveNuisance {
                        component_name: "residual".to_string(),
                        correlation_key: effective_correlation_key(
                            sample_process,
                            "residual",
                            None,
                        ),
                        down_rel: res_dn,
                        up_rel: res_up,
                    });
                }
                return Ok(out);
            }
            if tot.down > 0.0 || tot.up > 0.0 {
                out.push(EffectiveNuisance {
                    component_name: "total".to_string(),
                    correlation_key: effective_correlation_key(sample_process, "total", None),
                    down_rel: tot.down,
                    up_rel: tot.up,
                });
            }
            Ok(out)
        }
        TotalRule::Linear | TotalRule::Envelope | TotalRule::Quadrature => {
            let tot = unc.total()?;
            if tot.down > 0.0 || tot.up > 0.0 {
                out.push(EffectiveNuisance {
                    component_name: "total".to_string(),
                    correlation_key: effective_correlation_key(sample_process, "total", None),
                    down_rel: tot.down,
                    up_rel: tot.up,
                });
            }
            Ok(out)
        }
    }
}

/// Combine an optional labelled anchor uncertainty and labelled branching-ratio uncertainties
/// for a locked sample, attaching implicit pack-derived correlation tags at finalisation.
pub fn combine_labelled_sample_uncs(
    anchor_ref: Option<&str>,
    anchor_unc: Option<&TheoryUnc>,
    br_factors: &[(&str, &TheoryUnc)],
) -> Result<Option<TheoryUnc>> {
    match (anchor_unc, br_factors.is_empty()) {
        (None, true) => Ok(None),
        (Some(au), true) => {
            let mut out = au.clone();
            if let Some((pack, slug)) = anchor_ref.and_then(canonical_pack_slug) {
                for (comp_name, comp) in &mut out.components {
                    let has_tag = comp
                        .correlation
                        .as_deref()
                        .map(str::trim)
                        .is_some_and(|t| !t.is_empty());
                    if !has_tag {
                        comp.correlation = Some(format!("{pack}:{slug}/{comp_name}"));
                    }
                }
            }
            Ok(Some(out))
        }
        _ => {
            let mut factors: Vec<UncFactor<'_>> =
                Vec::with_capacity(br_factors.len() + usize::from(anchor_unc.is_some()));
            if let Some(au) = anchor_unc {
                factors.push(UncFactor {
                    role: UncFactorRole::Anchor,
                    entry_ref: anchor_ref,
                    unc: au,
                });
            }
            for &(br_ref, br_u) in br_factors {
                factors.push(UncFactor {
                    role: UncFactorRole::Br,
                    entry_ref: Some(br_ref),
                    unc: br_u,
                });
            }
            Ok(Some(TheoryUnc::product_factors(&factors)?))
        }
    }
}

impl TheoryUnc {
    /// Combine uncertainties of labelled independent multiplicative factors (anchor + branching ratios)
    /// without merging distinct factors under colliding component keys, attaching implicit pack-derived
    /// correlation tags when `entry_ref` is provided.
    ///
    /// - Decomposable factors (`TotalRule::Quadrature` with non-empty components, or `TotalRule::Given`
    ///   with non-empty components whose grouped-by-explicit-tag quadrature matches `given_total`
    ///   within `5e-4` when intra-factor components share an explicit correlation tag — e.g.
    ///   LHCHWG Report 5 `ggf` where `thu` + `pdf_th` share `higgs_ggf_thu` — or `1e-9` otherwise)
    ///   preserve their per-component breakdown (anchor keeps `comp_name`; BR keys are namespaced
    ///   `br_<slug>_<comp_name>`), preserving explicit correlation tags and attaching implicit
    ///   `<pack>:<slug>/<comp_name>` tags when `entry_ref` yields `(pack, slug)`.
    ///   When any decomposable `Given` factor relies on intra-factor shared tags or printed-table
    ///   rounding, the returned [`TheoryUnc`] uses `TotalRule::Given` with exact
    ///   `given_total = hypot(factor_totals)` so [`TheoryUnc::total`] stays exact while
    ///   [`effective_nuisance_components`] preserves all decomposed components with zero residual.
    /// - Non-decomposable factors (empty `Given`, mismatched `Given` such as YR4 `br_h_to_bb` or `bbh`,
    ///   `Linear`, `Envelope`) fold into a single component equal to `factor.unc.total()?`:
    ///   `"anchor"` (tag `<pack>:<slug>/anchor`) for anchors, or `"br_<slug>"` (tag `<pack>:<slug>`)
    ///   for branching ratios.
    /// - Distinct factors are never merged under a single key; any residual key collision returns
    ///   `Err(XsecError::InvalidUncertainty(...))`.
    pub fn product_factors(factors: &[UncFactor<'_>]) -> Result<TheoryUnc> {
        let mut components: BTreeMap<String, UncComponent> = BTreeMap::new();
        let mut prod_dn2 = 0.0_f64;
        let mut prod_up2 = 0.0_f64;
        let mut preserve_given_total = false;

        for (idx, factor) in factors.iter().enumerate() {
            let tot = factor.unc.total()?;
            if tot.down == 0.0 && tot.up == 0.0 && factor.unc.components.is_empty() {
                continue;
            }
            prod_dn2 += tot.down * tot.down;
            prod_up2 += tot.up * tot.up;

            let canonical_ref = factor.entry_ref.and_then(canonical_pack_slug);
            let br_key_slug = canonical_ref
                .map(|(_, slug)| {
                    slug.strip_prefix("br_")
                        .filter(|s| !s.is_empty())
                        .unwrap_or(slug)
                        .to_string()
                })
                .unwrap_or_else(|| format!("factor{idx}"));

            let (is_decomposable, needs_given) = match factor.unc.total_rule {
                TotalRule::Quadrature => (!factor.unc.components.is_empty(), false),
                TotalRule::Given if !factor.unc.components.is_empty() => {
                    let mut grouped_tagged: BTreeMap<&str, (f64, f64, usize)> = BTreeMap::new();
                    let mut untagged_dn2 = 0.0_f64;
                    let mut untagged_up2 = 0.0_f64;
                    for c in factor.unc.components.values() {
                        if let Some(tag) = c
                            .correlation
                            .as_deref()
                            .map(str::trim)
                            .filter(|t| !t.is_empty())
                        {
                            let entry = grouped_tagged.entry(tag).or_insert((0.0, 0.0, 0));
                            entry.0 += c.down;
                            entry.1 += c.up;
                            entry.2 += 1;
                        } else {
                            untagged_dn2 += c.down * c.down;
                            untagged_up2 += c.up * c.up;
                        }
                    }
                    let has_shared_tag = grouped_tagged.values().any(|&(_, _, count)| count > 1);
                    let mut grouped_dn2 = untagged_dn2;
                    let mut grouped_up2 = untagged_up2;
                    for &(gd, gu, _) in grouped_tagged.values() {
                        grouped_dn2 += gd * gd;
                        grouped_up2 += gu * gu;
                    }
                    let gq_dn = libm::sqrt(grouped_dn2);
                    let gq_up = libm::sqrt(grouped_up2);
                    let match_tol = if has_shared_tag { 5e-4 } else { 1e-9 };
                    let decomposable = (gq_dn - tot.down).abs() <= match_tol
                        && (gq_up - tot.up).abs() <= match_tol
                        && (tot.down > 0.0 || gq_dn == 0.0)
                        && (tot.up > 0.0 || gq_up == 0.0);
                    let needs_given = decomposable
                        && (has_shared_tag
                            || (gq_dn - tot.down).abs() > 1e-12
                            || (gq_up - tot.up).abs() > 1e-12);
                    (decomposable, needs_given)
                }
                _ => (false, false),
            };

            if is_decomposable {
                if needs_given {
                    preserve_given_total = true;
                }
                for (comp_name, comp) in &factor.unc.components {
                    let key = match factor.role {
                        UncFactorRole::Anchor => comp_name.clone(),
                        UncFactorRole::Br => format!("br_{br_key_slug}_{comp_name}"),
                    };
                    let has_explicit_tag = comp
                        .correlation
                        .as_deref()
                        .map(str::trim)
                        .is_some_and(|t| !t.is_empty());
                    let corr = if has_explicit_tag {
                        comp.correlation.clone()
                    } else {
                        canonical_ref.map(|(pack, slug)| format!("{pack}:{slug}/{comp_name}"))
                    };
                    if components.contains_key(&key) {
                        return Err(XsecError::InvalidUncertainty(format!(
                            "duplicate uncertainty component key '{key}' across product factors"
                        )));
                    }
                    components.insert(key, UncComponent::new(comp.down, comp.up, corr)?);
                }
            } else {
                if tot.down == 0.0 && tot.up == 0.0 {
                    continue;
                }
                let (key, corr) = match factor.role {
                    UncFactorRole::Anchor => (
                        "anchor".to_string(),
                        canonical_ref.map(|(pack, slug)| format!("{pack}:{slug}/anchor")),
                    ),
                    UncFactorRole::Br => (
                        format!("br_{br_key_slug}"),
                        canonical_ref.map(|(pack, slug)| format!("{pack}:{slug}")),
                    ),
                };
                if components.contains_key(&key) {
                    return Err(XsecError::InvalidUncertainty(format!(
                        "duplicate uncertainty component key '{key}' across product factors"
                    )));
                }
                components.insert(key, UncComponent::new(tot.down, tot.up, corr)?);
            }
        }

        if preserve_given_total {
            let given = AsymRel::new(libm::sqrt(prod_dn2), libm::sqrt(prod_up2))?;
            TheoryUnc::new(TotalRule::Given, Some(given), components)
        } else {
            TheoryUnc::new(TotalRule::Quadrature, None, components)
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
        if terms.is_empty() {
            return Err(XsecError::InvalidUncertainty(
                "cannot sum an empty list of processes".to_string(),
            ));
        }

        // Verify each individual term's derivation is internally consistent, carries an explicit
        // cross-section unit, and matches `t.xsec` (auto-wrapping non-pb units in `UnitConversion`).
        let mut deriv_terms = Vec::with_capacity(terms.len());
        for (idx, t) in terms.iter().enumerate() {
            let d_val = t.derivation.recompute_value()?;
            let tol = if t.derivation.contains_interpolation() {
                1e-6
            } else {
                1e-12
            };
            let Some(u) = t.derivation.unit() else {
                return Err(XsecError::InvalidUncertainty(format!(
                    "sum term[{idx}] derivation has no cross-section unit (dimensionless); cannot sum in pb"
                )));
            };
            let factor = u.to_pb_factor();
            let d_val_pb = d_val * factor;
            if !d_val_pb.is_finite() {
                return Err(XsecError::InvalidValue {
                    field: "sum_term_derivation",
                    value: d_val_pb,
                    reason: "converted derivation value in pb is not finite",
                });
            }
            let denom = t.xsec.pb().abs().max(d_val_pb.abs()).max(1e-30);
            if (d_val_pb - t.xsec.pb()).abs() / denom > tol {
                return Err(XsecError::InvalidUncertainty(format!(
                    "sum term[{idx}] derivation value {d_val} {u} ({d_val_pb} pb) disagrees with xsec {} pb",
                    t.xsec.pb()
                )));
            }
            if u == crate::units::XsecUnit::Pb {
                deriv_terms.push(t.derivation.clone());
            } else {
                deriv_terms.push(crate::provenance::Derivation::UnitConversion {
                    from: u,
                    to: crate::units::XsecUnit::Pb,
                    factor,
                    inner: Box::new(t.derivation.clone()),
                    value: t.xsec.pb(),
                });
            }
        }

        let plain: Vec<ProcessSumTerm<'_>> = terms
            .iter()
            .map(|t| ProcessSumTerm {
                pack_id: t.pack_id,
                xsec: t.xsec,
                unc: t.unc,
            })
            .collect();
        let (xsec, unc) = Self::sum_processes(&plain, declared_cross_pack_tags)?;
        let derivation = crate::provenance::Derivation::Sum {
            terms: deriv_terms,
            unit: Some(crate::units::XsecUnit::Pb),
            value: xsec.pb(),
        };
        let _ = derivation.recompute_value()?;

        let notes = build_process_sum_unc_notes(terms, declared_cross_pack_tags, &unc)?;
        let unc_derivation = crate::provenance::UncDerivation::from_theory_unc(&unc, notes)?;
        Ok(ProcessSumResult {
            xsec,
            unc,
            derivation,
            unc_derivation,
        })
    }
}

fn provenance_term_label(idx: usize, term: &ProvenanceSumTerm<'_>) -> String {
    fn inner_label(d: &crate::provenance::Derivation) -> Option<String> {
        match d {
            crate::provenance::Derivation::UnitConversion { inner, .. } => inner_label(inner),
            crate::provenance::Derivation::Transcribed {
                pack_id,
                edition,
                entry_id,
                ..
            }
            | crate::provenance::Derivation::Derived {
                pack_id,
                edition,
                entry_id,
                ..
            }
            | crate::provenance::Derivation::Interpolated {
                pack_id,
                edition,
                entry_id,
                ..
            }
            | crate::provenance::Derivation::Imported {
                pack_id,
                edition,
                entry_id,
                ..
            } => {
                if pack_id.is_empty() {
                    Some(entry_id.clone())
                } else {
                    let slug = entry_id.split_once(':').map(|(_, s)| s).unwrap_or(entry_id);
                    if edition.is_empty() {
                        Some(format!("{pack_id}:{slug}"))
                    } else {
                        Some(format!("{pack_id}@{edition}:{slug}"))
                    }
                }
            }
            crate::provenance::Derivation::GeneratorAnchor { sample, .. }
            | crate::provenance::Derivation::Override { sample, .. } => Some(sample.clone()),
            crate::provenance::Derivation::Literal { label, .. } => Some(label.clone()),
            _ => None,
        }
    }
    inner_label(term.derivation).unwrap_or_else(|| format!("term[{idx}] ({})", term.pack_id))
}

fn build_process_sum_unc_notes(
    terms: &[ProvenanceSumTerm<'_>],
    declared_cross_pack_tags: &BTreeSet<String>,
    combined: &TheoryUnc,
) -> Result<Vec<String>> {
    let mut notes = Vec::new();
    let unique_packs: BTreeSet<&str> = terms.iter().map(|t| t.pack_id).collect();
    let cross_pack = unique_packs.len() > 1;

    let any_has_pdf_alphas = terms
        .iter()
        .any(|t| t.unc.components.contains_key("pdf_alphas"));
    let any_has_split_pdf = terms
        .iter()
        .any(|t| t.unc.components.contains_key("pdf") || t.unc.components.contains_key("alphas"));
    let coalesce_pdf_alphas = any_has_pdf_alphas && any_has_split_pdf;
    if coalesce_pdf_alphas {
        notes.push(
            "coalesced split 'pdf'/'alphas' components into 'pdf_alphas' across mixed terms"
                .to_string(),
        );
    }

    // Mirror normalized component sets (including empty-component `Given` -> `"total"` and coalescing).
    let mut term_labels: Vec<String> = Vec::with_capacity(terms.len());
    let mut term_comps: Vec<BTreeMap<String, Option<String>>> = Vec::with_capacity(terms.len());
    let mut all_names: BTreeSet<String> = BTreeSet::new();
    let mut all_linear = true;
    let mut all_envelope = true;
    let mut any_active = false;
    let mut all_quad_exact = true;

    for (idx, t) in terms.iter().enumerate() {
        term_labels.push(provenance_term_label(idx, t));
        let term_tot = t.unc.total()?;
        let mut cmap: BTreeMap<String, Option<String>> = t
            .unc
            .components
            .iter()
            .map(|(k, v)| (k.clone(), v.correlation.clone()))
            .collect();
        let mut quad_exact = t.unc.total_rule == TotalRule::Quadrature;
        if t.unc.total_rule == TotalRule::Given && cmap.is_empty() {
            if term_tot.down > 0.0 || term_tot.up > 0.0 {
                cmap.insert("total".to_string(), None);
            }
            quad_exact = true;
        }
        let is_active = term_tot.down > 0.0 || term_tot.up > 0.0 || !cmap.is_empty();
        if is_active {
            any_active = true;
            if t.unc.total_rule != TotalRule::Linear {
                all_linear = false;
            }
            if t.unc.total_rule != TotalRule::Envelope {
                all_envelope = false;
            }
        }
        if !quad_exact {
            all_quad_exact = false;
        }
        if coalesce_pdf_alphas && !cmap.contains_key("pdf_alphas") {
            let pdf_opt = cmap.remove("pdf");
            let alphas_opt = cmap.remove("alphas");
            if pdf_opt.is_some() || alphas_opt.is_some() {
                let corr = match (pdf_opt, alphas_opt) {
                    (Some(pcorr), Some(acorr)) => {
                        if pcorr == acorr {
                            pcorr
                        } else {
                            None
                        }
                    }
                    (Some(pcorr), None) => pcorr,
                    (None, Some(acorr)) => acorr,
                    (None, None) => None,
                };
                cmap.insert("pdf_alphas".to_string(), corr);
            }
        }
        for name in cmap.keys() {
            all_names.insert(name.clone());
        }
        term_comps.push(cmap);
    }
    let all_envelope = any_active && all_envelope;

    for comp_name in &all_names {
        let mut tagged: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut untagged: Vec<String> = Vec::new();
        for (label, cmap) in term_labels.iter().zip(term_comps.iter()) {
            if let Some(corr_opt) = cmap.get(comp_name) {
                match corr_opt {
                    Some(tag) => tagged.entry(tag.clone()).or_default().push(label.clone()),
                    None => untagged.push(label.clone()),
                }
            }
        }
        for (tag, members) in &tagged {
            if members.len() > 1 {
                notes.push(format!(
                    "component '{comp_name}': correlation tag '{tag}' summed linearly across [{}]",
                    members.join(", ")
                ));
            } else if tagged.len() > 1 || !untagged.is_empty() {
                notes.push(format!(
                    "component '{comp_name}': correlation tag '{tag}' on [{}] combined in quadrature with other groups",
                    members.join(", ")
                ));
            }
        }
        if !untagged.is_empty() && (untagged.len() > 1 || !tagged.is_empty()) {
            let declared_cross = declared_cross_pack_tags.contains(comp_name)
                || (comp_name == "pdf_alphas"
                    && coalesce_pdf_alphas
                    && (declared_cross_pack_tags.contains("pdf")
                        || declared_cross_pack_tags.contains("alphas")));
            let cross_note = if cross_pack && declared_cross {
                " (declared cross-pack uncorrelated)"
            } else {
                ""
            };
            notes.push(format!(
                "component '{comp_name}': untagged terms [{}] combined in quadrature{cross_note}",
                untagged.join(", ")
            ));
        }
        if tagged.len() > 1 {
            let tags: Vec<&str> = tagged.keys().map(String::as_str).collect();
            notes.push(format!(
                "component '{comp_name}': distinct correlation tags [{}] combined in quadrature",
                tags.join(", ")
            ));
        }
    }

    if !all_linear && !all_envelope && !all_quad_exact && combined.total_rule == TotalRule::Given {
        notes.push(
            "mixed total_rule across summed terms: exact combined total preserved in TotalRule::Given"
                .to_string(),
        );
    }

    Ok(notes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provenance::Derivation;
    use crate::units::XsecUnit;

    fn leaf_deriv(pack_id: &str, entry_id: &str, val: f64) -> Derivation {
        Derivation::Transcribed {
            pack_id: pack_id.to_string(),
            edition: "2026".to_string(),
            entry_id: entry_id.to_string(),
            coords: BTreeMap::new(),
            source_key: "Test:2026".to_string(),
            locator: Some("Table 1".to_string()),
            printed: Some(format!("{val} pb")),
            unit: Some(XsecUnit::Pb),
            value: val,
            symbol: None,
        }
    }

    #[test]
    fn sum_processes_with_provenance_records_correlation_notes_and_validates_inputs() {
        // Empty input rejected cleanly.
        assert!(TheoryUnc::sum_processes_with_provenance(&[], &BTreeSet::new()).is_err());

        let u1 = TheoryUnc::new(
            TotalRule::Quadrature,
            None,
            BTreeMap::from([
                (
                    "scale".to_string(),
                    UncComponent::new(0.03, 0.03, Some("ew_vh_scale".to_string())).unwrap(),
                ),
                (
                    "pdf_alphas".to_string(),
                    UncComponent::new(0.02, 0.02, Some("pdf4lhc21".to_string())).unwrap(),
                ),
                (
                    "mc_stat".to_string(),
                    UncComponent::new(0.01, 0.01, None).unwrap(),
                ),
            ]),
        )
        .unwrap();
        let u2 = TheoryUnc::new(
            TotalRule::Quadrature,
            None,
            BTreeMap::from([
                (
                    "scale".to_string(),
                    UncComponent::new(0.04, 0.04, Some("ew_vh_scale".to_string())).unwrap(),
                ),
                (
                    "pdf_alphas".to_string(),
                    UncComponent::new(0.02, 0.02, Some("pdf4lhc21".to_string())).unwrap(),
                ),
                (
                    "mc_stat".to_string(),
                    UncComponent::new(0.015, 0.015, None).unwrap(),
                ),
            ]),
        )
        .unwrap();

        let d1 = leaf_deriv("lhc-higgs-wg", "lhc-higgs-wg:wph", 0.88);
        let d2 = leaf_deriv("lhc-higgs-wg", "lhc-higgs-wg:wmh", 0.56);

        // Mismatched derivation value vs xsec rejected cleanly.
        let bad_d = leaf_deriv("lhc-higgs-wg", "lhc-higgs-wg:wph", 99.0);
        assert!(TheoryUnc::sum_processes_with_provenance(
            &[
                ProvenanceSumTerm {
                    pack_id: "lhc-higgs-wg",
                    xsec: CrossSection::from_pb(0.88).unwrap(),
                    unc: &u1,
                    derivation: &bad_d,
                },
                ProvenanceSumTerm {
                    pack_id: "lhc-higgs-wg",
                    xsec: CrossSection::from_pb(0.56).unwrap(),
                    unc: &u2,
                    derivation: &d2,
                },
            ],
            &BTreeSet::new(),
        )
        .is_err());

        let res = TheoryUnc::sum_processes_with_provenance(
            &[
                ProvenanceSumTerm {
                    pack_id: "lhc-higgs-wg",
                    xsec: CrossSection::from_pb(0.88).unwrap(),
                    unc: &u1,
                    derivation: &d1,
                },
                ProvenanceSumTerm {
                    pack_id: "lhc-higgs-wg",
                    xsec: CrossSection::from_pb(0.56).unwrap(),
                    unc: &u2,
                    derivation: &d2,
                },
            ],
            &BTreeSet::new(),
        )
        .unwrap();

        assert!((res.xsec.pb() - 1.44).abs() < 1e-12);
        assert!(res.derivation.recompute_value().is_ok());
        assert!(res
            .unc_derivation
            .notes
            .iter()
            .any(|n| n.contains("correlation tag 'pdf4lhc21' summed linearly")));
        assert!(res
            .unc_derivation
            .notes
            .iter()
            .any(|n| n.contains("correlation tag 'ew_vh_scale' summed linearly")));
        assert!(
            res.unc_derivation
                .notes
                .iter()
                .any(|n| n.contains("component 'mc_stat': untagged terms")
                    && n.contains("quadrature"))
        );

        let rep = crate::provenance::ExplainReport::from_process_sum(
            "WH = W+H + W-H",
            Some(13.6),
            res,
            BTreeMap::new(),
            None,
            BTreeMap::new(),
        )
        .unwrap();
        assert!(rep.check_exact);
        assert!(rep.render_text().contains("summed linearly"));
    }

    #[test]
    fn grouped_tag_given_handles_r5_ggf_while_preserving_yr4_br_and_legacy_v010_residual() {
        // 1. LHCHWG Report 5 ggF: `thu` + `pdf_th` share `higgs_ggf_thu` and
        //    sqrt((thu+pdf_th)^2 + pdf^2 + alphas^2) matches printed `given_total` within 5e-4 (~0.008%).
        //    Must emit all 4 individual components cleanly with NO spurious `residual` or `"total"` collapse!
        let r5_ggf = TheoryUnc::new(
            TotalRule::Given,
            Some(AsymRel::new(0.0844, 0.0658).unwrap()), // exact gq: down=0.084386, up=0.065856 (diff <= 6e-5)
            BTreeMap::from([
                (
                    "thu".to_string(),
                    UncComponent::new(0.067, 0.046, Some("higgs_ggf_thu".to_string())).unwrap(),
                ),
                (
                    "pdf_th".to_string(),
                    UncComponent::new(0.011, 0.011, Some("higgs_ggf_thu".to_string())).unwrap(),
                ),
                (
                    "pdf".to_string(),
                    UncComponent::new(0.019, 0.019, Some("pdf_Higgs_gg".to_string())).unwrap(),
                ),
                (
                    "alphas".to_string(),
                    UncComponent::new(0.026, 0.026, Some("alphas".to_string())).unwrap(),
                ),
            ]),
        )
        .unwrap();
        let eff_r5 =
            effective_nuisance_components(Some("lhc-higgs-wg@r5-2026:ggf"), &r5_ggf).unwrap();
        let names_r5: BTreeSet<&str> = eff_r5.iter().map(|e| e.component_name.as_str()).collect();
        assert_eq!(
            names_r5,
            BTreeSet::from(["alphas", "pdf", "pdf_th", "thu"]),
            "Report 5 ggF must emit exact 4 components with no residual or total collapse"
        );
        assert!(eff_r5
            .iter()
            .filter(|e| matches!(e.component_name.as_str(), "thu" | "pdf_th"))
            .all(|e| e.correlation_key.as_deref() == Some("higgs_ggf_thu")));

        // 2. YR4 2-body BR `br_h_to_bb` (m_h = 125.09): untagged components with diff ~0.47% >> 0.05%
        //    must STILL collapse to a single `"total"` component!
        let yr4_br_bb = TheoryUnc::new(
            TotalRule::Given,
            Some(AsymRel::new(0.0173, 0.0170).unwrap()),
            BTreeMap::from([
                (
                    "thu".to_string(),
                    UncComponent::new(0.0065, 0.0065, None).unwrap(),
                ),
                (
                    "pu_mq".to_string(),
                    UncComponent::new(0.0074, 0.0072, None).unwrap(),
                ),
                (
                    "pu_alphas".to_string(),
                    UncComponent::new(0.0079, 0.0077, None).unwrap(),
                ),
            ]),
        )
        .unwrap();
        let eff_bb =
            effective_nuisance_components(Some("lhc-higgs-wg@yr4:br_h_to_bb"), &yr4_br_bb).unwrap();
        assert_eq!(eff_bb.len(), 1);
        assert_eq!(eff_bb[0].component_name, "total");
        assert!((eff_bb[0].down_rel - 0.0173).abs() < 1e-12);
        assert!((eff_bb[0].up_rel - 0.0170).abs() < 1e-12);

        // 3. Legacy v0.1.0 `ttbar * w_to_lnu^2` (distinct explicit tags + quadrature BR^2 residual):
        //    even though `tot - q` is only ~2.5e-4, all tags are distinct so strict 1e-9 applies and
        //    the exact `"residual"` component is 100% preserved!
        let legacy_res: f64 = 2.0 * (0.0008 / 0.3258);
        let leg_dn = libm::sqrt(
            0.035_f64.powi(2) + 0.023_f64.powi(2) + 0.024_f64.powi(2) + legacy_res.powi(2),
        );
        let leg_up = libm::sqrt(
            0.024_f64.powi(2) + 0.023_f64.powi(2) + 0.025_f64.powi(2) + legacy_res.powi(2),
        );
        let legacy_tt = TheoryUnc::new(
            TotalRule::Given,
            Some(AsymRel::new(leg_dn, leg_up).unwrap()),
            BTreeMap::from([
                (
                    "scale".to_string(),
                    UncComponent::new(0.035, 0.024, Some("top_ttbar_scale".to_string())).unwrap(),
                ),
                (
                    "pdf_alphas".to_string(),
                    UncComponent::new(0.023, 0.023, Some("pdf4lhc21".to_string())).unwrap(),
                ),
                (
                    "m_top".to_string(),
                    UncComponent::new(0.024, 0.025, Some("m_top".to_string())).unwrap(),
                ),
            ]),
        )
        .unwrap();
        let eff_leg =
            effective_nuisance_components(Some("lhc-top@2026.12:ttbar"), &legacy_tt).unwrap();
        let names_leg: BTreeSet<&str> = eff_leg.iter().map(|e| e.component_name.as_str()).collect();
        assert_eq!(
            names_leg,
            BTreeSet::from(["m_top", "pdf_alphas", "residual", "scale"])
        );
        let res_comp = eff_leg
            .iter()
            .find(|e| e.component_name == "residual")
            .unwrap();
        assert!((res_comp.down_rel - legacy_res).abs() < 1e-12);
        assert!((res_comp.up_rel - legacy_res).abs() < 1e-12);

        // 4. Shared-tag `Given` with a genuinely large extra residual (> 5e-4) emits exact grouped residual.
        let shared_with_res = TheoryUnc::new(
            TotalRule::Given,
            Some(AsymRel::new(0.10, 0.10).unwrap()),
            BTreeMap::from([
                (
                    "a".to_string(),
                    UncComponent::new(0.04, 0.04, Some("grp".to_string())).unwrap(),
                ),
                (
                    "b".to_string(),
                    UncComponent::new(0.02, 0.02, Some("grp".to_string())).unwrap(),
                ),
            ]),
        )
        .unwrap();
        let eff_sr = effective_nuisance_components(Some("p:s"), &shared_with_res).unwrap();
        let sr_res = eff_sr
            .iter()
            .find(|e| e.component_name == "residual")
            .unwrap();
        // grp = 0.04 + 0.02 = 0.06, total = 0.10 => residual = sqrt(0.10^2 - 0.06^2) = 0.08
        assert!((sr_res.down_rel - 0.08).abs() < 1e-12);
    }
}
