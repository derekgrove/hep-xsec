use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

use crate::error::{Result, XsecError};
use crate::units::CrossSection;

/// Asymmetric relative uncertainty with non-negative magnitudes.
///
/// For example, `+4.6% / -6.7%` is stored as `AsymRel { down: 0.067, up: 0.046 }`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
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
    pub fn to_combine_lnn(self) -> (f64, f64) {
        (1.0 - self.down, 1.0 + self.up)
    }

    /// Convert to a `pyhf` `normsys` dictionary payload (`{"hi": 1 + up, "lo": 1 - down}`).
    pub fn to_pyhf_normsys(self) -> PyhfNormSys {
        PyhfNormSys {
            hi: 1.0 + self.up,
            lo: 1.0 - self.down,
        }
    }
}

/// How uncertainty numbers are expressed in a pack table or scalar record.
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
        Ok(self.total()?.to_combine_lnn())
    }

    pub fn to_pyhf_normsys(&self) -> Result<PyhfNormSys> {
        Ok(self.total()?.to_pyhf_normsys())
    }

    /// Combine uncertainties for a sum of processes (e.g. `W+H + W-H` or `Slep_L + Slep_R`).
    ///
    /// Rules (RFC §3.2):
    /// - Components sharing the same correlation tag add **linearly** in absolute cross section.
    /// - Components with different tags (or untagged within the same pack) add in **quadrature**.
    /// - Summing processes from **different packs** requires explicit correlation declarations
    ///   (either via `correlation` tags on the components or in `declared_cross_pack_tags`).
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

        // Cross-pack correlation safety check: if distinct packs appear, every component present
        // across terms must have an explicit correlation tag (or be listed in declared_cross_pack_tags).
        let unique_packs: BTreeSet<&str> = terms.iter().map(|t| t.pack_id).collect();
        let cross_pack = unique_packs.len() > 1;
        if cross_pack {
            let first_pack = terms[0].pack_id;
            for term in terms {
                for (comp_name, comp) in &term.unc.components {
                    let declared =
                        comp.correlation.is_some() || declared_cross_pack_tags.contains(comp_name);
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
        }

        // Aggregate per component name:
        // Within each component name, group contributions by correlation tag:
        //   Some(tag) -> sum linearly in absolute pb
        //   None      -> each term is an independent quadrature group
        // Then combine distinct correlation groups in quadrature.
        let mut all_names: BTreeSet<&str> = BTreeSet::new();
        for term in terms {
            term.unc.validate()?;
            for name in term.unc.components.keys() {
                all_names.insert(name.as_str());
            }
        }

        let mut combined_components = BTreeMap::new();
        for name in all_names {
            let mut tagged_abs: BTreeMap<String, (f64, f64)> = BTreeMap::new();
            let mut untagged_abs: Vec<(f64, f64)> = Vec::new();
            let mut single_tag: Option<Option<&str>> = None;

            for term in terms {
                if let Some(comp) = term.unc.components.get(name) {
                    let abs_dn = term.xsec.pb().abs() * comp.down;
                    let abs_up = term.xsec.pb().abs() * comp.up;
                    match &comp.correlation {
                        Some(tag) => {
                            let entry = tagged_abs.entry(tag.clone()).or_insert((0.0, 0.0));
                            entry.0 += abs_dn;
                            entry.1 += abs_up;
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
            for (d, u) in tagged_abs.values() {
                dn2 += d * d;
                up2 += u * u;
            }
            for (d, u) in &untagged_abs {
                dn2 += d * d;
                up2 += u * u;
            }
            let preserved_tag = single_tag.flatten().map(str::to_string);
            combined_components.insert(
                name.to_string(),
                UncComponent::new(
                    libm::sqrt(dn2) / total_pb,
                    libm::sqrt(up2) / total_pb,
                    preserved_tag,
                )?,
            );
        }

        // Preserve linear rule if all terms used linear; otherwise quadrature over combined components.
        let all_linear = terms.iter().all(|t| t.unc.total_rule == TotalRule::Linear);
        let rule = if all_linear {
            TotalRule::Linear
        } else {
            TotalRule::Quadrature
        };
        let unc = TheoryUnc::new(rule, None, combined_components)?;
        Ok((total_xsec, unc))
    }

    /// Combine relative uncertainties of independent multiplicative factors in quadrature
    /// (separately up and down — the standard HEP convention for `sigma * BR * eps`).
    pub fn product_independent(factors: &[&TheoryUnc]) -> Result<TheoryUnc> {
        let mut dn2 = 0.0;
        let mut up2 = 0.0;
        let mut components: BTreeMap<String, UncComponent> = BTreeMap::new();

        for unc in factors {
            let tot = unc.total()?;
            dn2 += tot.down * tot.down;
            up2 += tot.up * tot.up;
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

        let given = AsymRel::new(libm::sqrt(dn2), libm::sqrt(up2))?;
        if components.is_empty() {
            TheoryUnc::new(TotalRule::Given, Some(given), BTreeMap::new())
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
