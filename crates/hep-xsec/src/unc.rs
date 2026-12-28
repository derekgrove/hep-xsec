use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

use crate::error::{Result, XsecError};
use crate::provenance::{Derivation, UncDerivation};
use crate::units::{CrossSection, XsecUnit};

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
    /// The spelling used in serialized files, reports, and the CLI and Python APIs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rel => "rel",
            Self::RelPercent => "rel_percent",
            Self::Abs => "abs",
        }
    }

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
        let invalid = |reason: String| Err(XsecError::InvalidUncertainty(reason));
        for (name, c) in &self.components {
            if !c.down.is_finite() || c.down < 0.0 || !c.up.is_finite() || c.up < 0.0 {
                return invalid(format!(
                    "component '{name}' has invalid bounds (down={}, up={})",
                    c.down, c.up
                ));
            }
            if c.correlation
                .as_ref()
                .is_some_and(|tag| tag.trim().is_empty())
            {
                return invalid(format!(
                    "component '{name}' has an empty or whitespace-only correlation tag"
                ));
            }
        }
        if let Some(gt) = self.given_total {
            AsymRel::new(gt.down, gt.up)?;
        } else if self.total_rule == TotalRule::Given {
            return invalid("total_rule = 'given' requires a non-empty given_total".to_string());
        }
        let declares = |name| self.components.contains_key(name);
        if declares("pdf_alphas") && (declares("pdf") || declares("alphas")) {
            return invalid(
                "cannot declare 'pdf_alphas' alongside separate 'pdf' or 'alphas' components"
                    .to_string(),
            );
        }
        Ok(())
    }

    /// Compute the total relative uncertainty according to this record's declared `total_rule`.
    pub fn total(&self) -> Result<AsymRel> {
        self.validate()?;
        let shifts = self.components.values().map(|c| Shift::new(c.down, c.up));
        let total = match self.total_rule {
            TotalRule::Given => {
                return self.given_total.ok_or_else(|| {
                    XsecError::InvalidUncertainty("missing given_total for total_rule=given".into())
                })
            }
            TotalRule::Quadrature => shifts.fold(Shift::ZERO, Shift::plus_squared).sqrt(),
            TotalRule::Linear => shifts.fold(Shift::ZERO, Shift::plus),
            TotalRule::Envelope => shifts.fold(Shift::ZERO, Shift::max),
        };
        AsymRel::new(total.down, total.up)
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
        let components = self
            .components
            .iter()
            .map(|(name, c)| {
                let scaled =
                    UncComponent::new(c.down * factor, c.up * factor, c.correlation.clone())?;
                Ok((name.clone(), scaled))
            })
            .collect::<Result<_>>()?;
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
        let (first, rest) = terms.split_first().ok_or_else(|| {
            XsecError::InvalidUncertainty("cannot sum an empty list of processes".to_string())
        })?;
        let total_xsec = rest
            .iter()
            .try_fold(first.xsec, |sum, term| sum.checked_add(term.xsec))?;
        let total_pb = total_xsec.pb().abs();
        if total_pb == 0.0 {
            return Err(XsecError::InvalidUncertainty(
                "summed cross section is zero; cannot normalize relative uncertainties".to_string(),
            ));
        }
        let terms = normalize_sum_terms(terms, declared_cross_pack_tags)?;
        let unc = combine_sum_terms(&terms, total_pb)?;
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
            .map(|(idx, &unc)| match idx {
                0 => UncFactor::anchor(None, unc),
                _ => UncFactor::br(None, unc),
            })
            .collect();
        Self::product_factors(&labelled)
    }
}

/// A `(down, up)` pair accumulated while combining uncertainties: relative magnitudes, or signed
/// absolute shifts in pb when summing processes.
#[derive(Clone, Copy)]
struct Shift {
    down: f64,
    up: f64,
}

impl Shift {
    const ZERO: Self = Self::new(0.0, 0.0);

    const fn new(down: f64, up: f64) -> Self {
        Self { down, up }
    }

    fn plus(self, other: Self) -> Self {
        Self::new(self.down + other.down, self.up + other.up)
    }

    fn plus_squared(self, other: Self) -> Self {
        self.plus(Self::new(other.down * other.down, other.up * other.up))
    }

    fn max(self, other: Self) -> Self {
        let larger = |a: f64, b: f64| if b > a { b } else { a };
        Self::new(larger(self.down, other.down), larger(self.up, other.up))
    }

    fn map(self, f: impl Fn(f64) -> f64) -> Self {
        Self::new(f(self.down), f(self.up))
    }

    fn abs(self) -> Self {
        self.map(f64::abs)
    }

    fn sqrt(self) -> Self {
        self.map(libm::sqrt)
    }
}

/// One summed term after its components are put on a common footing by [`normalize_sum_terms`].
struct NormalizedTerm {
    xsec_pb: f64,
    total_rule: TotalRule,
    total: AsymRel,
    /// Adding the components in quadrature reproduces `total` exactly.
    quadrature_exact: bool,
    components: BTreeMap<String, UncComponent>,
}

impl NormalizedTerm {
    /// Whether the term contributes any uncertainty (or declares a component, even a zero one).
    fn is_active(&self) -> bool {
        self.total.down > 0.0 || self.total.up > 0.0 || !self.components.is_empty()
    }

    /// Signed absolute shift, so correlated opposite-sign interference terms cancel linearly.
    fn shift(&self, comp: &UncComponent) -> Shift {
        Shift::new(self.xsec_pb * comp.down, self.xsec_pb * comp.up)
    }

    fn tagged_shifts(&self) -> impl Iterator<Item = (&str, Shift)> {
        self.components
            .values()
            .filter_map(|c| Some((c.correlation.as_deref()?, self.shift(c))))
    }

    fn untagged_shifts(&self) -> impl Iterator<Item = Shift> + '_ {
        self.components
            .values()
            .filter(|c| c.correlation.is_none())
            .map(|c| self.shift(c))
    }
}

/// Whether some terms quote a merged `pdf_alphas` component while others split it.
fn mixes_merged_and_split_pdf<'a>(mut uncs: impl Iterator<Item = &'a TheoryUnc> + Clone) -> bool {
    uncs.clone()
        .any(|unc| unc.components.contains_key("pdf_alphas"))
        && uncs
            .any(|unc| unc.components.contains_key("pdf") || unc.components.contains_key("alphas"))
}

fn normalize_sum_terms(
    terms: &[ProcessSumTerm<'_>],
    declared_cross_pack_tags: &BTreeSet<String>,
) -> Result<Vec<NormalizedTerm>> {
    let coalesce_pdf_alphas = mixes_merged_and_split_pdf(terms.iter().map(|t| t.unc));
    let packs: BTreeSet<&str> = terms.iter().map(|t| t.pack_id).collect();

    let mut normalized = Vec::with_capacity(terms.len());
    for term in terms {
        let total = term.unc.total()?;
        let total_rule = term.unc.total_rule;
        let mut components = term.unc.components.clone();

        // (a) Fold empty-component `TotalRule::Given` terms into an explicit untagged `"total"` component.
        let is_bare_total = total_rule == TotalRule::Given && components.is_empty();
        if is_bare_total && (total.down > 0.0 || total.up > 0.0) {
            let bare_total = UncComponent::new(total.down, total.up, None)?;
            components.insert("total".to_string(), bare_total);
        }

        // (b) Cross-pack correlation safety check BEFORE coalescing `pdf`/`alphas` into
        // `pdf_alphas` so an untagged `alphas` can never piggyback on `pdf`'s tag.
        if let Some(other_pack) = packs.iter().find(|&&pack| pack != term.pack_id) {
            let is_declared = |name: &str| {
                declared_cross_pack_tags.contains(name)
                    || (coalesce_pdf_alphas
                        && matches!(name, "pdf" | "alphas")
                        && declared_cross_pack_tags.contains("pdf_alphas"))
            };
            let undeclared = components
                .iter()
                .find(|(name, comp)| comp.correlation.is_none() && !is_declared(name));
            if let Some((name, _)) = undeclared {
                return Err(XsecError::UncorrelatedCrossPackSum {
                    left_pack: term.pack_id.to_string(),
                    right_pack: other_pack.to_string(),
                    component: name.clone(),
                });
            }
        }

        // (c) Coalesce `pdf`/`alphas` into `pdf_alphas` when mixed across terms.
        if coalesce_pdf_alphas && !components.contains_key("pdf_alphas") {
            let merged = match (components.remove("pdf"), components.remove("alphas")) {
                (Some(pdf), Some(alphas)) => Some(merge_pdf_alphas(pdf, alphas, total_rule)?),
                (pdf, alphas) => pdf.or(alphas),
            };
            components.extend(merged.map(|comp| ("pdf_alphas".to_string(), comp)));
        }

        normalized.push(NormalizedTerm {
            xsec_pb: term.xsec.pb(),
            total_rule,
            total,
            quadrature_exact: is_bare_total || total_rule == TotalRule::Quadrature,
            components,
        });
    }
    Ok(normalized)
}

/// Merge split `pdf` and `alphas` components following the record's own combination rule.
///
/// The correlation tag survives only when both agree: an untagged or differently-tagged `alphas`
/// is never promoted to `pdf`'s tag.
fn merge_pdf_alphas(
    pdf: UncComponent,
    alphas: UncComponent,
    rule: TotalRule,
) -> Result<UncComponent> {
    let combine = |p: f64, a: f64| match rule {
        TotalRule::Linear => p + a,
        TotalRule::Envelope => p.max(a),
        TotalRule::Quadrature | TotalRule::Given => libm::sqrt(p * p + a * a),
    };
    let down = combine(pdf.down, alphas.down);
    let up = combine(pdf.up, alphas.up);
    let agreed = pdf.correlation == alphas.correlation;
    UncComponent::new(down, up, pdf.correlation.filter(|_| agreed))
}

/// `base`, or the first free `base_2`, `base_3`, ... when `base` is already a component name.
fn unused_component_name(components: &BTreeMap<String, UncComponent>, base: String) -> String {
    let mut name = base.clone();
    let mut suffix = 2usize;
    while components.contains_key(&name) {
        name = format!("{base}_{suffix}");
        suffix += 1;
    }
    name
}

/// Combine normalized terms into one record relative to `|total_pb|`.
///
/// The combination rule survives when it still reproduces the exact total:
/// - all `Linear` -> `Linear` (or exact `Given` if a correlation tag spans distinct component names);
/// - all `Envelope` -> `Envelope` (or exact `Given` if cross-name tags / distinct untagged names);
/// - all `Quadrature` (including folded bare totals, without cross-name tags) -> `Quadrature`;
/// - mixed rules / component-bearing `Given` -> `Given` with signed cross-term covariances.
fn combine_sum_terms(terms: &[NormalizedTerm], total_pb: f64) -> Result<TheoryUnc> {
    let mut names_by_tag: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut terms_by_tag: BTreeMap<&str, BTreeSet<usize>> = BTreeMap::new();
    let mut shift_by_tag: BTreeMap<&str, Shift> = BTreeMap::new();
    let mut component_names: BTreeSet<&str> = BTreeSet::new();
    for (idx, term) in terms.iter().enumerate() {
        for (name, comp) in &term.components {
            component_names.insert(name);
            if let Some(tag) = comp.correlation.as_deref() {
                names_by_tag.entry(tag).or_default().insert(name);
                terms_by_tag.entry(tag).or_default().insert(idx);
                add_shift(&mut shift_by_tag, tag, term.shift(comp));
            }
        }
    }
    let has_cross_name_tag = names_by_tag.values().any(|names| names.len() > 1);

    let mut components = BTreeMap::new();
    let mut any_split_component = false;
    for name in component_names {
        any_split_component |= combine_component(&mut components, name, terms, total_pb)?;
    }

    let any_active = terms.iter().any(NormalizedTerm::is_active);
    let every_rule_is = |rule| {
        let mut relevant = terms.iter().filter(|t| t.is_active() || !any_active);
        relevant.all(|t| t.total_rule == rule)
    };
    let given = |total: Shift, components| {
        let total = AsymRel::new(total.down / total_pb, total.up / total_pb)?;
        TheoryUnc::new(TotalRule::Given, Some(total), components)
    };
    // No combined total may fall below the shift of any single nuisance.
    let largest_tag = shift_by_tag
        .values()
        .fold(Shift::ZERO, |max, shift| max.max(shift.abs()));

    if every_rule_is(TotalRule::Linear) {
        if !has_cross_name_tag && !any_split_component {
            return TheoryUnc::new(TotalRule::Linear, None, components);
        }
        let tagged = shift_by_tag
            .values()
            .fold(Shift::ZERO, |sum, shift| sum.plus(shift.abs()));
        let untagged = terms
            .iter()
            .map(|t| t.untagged_shifts().fold(Shift::ZERO, Shift::plus))
            .fold(Shift::ZERO, Shift::plus_squared)
            .sqrt();
        given(tagged.plus(untagged), components)
    } else if any_active && every_rule_is(TotalRule::Envelope) {
        // Exact envelope over correlated nuisance groups + quadrature of per-term untagged envelopes.
        let untagged = terms
            .iter()
            .map(|t| {
                t.untagged_shifts()
                    .fold(Shift::ZERO, |max, shift| max.max(shift.abs()))
            })
            .fold(Shift::ZERO, Shift::plus_squared)
            .sqrt();
        let exact = largest_tag.max(untagged);
        let candidate = TheoryUnc::new(TotalRule::Envelope, None, components)?;
        let total = candidate.total()?;
        if (total.down - exact.down / total_pb).abs() <= 1e-12
            && (total.up - exact.up / total_pb).abs() <= 1e-12
        {
            return Ok(candidate);
        }
        given(exact, candidate.components)
    } else if terms.iter().all(|t| t.quadrature_exact) && !has_cross_name_tag {
        TheoryUnc::new(TotalRule::Quadrature, None, components)
    } else {
        let is_shared = |tag: &str| terms_by_tag[tag].len() > 1;
        let total = covariance_total(terms, is_shared);
        given(total.max(largest_tag), components)
    }
}

fn add_shift<'a>(shifts: &mut BTreeMap<&'a str, Shift>, tag: &'a str, shift: Shift) {
    let sum = shifts.entry(tag).or_insert(Shift::ZERO);
    *sum = sum.plus(shift);
}

/// Combine one component name across all terms: signed shifts add linearly within a correlation
/// tag, and untagged shifts add in quadrature.
///
/// Returns whether the name had to be split, one output component per tag, so that every tag
/// survives into ledger, Combine, and correctionlib exports instead of an opaque residual.
fn combine_component(
    components: &mut BTreeMap<String, UncComponent>,
    name: &str,
    terms: &[NormalizedTerm],
    total_pb: f64,
) -> Result<bool> {
    let mut tagged: BTreeMap<&str, Shift> = BTreeMap::new();
    let mut untagged: Option<Shift> = None;
    for term in terms {
        let Some(comp) = term.components.get(name) else {
            continue;
        };
        let shift = term.shift(comp);
        match comp.correlation.as_deref() {
            Some(tag) => add_shift(&mut tagged, tag, shift),
            None => untagged = Some(untagged.unwrap_or(Shift::ZERO).plus_squared(shift)),
        }
    }

    let is_split = tagged.len() + usize::from(untagged.is_some()) > 1;
    for (tag, shift) in tagged {
        let key = if is_split {
            format!("{name}__{}", sanitize_nuisance_token(tag))
        } else {
            name.to_string()
        };
        let key = unused_component_name(components, key);
        let shift = shift.abs();
        let comp = UncComponent::new(
            shift.down / total_pb,
            shift.up / total_pb,
            Some(tag.to_string()),
        )?;
        components.insert(key, comp);
    }
    if let Some(sum_sq) = untagged {
        let key = if components.contains_key(name) {
            unused_component_name(components, format!("{name}__untagged"))
        } else {
            name.to_string()
        };
        let shift = sum_sq.sqrt();
        let comp = UncComponent::new(shift.down / total_pb, shift.up / total_pb, None)?;
        components.insert(key, comp);
    }
    Ok(is_split)
}

/// Total of terms with mixed rules: term totals in quadrature plus the signed covariance between
/// terms that share a tag (never clamping an individual cross-term, and never letting an inactive
/// envelope component inject covariance).
fn covariance_total(terms: &[NormalizedTerm], is_shared: impl Fn(&str) -> bool) -> Shift {
    let mut total_sq = Shift::ZERO;
    // Per tag: the sum of the shifts, and the sum of their squares.
    let mut by_tag: BTreeMap<&str, (Shift, Shift)> = BTreeMap::new();
    let mut correlate = |tag, shift| {
        let (sum, sum_sq) = by_tag.entry(tag).or_insert((Shift::ZERO, Shift::ZERO));
        *sum = sum.plus(shift);
        *sum_sq = sum_sq.plus_squared(shift);
    };

    for term in terms {
        let term_total = Shift::new(term.xsec_pb * term.total.down, term.xsec_pb * term.total.up);
        total_sq = total_sq.plus_squared(term_total);
        match term.total_rule {
            TotalRule::Envelope => {
                if let Some(tag) = active_envelope_tag(term, |rel| rel.down, &is_shared) {
                    correlate(tag, Shift::new(term_total.down, 0.0));
                }
                if let Some(tag) = active_envelope_tag(term, |rel| rel.up, &is_shared) {
                    correlate(tag, Shift::new(0.0, term_total.up));
                }
            }
            TotalRule::Linear | TotalRule::Given => {
                let mut term_shifts = BTreeMap::new();
                for (tag, shift) in term.tagged_shifts() {
                    add_shift(&mut term_shifts, tag, shift);
                }
                for (tag, shift) in term_shifts {
                    correlate(tag, shift);
                }
            }
            TotalRule::Quadrature => {
                for (tag, shift) in term.tagged_shifts() {
                    correlate(tag, shift);
                }
            }
        }
    }

    for (sum, sum_sq) in by_tag.into_values() {
        total_sq = total_sq.plus(Shift::new(
            sum.down * sum.down - sum_sq.down,
            sum.up * sum.up - sum_sq.up,
        ));
    }
    total_sq.map(|sq| sq.max(0.0)).sqrt()
}

/// Return the correlation tag of the active (envelope-defining) component in one direction
/// of a [`TotalRule::Envelope`] term.
///
/// Inactive components strictly smaller than the envelope return `None` so they never inject spurious
/// cross-term covariance in mixed-rule aggregations. If multiple tagged components tie for the exact
/// maximum, prefers the first tag (in deterministic `BTreeMap` order) shared with another term,
/// otherwise the first active tag.
fn active_envelope_tag(
    term: &NormalizedTerm,
    side: impl Fn(AsymRel) -> f64,
    is_shared: impl Fn(&str) -> bool,
) -> Option<&str> {
    let envelope = side(term.total);
    if envelope <= 0.0 {
        return None;
    }
    let tolerance = 1e-15 * envelope.max(1.0);
    let mut active = term
        .components
        .values()
        .filter(|&c| (side(c.asym_rel()) - envelope).abs() <= tolerance)
        .filter_map(|c| c.correlation.as_deref());
    let first = active.clone().next();
    active.find(|&tag| is_shared(tag)).or(first)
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
    match trimmed.chars().next() {
        None => "nuis".to_string(),
        Some(first) if first.is_ascii_alphabetic() => trimmed.to_string(),
        Some(_) => format!("n_{trimmed}"),
    }
}

/// Canonical `(pack, slug)` stripped of `@edition` from `"pack@edition:slug"`, `"pack:slug@edition"`, or `"pack:slug"`.
pub fn canonical_pack_slug(entry_ref: &str) -> Option<(&str, &str)> {
    if let Some((pack, _ed, slug)) = crate::lock::parse_process_edition_ref(entry_ref) {
        return Some((pack, slug));
    }
    entry_ref
        .split_once(':')
        .filter(|(pack, slug)| !pack.is_empty() && !slug.is_empty())
}

/// The trimmed correlation tag, treating a blank one as absent.
fn explicit_tag(correlation: Option<&str>) -> Option<&str> {
    correlation.map(str::trim).filter(|tag| !tag.is_empty())
}

/// Correlation tag of an untagged component of a pack entry (no edition, no `sqrt_s`, no `params`).
fn implicit_tag((pack, slug): (&str, &str), component: &str) -> String {
    format!("{pack}:{slug}/{component}")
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
    match explicit_tag(explicit_correlation) {
        Some(tag) => Some(tag.to_string()),
        None => Some(implicit_tag(
            canonical_pack_slug(sample_process?)?,
            comp_name,
        )),
    }
}

/// Canonical Combine & `correctionlib` nuisance prefix derived from a correlation key (`xsec_<token>`).
pub fn nuisance_name_from_correlation_key(key: &str) -> String {
    format!("xsec_{}", sanitize_nuisance_token(key))
}

/// Per-sample nuisance name of a component that carries no correlation key.
pub(crate) fn sample_nuisance_name(sample: &str, component: &str) -> String {
    format!(
        "xsec_{}_{}",
        sanitize_nuisance_token(sample),
        sanitize_nuisance_token(component)
    )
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
        .is_ok_and(|effs| effs.iter().any(|n| n.component_name == "residual"))
}

/// Decompose a sample's [`TheoryUnc`] into independent nuisance contributions using the unified
/// cross-sample correlation model shared by `NormLedger`, Combine/`pyhf`, and `correctionlib`.
pub fn effective_nuisance_components(
    sample_process: Option<&str>,
    unc: &TheoryUnc,
) -> Result<Vec<EffectiveNuisance>> {
    let nuisance = |name: &str, tag: Option<&str>, down_rel, up_rel| EffectiveNuisance {
        component_name: name.to_string(),
        correlation_key: effective_correlation_key(sample_process, name, tag),
        down_rel,
        up_rel,
    };
    let per_component = || -> Vec<EffectiveNuisance> {
        unc.components
            .iter()
            .filter(|(_, c)| c.down != 0.0 || c.up != 0.0)
            .map(|(name, c)| nuisance(name, c.correlation.as_deref(), c.down, c.up))
            .collect()
    };
    if unc.total_rule == TotalRule::Quadrature && !unc.components.is_empty() {
        return Ok(per_component());
    }

    let total = unc.total()?;
    if unc.total_rule == TotalRule::Given && !unc.components.is_empty() {
        let grouped = GroupedQuadrature::of(unc);
        if grouped.reproduces(total) {
            return Ok(per_component());
        }
        let sum = grouped.sum_sq.sqrt();
        if grouped.has_tag && total.down + 1e-12 >= sum.down && total.up + 1e-12 >= sum.up {
            // Legacy v0.1.0 compatibility (e.g. ttbar * w_to_lnu^2): preserve tagged components
            // with identical nuisance names as v0.2.0 and add exact quadrature residual.
            let mut out = per_component();
            let residual = |total: f64, sum_sq: f64| libm::sqrt((total * total - sum_sq).max(0.0));
            let down = residual(total.down, grouped.sum_sq.down);
            let up = residual(total.up, grouped.sum_sq.up);
            if down > 1e-12 || up > 1e-12 {
                out.push(nuisance("residual", None, down, up));
            }
            return Ok(out);
        }
    }
    if total.down > 0.0 || total.up > 0.0 {
        Ok(vec![nuisance("total", None, total.down, total.up)])
    } else {
        Ok(Vec::new())
    }
}

/// A record's components added linearly within each explicit correlation tag, then in quadrature
/// across tags and untagged components.
struct GroupedQuadrature {
    sum_sq: Shift,
    has_tag: bool,
    has_shared_tag: bool,
}

impl GroupedQuadrature {
    fn of(unc: &TheoryUnc) -> Self {
        let mut tagged: BTreeMap<&str, Shift> = BTreeMap::new();
        let mut tagged_count = 0;
        let mut sum_sq = Shift::ZERO;
        for comp in unc.components.values() {
            let shift = Shift::new(comp.down, comp.up);
            if let Some(tag) = explicit_tag(comp.correlation.as_deref()) {
                add_shift(&mut tagged, tag, shift);
                tagged_count += 1;
            } else {
                sum_sq = sum_sq.plus_squared(shift);
            }
        }
        Self {
            sum_sq: tagged.values().copied().fold(sum_sq, Shift::plus_squared),
            has_tag: !tagged.is_empty(),
            has_shared_tag: tagged_count > tagged.len(),
        }
    }

    /// Whether the components account for the quoted total on their own.
    ///
    /// Components sharing a tag come from printed tables, so they get 5e-4 (0.05%) of rounding:
    /// LHCHWG Report 5 `ggf`, where `thu` and `pdf_th` share `higgs_ggf_thu`, closes to ~0.008%.
    /// With distinct tags (e.g. legacy v0.1.0 `ttbar * w_to_lnu^2`) the tolerance stays at 1e-9,
    /// so a genuine quadrature residual is never swallowed.
    fn reproduces(&self, total: AsymRel) -> bool {
        let tolerance = if self.has_shared_tag { 5e-4 } else { 1e-9 };
        let sum = self.sum_sq.sqrt();
        self.matches_within(total, tolerance)
            && (total.down > 0.0 || sum.down == 0.0)
            && (total.up > 0.0 || sum.up == 0.0)
    }

    fn matches_within(&self, total: AsymRel, tolerance: f64) -> bool {
        let sum = self.sum_sq.sqrt();
        (sum.down - total.down).abs() <= tolerance && (sum.up - total.up).abs() <= tolerance
    }
}

/// Combine an optional labelled anchor uncertainty and labelled branching-ratio uncertainties
/// for a locked sample, attaching implicit pack-derived correlation tags at finalisation.
pub fn combine_labelled_sample_uncs(
    anchor_ref: Option<&str>,
    anchor_unc: Option<&TheoryUnc>,
    br_factors: &[(&str, &TheoryUnc)],
) -> Result<Option<TheoryUnc>> {
    if br_factors.is_empty() {
        let mut out = anchor_unc.cloned();
        if let (Some(unc), Some(pack_slug)) = (&mut out, anchor_ref.and_then(canonical_pack_slug)) {
            for (name, comp) in &mut unc.components {
                if explicit_tag(comp.correlation.as_deref()).is_none() {
                    comp.correlation = Some(implicit_tag(pack_slug, name));
                }
            }
        }
        return Ok(out);
    }
    let factors: Vec<UncFactor<'_>> = anchor_unc
        .map(|unc| UncFactor::anchor(anchor_ref, unc))
        .into_iter()
        .chain(
            br_factors
                .iter()
                .map(|&(br_ref, unc)| UncFactor::br(Some(br_ref), unc)),
        )
        .collect();
    TheoryUnc::product_factors(&factors).map(Some)
}

/// [`combine_labelled_sample_uncs`] for branching ratios that may each be applied several times.
///
/// A repeated ratio is 100% self-correlated, so its uncertainty scales linearly (`BR^2` -> `2 dBR/BR`).
pub(crate) fn combine_repeated_brs(
    anchor_ref: Option<&str>,
    anchor_unc: Option<&TheoryUnc>,
    brs: BTreeMap<String, (TheoryUnc, usize)>,
) -> Result<Option<TheoryUnc>> {
    let scaled: Vec<(String, TheoryUnc)> = brs
        .into_iter()
        .map(|(reference, (unc, count))| match count {
            1 => Ok((reference, unc)),
            _ => Ok((reference, unc.scale_linear(count as f64)?)),
        })
        .collect::<Result<_>>()?;
    let factors: Vec<(&str, &TheoryUnc)> = scaled.iter().map(|(r, u)| (r.as_str(), u)).collect();
    combine_labelled_sample_uncs(anchor_ref, anchor_unc, &factors)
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
        let mut insert_distinct = |key: String, down, up, tag| {
            if components.contains_key(&key) {
                return Err(XsecError::InvalidUncertainty(format!(
                    "duplicate uncertainty component key '{key}' across product factors"
                )));
            }
            components.insert(key, UncComponent::new(down, up, tag)?);
            Ok(())
        };
        let mut total_sq = Shift::ZERO;
        let mut preserve_given_total = false;

        for (idx, factor) in factors.iter().enumerate() {
            let unc = factor.unc;
            let total = unc.total()?;
            total_sq = total_sq.plus_squared(Shift::new(total.down, total.up));

            let pack_slug = factor.entry_ref.and_then(canonical_pack_slug);
            // `None` for the anchor, whose components keep their own names.
            let br_prefix = (factor.role == UncFactorRole::Br).then(|| match pack_slug {
                Some((_, slug)) => match slug.strip_prefix("br_") {
                    Some(rest) if !rest.is_empty() => format!("br_{rest}"),
                    _ => format!("br_{slug}"),
                },
                None => format!("br_factor{idx}"),
            });

            let is_decomposable = match unc.total_rule {
                _ if unc.components.is_empty() => false,
                TotalRule::Quadrature => true,
                TotalRule::Given => {
                    let grouped = GroupedQuadrature::of(unc);
                    let reproduces = grouped.reproduces(total);
                    preserve_given_total |= reproduces
                        && (grouped.has_shared_tag || !grouped.matches_within(total, 1e-12));
                    reproduces
                }
                TotalRule::Linear | TotalRule::Envelope => false,
            };

            if is_decomposable {
                for (name, comp) in &unc.components {
                    let key = match &br_prefix {
                        Some(prefix) => format!("{prefix}_{name}"),
                        None => name.clone(),
                    };
                    let tag = match explicit_tag(comp.correlation.as_deref()) {
                        Some(_) => comp.correlation.clone(),
                        None => pack_slug.map(|pack_slug| implicit_tag(pack_slug, name)),
                    };
                    insert_distinct(key, comp.down, comp.up, tag)?;
                }
            } else if total.down != 0.0 || total.up != 0.0 {
                let (key, tag) = match br_prefix {
                    Some(prefix) => (
                        prefix,
                        pack_slug.map(|(pack, slug)| format!("{pack}:{slug}")),
                    ),
                    None => (
                        "anchor".to_string(),
                        pack_slug.map(|pack_slug| implicit_tag(pack_slug, "anchor")),
                    ),
                };
                insert_distinct(key, total.down, total.up, tag)?;
            }
        }

        if preserve_given_total {
            let total = total_sq.sqrt();
            let given = AsymRel::new(total.down, total.up)?;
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
    pub derivation: &'a Derivation,
}

/// Combined cross section, correlated uncertainty, and self-verifying `Derivation::Sum` provenance.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub struct ProcessSumResult {
    pub xsec: CrossSection,
    pub unc: TheoryUnc,
    pub derivation: Derivation,
    pub unc_derivation: UncDerivation,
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

        let deriv_terms = terms
            .iter()
            .enumerate()
            .map(|(idx, term)| verified_derivation_in_pb(idx, term))
            .collect::<Result<_>>()?;
        let plain: Vec<ProcessSumTerm<'_>> = terms
            .iter()
            .map(|t| ProcessSumTerm {
                pack_id: t.pack_id,
                xsec: t.xsec,
                unc: t.unc,
            })
            .collect();
        let (xsec, unc) = Self::sum_processes(&plain, declared_cross_pack_tags)?;
        let derivation = Derivation::Sum {
            terms: deriv_terms,
            unit: Some(XsecUnit::Pb),
            value: xsec.pb(),
        };
        derivation.recompute_value()?;

        let labels: Vec<String> = terms
            .iter()
            .enumerate()
            .map(|(idx, term)| provenance_term_label(idx, term))
            .collect();
        let notes = process_sum_unc_notes(&plain, &labels, declared_cross_pack_tags, &unc)?;
        let unc_derivation = UncDerivation::from_theory_unc(&unc, notes)?;
        Ok(ProcessSumResult {
            xsec,
            unc,
            derivation,
            unc_derivation,
        })
    }
}

/// Verify that a term's derivation is internally consistent, carries an explicit cross-section
/// unit, and matches `term.xsec`; non-pb derivations are wrapped in a `UnitConversion`.
fn verified_derivation_in_pb(idx: usize, term: &ProvenanceSumTerm<'_>) -> Result<Derivation> {
    let derivation = term.derivation;
    let value = derivation.recompute_value()?;
    let Some(unit) = derivation.unit() else {
        return Err(XsecError::InvalidUncertainty(format!(
            "sum term[{idx}] derivation has no cross-section unit (dimensionless); cannot sum in pb"
        )));
    };
    let factor = unit.to_pb_factor();
    let value_pb = value * factor;
    if !value_pb.is_finite() {
        return Err(XsecError::value(
            "sum_term_derivation",
            value_pb,
            "converted derivation value in pb is not finite",
        ));
    }
    let xsec_pb = term.xsec.pb();
    let tolerance = if derivation.contains_interpolation() {
        1e-6
    } else {
        1e-12
    };
    let scale = xsec_pb.abs().max(value_pb.abs()).max(1e-30);
    if (value_pb - xsec_pb).abs() / scale > tolerance {
        return Err(XsecError::InvalidUncertainty(format!(
            "sum term[{idx}] derivation value {value} {unit} ({value_pb} pb) disagrees with xsec {xsec_pb} pb"
        )));
    }
    Ok(match unit {
        XsecUnit::Pb => derivation.clone(),
        _ => Derivation::UnitConversion {
            from: unit,
            to: XsecUnit::Pb,
            factor,
            inner: Box::new(derivation.clone()),
            value: xsec_pb,
        },
    })
}

fn provenance_term_label(idx: usize, term: &ProvenanceSumTerm<'_>) -> String {
    let mut derivation = term.derivation;
    while let Derivation::UnitConversion { inner, .. } = derivation {
        derivation = inner;
    }
    match derivation {
        Derivation::Transcribed {
            pack_id,
            edition,
            entry_id,
            ..
        }
        | Derivation::Derived {
            pack_id,
            edition,
            entry_id,
            ..
        }
        | Derivation::Interpolated {
            pack_id,
            edition,
            entry_id,
            ..
        }
        | Derivation::Imported {
            pack_id,
            edition,
            entry_id,
            ..
        } => {
            let slug = entry_id.split_once(':').map_or(&**entry_id, |(_, s)| s);
            match (pack_id.is_empty(), edition.is_empty()) {
                (true, _) => entry_id.clone(),
                (false, true) => format!("{pack_id}:{slug}"),
                (false, false) => format!("{pack_id}@{edition}:{slug}"),
            }
        }
        Derivation::GeneratorAnchor { sample, .. } | Derivation::Override { sample, .. } => {
            sample.clone()
        }
        Derivation::Literal { label, .. } => label.clone(),
        _ => format!("term[{idx}] ({})", term.pack_id),
    }
}

/// Describe how [`TheoryUnc::sum_processes`] grouped each component of `terms`.
fn process_sum_unc_notes(
    terms: &[ProcessSumTerm<'_>],
    labels: &[String],
    declared_cross_pack_tags: &BTreeSet<String>,
    combined: &TheoryUnc,
) -> Result<Vec<String>> {
    let mut notes = Vec::new();
    let is_cross_pack = terms.iter().any(|t| t.pack_id != terms[0].pack_id);
    let coalesced_pdf_alphas = mixes_merged_and_split_pdf(terms.iter().map(|t| t.unc));
    if coalesced_pdf_alphas {
        notes.push(
            "coalesced split 'pdf'/'alphas' components into 'pdf_alphas' across mixed terms"
                .to_string(),
        );
    }
    let is_declared = |name: &str| {
        declared_cross_pack_tags.contains(name)
            || (name == "pdf_alphas"
                && coalesced_pdf_alphas
                && ["pdf", "alphas"]
                    .iter()
                    .any(|&split| declared_cross_pack_tags.contains(split)))
    };

    let terms = normalize_sum_terms(terms, declared_cross_pack_tags)?;
    let component_names: BTreeSet<&String> =
        terms.iter().flat_map(|t| t.components.keys()).collect();
    for name in component_names {
        let mut tagged: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        let mut untagged: Vec<&str> = Vec::new();
        for (label, term) in labels.iter().zip(&terms) {
            if let Some(comp) = term.components.get(name) {
                match comp.correlation.as_deref() {
                    Some(tag) => tagged.entry(tag).or_default().push(label),
                    None => untagged.push(label),
                }
            }
        }
        for (tag, members) in &tagged {
            let how = if members.len() > 1 {
                format!("summed linearly across [{}]", members.join(", "))
            } else if tagged.len() > 1 || !untagged.is_empty() {
                format!(
                    "on [{}] combined in quadrature with other groups",
                    members[0]
                )
            } else {
                continue;
            };
            notes.push(format!("component '{name}': correlation tag '{tag}' {how}"));
        }
        if !untagged.is_empty() && (untagged.len() > 1 || !tagged.is_empty()) {
            let cross_note = if is_cross_pack && is_declared(name) {
                " (declared cross-pack uncorrelated)"
            } else {
                ""
            };
            notes.push(format!(
                "component '{name}': untagged terms [{}] combined in quadrature{cross_note}",
                untagged.join(", ")
            ));
        }
        if tagged.len() > 1 {
            let tags: Vec<&str> = tagged.into_keys().collect();
            notes.push(format!(
                "component '{name}': distinct correlation tags [{}] combined in quadrature",
                tags.join(", ")
            ));
        }
    }

    let has_mixed_rules = |rule| {
        let mut active = terms.iter().filter(|t| t.is_active());
        active.any(|t| t.total_rule != rule)
    };
    if combined.total_rule == TotalRule::Given
        && has_mixed_rules(TotalRule::Linear)
        && has_mixed_rules(TotalRule::Envelope)
        && !terms.iter().all(|t| t.quadrature_exact)
    {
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
