//! Compile an analysis manifest into a lockfile while running every lint rule.

use std::collections::{BTreeMap, BTreeSet};

use super::registry::is_edition_allowed;
use super::{
    parse_pinned_ref, parse_process_edition_ref, DeferredBracket1D, DeferredBrackets,
    DeferredRecipe, LockFile, LockPayload, LockedFactors, LockedPackRef, LockedSample, LockedTerm,
    PackRegistry, LOCK_SCHEMA,
};
use crate::error::{Result, XsecError};
use crate::glob::{CapturePattern, GlobPattern};
use crate::lint::{LintDiagnostic, LintReport, LintRule, SuppressedLint};
use crate::pack::Pack;
use crate::process::{
    BranchingRatio, ChargeConjugate, EwTreatment, IncludeKind, Order, Process, SqrtSGeV,
};
use crate::provenance::{Derivation, EntryOrigin};
use crate::sample::{
    AnalysisManifest, BrLiteral, BrTerm, FamilySpec, GeneratorWitness, LintLevel, MatchingScheme,
    MonotonicityExpect, OverrideSpec, RouteRule, SampleSpec,
};
use crate::unc::{combine_repeated_brs, TheoryUnc};
use crate::units::{CrossSection, XsecUnit};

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
    let mut builder = LockBuilder::new(manifest, registry, options)?;
    for sample in &manifest.samples {
        builder.add_sample(sample)?;
    }
    builder.finish()
}

/// Convenience helper that builds a lockfile and returns `Err(XsecError::LintDenied)` if any `Deny` diagnostic fired.
pub fn lock_strict_checked(
    manifest: &AnalysisManifest,
    registry: &PackRegistry,
    options: LockOptions,
) -> Result<LockBuildResult> {
    let out = build_lock(manifest, registry, options)?;
    match out.lint_report.denied_count() {
        0 => Ok(out),
        denied => Err(XsecError::LintDenied { denied }),
    }
}

fn invalid<T>(reason: String) -> Result<T> {
    Err(XsecError::InvalidAnalysis(reason))
}

/// Process, energy, campaign, and partition within which exclusive samples must close (`XS012`).
type ClosureScope = (String, u32, Option<String>, Option<String>);
/// Campaign, partition, and energy within which samples may overlap (`XS014`).
type OverlapScope = (Option<String>, Option<String>, u32);

/// A theory-anchored sample, as seen by the cross-sample overlap check.
struct BoundProcess<'a> {
    sample: &'a SampleSpec,
    process_id: String,
    subprocesses: Vec<String>,
}

struct LockBuilder<'a> {
    manifest: &'a AnalysisManifest,
    registry: &'a PackRegistry,
    options: LockOptions,
    /// Editions pinned by `packs = ["id@edition"]`.
    pins: Option<BTreeMap<String, BTreeSet<String>>>,
    routes: Vec<(GlobPattern, &'a RouteRule)>,
    overrides: BTreeMap<&'a str, &'a OverrideSpec>,

    report: LintReport,
    samples: BTreeMap<String, LockedSample>,
    /// Packs in use, and whether a used entry falls within the pack's supersession scope (`XS017`).
    used_packs: BTreeMap<(&'a str, &'a str), (&'a Pack, bool)>,
    used_refs: BTreeSet<String>,
    /// Indices into each sample's `allow_lints` that silenced something (`XS018`).
    used_suppressions: BTreeMap<&'a str, BTreeSet<usize>>,
    partitions: BTreeMap<(&'a str, &'a str), &'a str>,
    bound_processes: BTreeMap<OverlapScope, Vec<BoundProcess<'a>>>,
    /// Summed exclusive and inclusive cross sections in pb.
    exclusive_sums: BTreeMap<ClosureScope, (f64, f64)>,
    pdf_schemes: BTreeSet<&'a str>,
    m_top_mev: BTreeSet<i64>,
    resolved_pb: BTreeMap<&'a str, f64>,
}

/// The binding of a sample before branching ratios and scalar factors are applied.
struct Anchor {
    /// Pinned `pack:slug@edition`, for theory-anchored samples.
    process: Option<String>,
    order: Option<Order>,
    xsec: Option<CrossSection>,
    unc: Option<TheoryUnc>,
    params: BTreeMap<String, f64>,
    includes: BTreeSet<IncludeKind>,
    ew: EwTreatment,
    /// Exact anchor term; `None` when the anchor was interpolated or is unavailable.
    term: Option<LockedTerm>,
    is_exact: bool,
    bracket: Option<DeferredBracket1D>,
}

/// One distinct pack branching ratio of a sample.
struct PackBr {
    /// `pack:slug@edition`, which orders the ratios when uncertainties are combined.
    canonical_key: String,
    /// `value^power`, where `power` counts how often the ratio is applied.
    term: LockedTerm,
    unc: TheoryUnc,
    is_exact: bool,
    bracket: Option<DeferredBracket1D>,
}

/// Every branching ratio of a sample.
struct BrFactors {
    product: f64,
    /// Distinct pack ratios in first-seen order.
    from_packs: Vec<PackBr>,
    literals: Vec<LockedTerm>,
    /// The terms as declared, with every reference pinned to an edition.
    pinned: Vec<BrTerm>,
}

/// Validated scalar factors, `1.0` when a sample does not declare them.
struct Scalars {
    filter_eff: f64,
    multiplicity: f64,
    k_factor: f64,
    k_ew: f64,
}

impl Scalars {
    fn new(sample: &SampleSpec) -> Result<Self> {
        let filter_eff = sample.filter_eff.unwrap_or(1.0);
        if !filter_eff.is_finite() || filter_eff <= 0.0 || filter_eff > 1.0 {
            return Err(XsecError::value(
                "filter_eff",
                filter_eff,
                "must be finite and in (0, 1]",
            ));
        }
        let positive = |field, value: Option<f64>| {
            let value = value.unwrap_or(1.0);
            if !value.is_finite() || value <= 0.0 {
                return Err(XsecError::value(field, value, "must be finite and > 0"));
            }
            Ok(value)
        };
        Ok(Self {
            filter_eff,
            multiplicity: positive("multiplicity", sample.multiplicity)?,
            k_factor: positive("k_factor", sample.k_factor)?,
            k_ew: positive("k_ew", sample.k_ew)?,
        })
    }
}

type BoundBr<'a> = (&'a Pack, &'a BranchingRatio, Vec<String>);
type BoundTheory<'a> = (&'a Pack, &'a Process, Vec<String>);

impl<'a> LockBuilder<'a> {
    fn new(
        manifest: &'a AnalysisManifest,
        registry: &'a PackRegistry,
        options: LockOptions,
    ) -> Result<Self> {
        let pins = required_pack_pins(manifest, registry)?;
        let routes = manifest
            .routes
            .iter()
            .map(|route| {
                let glob =
                    GlobPattern::parse(&route.pattern).map_err(XsecError::InvalidAnalysis)?;
                Ok((glob, route))
            })
            .collect::<Result<_>>()?;
        let mut overrides = BTreeMap::new();
        for rule in &manifest.overrides {
            if overrides.insert(rule.sample.as_str(), rule).is_some() {
                return invalid(format!(
                    "duplicate [[override]] for sample '{}'",
                    rule.sample
                ));
            }
        }
        Ok(Self {
            manifest,
            registry,
            options,
            pins,
            routes,
            overrides,
            report: LintReport::default(),
            samples: BTreeMap::new(),
            used_packs: BTreeMap::new(),
            used_refs: BTreeSet::new(),
            used_suppressions: BTreeMap::new(),
            partitions: BTreeMap::new(),
            bound_processes: BTreeMap::new(),
            exclusive_sums: BTreeMap::new(),
            pdf_schemes: BTreeSet::new(),
            m_top_mev: BTreeSet::new(),
            resolved_pb: BTreeMap::new(),
        })
    }

    fn lint(&mut self, rule: LintRule, sample: Option<&str>, message: String) {
        let level = rule.effective_level(&self.manifest.lint, self.options.strict, false);
        if level != LintLevel::Allow {
            self.push_diagnostic(rule, level, sample, message);
        }
    }

    /// Emit a lint unless the sample's `allow_lints` accepts it with a reason.
    fn lint_sample(&mut self, sample: &'a SampleSpec, rule: LintRule, message: String) {
        let accepted = sample.allow_lints.iter().enumerate().find(|(_, allow)| {
            let applies = allow
                .sample
                .as_ref()
                .is_none_or(|name| *name == sample.name);
            applies && rule.matches_token(&allow.rule) && !allow.reason.trim().is_empty()
        });
        let Some((idx, allow)) = accepted else {
            return self.lint(rule, Some(&sample.name), message);
        };
        self.used_suppressions
            .entry(&sample.name)
            .or_default()
            .insert(idx);
        self.report.suppressed.push(SuppressedLint {
            code: rule.code().to_string(),
            rule: rule.name().to_string(),
            sample: sample.name.clone(),
            reason: allow.reason.clone(),
        });
    }

    /// Emit a diagnostic that neither `[lint]` nor `allow_lints` can silence.
    fn deny(&mut self, sample: &SampleSpec, rule: LintRule, message: String) {
        self.push_diagnostic(rule, LintLevel::Deny, Some(&sample.name), message);
    }

    fn push_diagnostic(
        &mut self,
        rule: LintRule,
        level: LintLevel,
        sample: Option<&str>,
        message: String,
    ) {
        self.report.diagnostics.push(LintDiagnostic {
            code: rule.code().to_string(),
            rule: rule.name().to_string(),
            level,
            sample: sample.map(str::to_string),
            message,
        });
    }

    fn use_pack(&mut self, pack: &'a Pack, is_superseded: bool) {
        let entry = self
            .used_packs
            .entry((&pack.id, &pack.edition))
            .or_insert((pack, false));
        entry.1 |= is_superseded;
    }

    fn add_sample(&mut self, sample: &'a SampleSpec) -> Result<()> {
        let name = &sample.name;
        if name.trim().is_empty() {
            return invalid("sample 'name' must be non-empty".to_string());
        }
        if self.samples.contains_key(name) {
            return invalid(format!("duplicate sample name '{name}'"));
        }
        let defaults = &self.manifest.defaults;
        let Some(sqrt_s_tev) = sample.sqrt_s_tev.or(defaults.sqrt_s_tev) else {
            return invalid(format!(
                "sample '{name}' has no sqrt_s_tev and manifest has no [defaults].sqrt_s_tev"
            ));
        };
        let sqrt_s = SqrtSGeV::from_tev(sqrt_s_tev)?;

        let mut params = defaults.params.clone();
        params.extend(sample.params.iter().map(|(k, &v)| (k.clone(), v)));
        let mut explicit_params: BTreeSet<&str> =
            sample.params.keys().map(String::as_str).collect();
        let mut process_query = sample.process.as_deref();
        if process_query.is_none() {
            if let Some(route) = self.route(sample) {
                process_query = Some(&route.process);
                for (key, &value) in &route.params {
                    params.entry(key.clone()).or_insert(value);
                    explicit_params.insert(key);
                }
            }
        }

        self.check_partition(sample);
        if sample.cc == Some(ChargeConjugate::Excluded) {
            self.lint_sample(
                sample,
                LintRule::MissingChargeConjugate,
                format!(
                    "sample '{name}' declares cc='excluded'; ensure conjugate partner sample is present"
                ),
            );
        }
        let gen_xsec = self.generator_xsec(sample)?;

        // Bind the BRs and the process first: every explicitly supplied parameter must be an
        // axis of one of them.
        let registry = self.registry;
        let bound_brs = sample
            .br
            .iter()
            .map(|term| match term {
                BrTerm::Ref(id) => registry
                    .resolve_br_detailed(id, self.pins.as_ref())
                    .map(|bound| BoundTerm::Pack(id, bound)),
                BrTerm::Literal(literal) => Ok(BoundTerm::Literal(literal)),
            })
            .collect::<Result<Vec<_>>>()?;
        let br_axes: BTreeSet<&str> = bound_brs
            .iter()
            .filter_map(|term| match term {
                BoundTerm::Pack(_, (_, br, _)) => br.axis_name(),
                BoundTerm::Literal(_) => None,
            })
            .collect();
        let theory = match process_query {
            Some(query) => match self.bind_process(sample, query, sqrt_s)? {
                Some(bound) => Some((query, bound)),
                // Tabulated at another energy only: already denied, so leave the sample out.
                None => return Ok(()),
            },
            None => None,
        };
        let process_axes = match &theory {
            Some((_, (_, process, _))) => process.axis_names(),
            None => Vec::new(),
        };
        let unexpected = explicit_params
            .iter()
            .find(|&key| !br_axes.contains(key) && !process_axes.contains(key));
        if let Some(param) = unexpected {
            return Err(XsecError::UnexpectedParameter {
                process: match &theory {
                    Some((_, (_, process, _))) => process.id.to_string(),
                    None => name.clone(),
                },
                param: (*param).to_string(),
            });
        }

        let mut refs = BTreeSet::new();
        let brs = self.evaluate_brs(sample, bound_brs, &params, &mut refs)?;
        let scalars = Scalars::new(sample)?;
        let mut anchor = match (theory, &sample.generator) {
            (Some((query, bound)), _) => {
                let process = bound.1;
                let anchor = self.theory_anchor(sample, query, bound, &params, &mut refs)?;
                if let (Some(xsec), false) = (anchor.xsec, sample.br.is_empty()) {
                    let inclusive = xsec.pb();
                    let exclusive =
                        inclusive * brs.product * scalars.filter_eff * scalars.multiplicity;
                    self.track_exclusive(sample, process, exclusive, inclusive);
                }
                anchor
            }
            (None, Some(witness)) => generator_anchor(witness, gen_xsec, &mut refs),
            (None, None) => {
                return invalid(format!(
                    "sample '{name}' must specify either a theory 'process' (or matching [[route]]) or a 'generator' anchor"
                ))
            }
        };
        for &axis in &br_axes {
            if let Some(&value) = params.get(axis) {
                anchor.params.insert(axis.to_string(), value);
            }
        }
        self.check_double_counting(sample, &anchor, scalars.k_ew);

        // Same multiplication order as `LockedFactors::product`, so exact locks verify bit for bit.
        let scale = brs.product
            * scalars.filter_eff
            * scalars.multiplicity
            * scalars.k_factor
            * scalars.k_ew;
        let base_xsec = anchor
            .xsec
            .map(|xsec| xsec.checked_scale(scale))
            .transpose()?;
        let rule = self.overrides.get(name.as_str()).copied();
        let final_xsec = match rule {
            Some(rule) => {
                refs.insert(rule.source.clone());
                Some(self.apply_override(sample, rule, base_xsec)?)
            }
            None => base_xsec,
        };
        let implied_k = self.check_final_xsec(sample, final_xsec, gen_xsec, rule.is_some());
        if let Some(xsec) = final_xsec {
            self.resolved_pb.insert(name, xsec.pb());
        }

        let mut locked = LockedSample {
            name: name.clone(),
            dataset: sample.dataset.clone(),
            campaign: sample.campaign.clone(),
            sqrt_s_gev: sqrt_s.gev(),
            process: anchor.process.take(),
            order: anchor.order.take(),
            exact_node: true,
            signed: final_xsec.is_some_and(CrossSection::is_signed),
            params: std::mem::take(&mut anchor.params),
            xsec_pb: final_xsec.map(CrossSection::pb),
            generator_xsec_pb: gen_xsec.map(CrossSection::pb),
            factors: None,
            deferred_recipe: None,
            deferred_brackets: None,
            terms: Vec::new(),
            implied_k,
            unc: None,
            overridden: rule.is_some(),
            override_reason: rule.map(|rule| rule.reason.clone()),
            refs: refs.iter().cloned().collect(),
        };
        self.used_refs.append(&mut refs);
        record_numbers(&mut locked, sample, anchor, brs, &scalars, rule)?;
        self.samples.insert(name.clone(), locked);
        Ok(())
    }

    /// Match a sample without an explicit process against the routing globs (`XS004`); an exact
    /// pattern beats any wildcard.
    fn route(&mut self, sample: &'a SampleSpec) -> Option<&'a RouteRule> {
        let target = sample.dataset.as_ref().unwrap_or(&sample.name);
        let matching = self
            .routes
            .iter()
            .filter(|(glob, _)| glob.matches(target) || glob.matches(&sample.name));
        let (exact, wildcard): (Vec<_>, Vec<_>) = matching.partition(|(glob, _)| glob.is_exact());
        let (kind, hits) = if exact.is_empty() {
            ("glob", wildcard)
        } else {
            ("exact", exact)
        };
        if let [(_, route)] = hits[..] {
            return Some(route);
        }
        if !hits.is_empty() {
            let candidates: Vec<String> = hits
                .iter()
                .map(|(_, route)| format!("{} -> {}", route.pattern, route.process))
                .collect();
            self.lint_sample(
                sample,
                LintRule::RoutingAmbiguity,
                format!(
                    "multiple {kind} routing rules matched sample '{}': {candidates:?}",
                    sample.name
                ),
            );
        }
        None
    }

    /// Two samples may not cover the same declared phase-space region (`XS014`).
    fn check_partition(&mut self, sample: &'a SampleSpec) {
        let (Some(partition), Some(region)) = (&sample.partition, &sample.region) else {
            return;
        };
        if let Some(previous) = self.partitions.insert((partition, region), &sample.name) {
            self.lint_sample(
                sample,
                LintRule::DatasetOverlapDoubleCount,
                format!(
                    "sample '{}' duplicates declared partition ('{partition}', '{region}') already covered by '{previous}'",
                    sample.name
                ),
            );
        }
    }

    /// The generator's cross section, if there is a usable one (`XS001`, `XS009`, `XS010`).
    fn generator_xsec(&mut self, sample: &'a SampleSpec) -> Result<Option<CrossSection>> {
        let name = &sample.name;
        let Some(witness) = &sample.generator else {
            self.lint_sample(
                sample,
                LintRule::ProvenanceIncomplete,
                format!(
                    "sample '{name}' has no independent generator witness (cannot check implied_k)"
                ),
            );
            return Ok(None);
        };
        if witness.lhe_level && witness.matching != MatchingScheme::None {
            self.deny(
                sample,
                LintRule::RawLheNormalization,
                format!(
                    "sample '{name}' uses LHE-level cross section with matching={:?}; post-matching cross section is required",
                    witness.matching
                ),
            );
        }
        match witness.cross_section() {
            Err(XsecError::NonPositiveCrossSection { value, unit }) => {
                self.lint_sample(
                    sample,
                    LintRule::ZeroOrNonFiniteXsec,
                    format!(
                        "sample '{name}' has non-positive generator cross section {value} {unit}"
                    ),
                );
                Ok(None)
            }
            result => result.map(Some),
        }
    }

    /// Resolve the process a sample is bound to. A process tabulated only at another energy is
    /// denied (`XS005`) rather than silently dropping the sample from a passing lock.
    fn bind_process(
        &mut self,
        sample: &SampleSpec,
        query: &str,
        sqrt_s: SqrtSGeV,
    ) -> Result<Option<BoundTheory<'a>>> {
        let pins = self.pins.as_ref();
        let resolved = self.registry.resolve_process_detailed(query, sqrt_s, pins);
        if !matches!(resolved, Err(XsecError::UnknownProcess { .. })) {
            return resolved.map(Some);
        }
        let Some(tabulated) = find_process_at_other_energy(self.registry, query, pins) else {
            return Err(XsecError::UnknownProcess {
                query: query.to_string(),
                sqrt_s_gev: sqrt_s.gev(),
            });
        };
        self.deny(
            sample,
            LintRule::EnergyMismatch,
            format!(
                "sample '{}' requests sqrt_s={} TeV, but process '{query}' is tabulated at {} TeV",
                sample.name,
                sqrt_s.tev(),
                tabulated.tev()
            ),
        );
        Ok(None)
    }

    /// Lint an entry of a pack that was auto-resolved across editions (`XS025`).
    fn check_auto_resolved(
        &mut self,
        sample: &'a SampleSpec,
        entry: &str,
        reference: &str,
        superseded: &[String],
    ) {
        self.lint_sample(
            sample,
            LintRule::EditionAutoResolved,
            format!(
                "sample '{}' unpinned {entry} auto-resolved to '{reference}' (filtered superseded editions: [{}]); pin explicitly or suppress XS025",
                sample.name,
                superseded.join(", ")
            ),
        );
    }

    fn evaluate_brs(
        &mut self,
        sample: &'a SampleSpec,
        terms: Vec<BoundTerm<'a>>,
        params: &BTreeMap<String, f64>,
        refs: &mut BTreeSet<String>,
    ) -> Result<BrFactors> {
        let mut factors = BrFactors {
            product: 1.0,
            from_packs: Vec::new(),
            literals: Vec::new(),
            pinned: Vec::with_capacity(terms.len()),
        };
        let mut auto_resolved = BTreeSet::new();
        for term in terms {
            let (query, (pack, br, superseded)) = match term {
                BoundTerm::Pack(query, bound) => (query, bound),
                BoundTerm::Literal(literal) => {
                    if !literal.value.is_finite() || literal.value <= 0.0 || literal.value > 1.0 {
                        return Err(XsecError::value(
                            "br",
                            literal.value,
                            "branching ratio must be in (0, 1]",
                        ));
                    }
                    let source = literal.source.clone();
                    refs.insert(source.clone());
                    factors.product *= literal.value;
                    factors.pinned.push(BrTerm::Literal(literal.clone()));
                    factors
                        .literals
                        .push(LockedTerm::new("br", Some(source), literal.value));
                    continue;
                }
            };

            let reference = pack.pinned_ref(&br.id.slug);
            factors.pinned.push(BrTerm::Ref(reference.clone()));
            if !superseded.is_empty() && auto_resolved.insert(reference.clone()) {
                let entry = format!("branching ratio '{query}'");
                self.check_auto_resolved(sample, &entry, &reference, &superseded);
            }
            // An identical ratio applied again is 100% self-correlated: count it, don't re-add it.
            let seen = factors
                .from_packs
                .iter_mut()
                .find(|seen| seen.term.reference.as_ref() == Some(&reference));
            if let Some(seen) = seen {
                seen.term.power += 1;
                if let Some(bracket) = &mut seen.bracket {
                    bracket.power += 1;
                }
                factors.product *= seen.term.value;
                continue;
            }

            self.use_pack(pack, pack.is_br_superseded(&br.id.slug));
            if br.origin.is_none() {
                self.lint_sample(
                    sample,
                    LintRule::ProvenanceLocatorMissing,
                    format!(
                        "sample '{}' uses branching ratio '{reference}' which has no origin/locator recorded in pack '{}'",
                        sample.name, pack.id
                    ),
                );
            }
            let (value, unc, is_exact, derivation) = br.evaluate_with_provenance(params)?;
            factors.product *= value;
            refs.insert(br.source.clone());
            refs.extend(br.method_refs.iter().cloned());
            factors.from_packs.push(PackBr {
                canonical_key: format!("{}@{}", br.id, pack.edition),
                unc,
                is_exact,
                bracket: if is_exact {
                    None
                } else {
                    deferred_bracket(&derivation, &reference, &br.source, None)
                },
                term: LockedTerm::new("br", Some(reference), value).with_origin(br.origin.as_ref()),
            });
        }
        Ok(factors)
    }

    /// Add an exclusive sample to its process's branching-ratio closure check (`XS012`).
    fn track_exclusive(
        &mut self,
        sample: &SampleSpec,
        process: &Process,
        exclusive_pb: f64,
        inclusive_pb: f64,
    ) {
        let scope = (
            process.id.to_string(),
            process.sqrt_s.gev(),
            sample.campaign.clone(),
            sample.partition.clone(),
        );
        self.exclusive_sums
            .entry(scope)
            .or_insert((0.0, inclusive_pb))
            .0 += exclusive_pb;
    }

    fn theory_anchor(
        &mut self,
        sample: &'a SampleSpec,
        query: &str,
        (pack, process, superseded): BoundTheory<'a>,
        params: &BTreeMap<String, f64>,
        refs: &mut BTreeSet<String>,
    ) -> Result<Anchor> {
        let name = &sample.name;
        if let Some(k_factor) = sample.k_factor {
            self.lint_sample(
                sample,
                LintRule::DoubleCountedFactor,
                format!(
                    "sample '{name}' is theory-anchored to '{query}' and also specifies k_factor={k_factor}; k is derived, not applied to a theory anchor"
                ),
            );
        }
        self.use_pack(
            pack,
            pack.is_process_superseded(&process.id.slug, process.sqrt_s),
        );
        self.pdf_schemes.extend(process.inputs.pdf.as_deref());
        let m_top_mev = process.inputs.m_top.map(|m| libm::round(m * 1000.0) as i64);
        self.m_top_mev.extend(m_top_mev);
        refs.insert(process.source.clone());
        refs.extend(process.method_refs.iter().cloned());

        let reference = pack.pinned_ref(&process.id.slug);
        if !superseded.is_empty() {
            let entry = format!("process '{query}'");
            self.check_auto_resolved(sample, &entry, &reference, &superseded);
        }
        if process.origin.is_none() {
            self.lint_sample(
                sample,
                LintRule::ProvenanceLocatorMissing,
                format!(
                    "sample '{name}' binds process '{reference}' which has no origin/locator recorded in pack '{}'",
                    pack.id
                ),
            );
        }

        let scope = (
            sample.campaign.clone(),
            sample.partition.clone(),
            process.sqrt_s.gev(),
        );
        self.bound_processes
            .entry(scope)
            .or_default()
            .push(BoundProcess {
                sample,
                process_id: process.id.to_string(),
                subprocesses: process
                    .includes
                    .iter()
                    .filter(|tag| tag.kind == IncludeKind::Subprocess)
                    .filter_map(|tag| tag.detail.clone())
                    .collect(),
            });

        // Only the process's own axes: a required one that is missing (e.g. `m_h`) is an error,
        // never a silent default.
        let process_params = process.select_params(params);
        let eval = process.evaluate(&process_params)?;
        let xsec_pb = eval.xsec.pb();
        let pb = Some(XsecUnit::Pb);
        let (term, bracket) = if eval.exact_node {
            let mut term = LockedTerm::new("anchor", Some(reference), xsec_pb);
            term.unit = pb;
            (Some(term.with_origin(process.origin.as_ref())), None)
        } else {
            let bracket = deferred_bracket(&eval.provenance, &reference, &process.source, pb);
            (None, bracket)
        };
        Ok(Anchor {
            process: Some(format!("{}@{}", process.id, pack.edition)),
            order: Some(process.order.clone()),
            xsec: Some(eval.xsec),
            unc: Some(eval.unc),
            params: process_params,
            includes: process.includes.iter().map(|tag| tag.kind).collect(),
            ew: process.ew,
            term,
            is_exact: eval.exact_node,
            bracket,
        })
    }

    /// Check every applied factor against the ones already baked into the anchor (`XS003`).
    fn check_double_counting(&mut self, sample: &'a SampleSpec, anchor: &Anchor, k_ew: f64) {
        let applied = [
            (!sample.br.is_empty(), IncludeKind::Br, "br"),
            (
                sample.filter_eff.is_some(),
                IncludeKind::FilterEff,
                "filter_eff",
            ),
            (
                sample.multiplicity.is_some(),
                IncludeKind::Multiplicity,
                "multiplicity",
            ),
            (sample.k_factor.is_some(), IncludeKind::KFactor, "k_factor"),
            (sample.k_ew.is_some(), IncludeKind::Ew, "k_ew"),
        ];
        for (is_applied, kind, label) in applied {
            if is_applied && anchor.includes.contains(&kind) {
                self.lint_sample(
                    sample,
                    LintRule::DoubleCountedFactor,
                    format!(
                        "sample '{}' applies '{label}', which is already declared in anchor's includes",
                        sample.name
                    ),
                );
            }
        }
        if sample.k_ew.is_some()
            && anchor.ew != EwTreatment::None
            && !anchor.includes.contains(&IncludeKind::Ew)
        {
            self.lint_sample(
                sample,
                LintRule::DoubleCountedFactor,
                format!(
                    "sample '{}' applies k_ew={k_ew}, but anchor process already declares ew={:?}",
                    sample.name, anchor.ew
                ),
            );
        }
    }

    /// The override's cross section, after comparing its `expect` with the computed base (`XS006`).
    fn apply_override(
        &mut self,
        sample: &'a SampleSpec,
        rule: &OverrideSpec,
        base: Option<CrossSection>,
    ) -> Result<CrossSection> {
        if let Some(expect) = &rule.expect {
            let expected_pb = expect.cross_section()?.pb();
            if let Some(base) = base {
                let rel_diff = (base.pb() - expected_pb).abs() / expected_pb.abs().max(1e-30);
                if rel_diff > rule.expect_rel_tol {
                    self.lint_sample(
                        sample,
                        LintRule::OverrideBaseDrift,
                        format!(
                            "override for '{}' expected base {expected_pb} pb, but resolved {} pb (rel_diff={rel_diff:.3e})",
                            sample.name,
                            base.pb()
                        ),
                    );
                }
            }
        }
        rule.set.cross_section()
    }

    /// Compare the final cross section with the declared one (`XS002`), the generator witness
    /// (`XS008`), and plausible magnitudes (`XS011`); returns `implied_k`.
    fn check_final_xsec(
        &mut self,
        sample: &'a SampleSpec,
        final_xsec: Option<CrossSection>,
        gen_xsec: Option<CrossSection>,
        is_overridden: bool,
    ) -> Option<f64> {
        let name = &sample.name;
        let xsec_pb = final_xsec?.pb();
        if let Some(declared_pb) = sample.declared_xsec_pb {
            let rel_diff = (xsec_pb - declared_pb).abs() / declared_pb.abs().max(1e-30);
            if rel_diff > self.options.formula_rel_tol {
                self.lint_sample(
                    sample,
                    LintRule::FormulaValueMismatch,
                    format!(
                        "sample '{name}' declared_xsec_pb={declared_pb} disagrees with evaluated {xsec_pb} pb (rel_diff={rel_diff:.4})"
                    ),
                );
            }
        }

        let gen_pb = gen_xsec.map(CrossSection::pb).filter(|&pb| pb != 0.0);
        let implied_k = gen_pb.map(|gen_pb| xsec_pb / gen_pb);
        if let (Some(k), Some(gen_pb), false) = (implied_k, gen_pb, is_overridden) {
            let (lo, hi) = self.options.implied_k_bounds;
            if k < lo || k > hi {
                self.lint_sample(
                    sample,
                    LintRule::ImpliedKImplausible,
                    format!(
                        "sample '{name}' has implausible implied_k = {k:.4} (effective={xsec_pb} pb vs generator witness={gen_pb} pb; expected within [{lo}, {hi}])"
                    ),
                );
                if is_likely_unit_slip(k) {
                    self.lint_sample(
                        sample,
                        LintRule::UnitSanity,
                        format!(
                            "sample '{name}' has implied_k = {k:.4e}, suspiciously close to an SI unit factor (pb/fb/nb/mb slip?)"
                        ),
                    );
                }
            }
        }

        // Unphysically large for the LHC: above 100 mb.
        if xsec_pb.abs() > 1.0e11 {
            self.lint_sample(
                sample,
                LintRule::UnitSanity,
                format!(
                    "sample '{name}' effective cross section {xsec_pb:.4e} pb exceeds total pp inelastic cross section (~1e11 pb); check units"
                ),
            );
        }
        implied_k
    }

    /// Run the cross-sample lints and assemble the lockfile.
    fn finish(mut self) -> Result<LockBuildResult> {
        self.check_subprocess_overlaps();
        self.check_unused_rules();
        self.check_br_closure();
        for family in &self.manifest.families {
            self.check_monotonicity(family)?;
        }
        if self.pdf_schemes.len() > 1 || self.m_top_mev.len() > 1 {
            let message = format!(
                "lock combines mixed theoretical inputs (pdfs={:?}, m_top_mev={:?})",
                self.pdf_schemes, self.m_top_mev
            );
            self.lint(LintRule::MixedInputScheme, None, message);
        }

        let mut packs = BTreeMap::new();
        for ((id, edition), (pack, is_superseded)) in std::mem::take(&mut self.used_packs) {
            packs.insert(
                format!("{id}@{edition}"),
                LockedPackRef::new(&*pack.license, &*pack.content_sha256),
            );
            if let (true, Some(newer)) = (is_superseded, &pack.superseded_by) {
                self.lint(
                    LintRule::StalePackEdition,
                    None,
                    format!("pack '{id}@{edition}' is superseded by '{newer}'"),
                );
            }
        }
        let sources = self
            .used_refs
            .iter()
            .filter_map(|key| {
                let mounted = self.registry.mounted_packs();
                let source = mounted.filter_map(|pack| pack.sources.get(key)).last()?;
                Some((key.clone(), source.clone()))
            })
            .collect();

        // Sort suppressed lints deterministically so lock_sha256 is invariant under manifest sample reordering.
        let mut lint_report = self.report;
        lint_report.suppressed.sort_by(|a, b| {
            (&a.sample, &a.code, &a.rule, &a.reason).cmp(&(&b.sample, &b.code, &b.rule, &b.reason))
        });
        let lock = LockFile::from_payload(LockPayload {
            schema: LOCK_SCHEMA.to_string(),
            packs,
            samples: self.samples,
            sources,
            suppressed_lints: lint_report.suppressed.clone(),
        })?;
        Ok(LockBuildResult { lock, lint_report })
    }

    /// An inclusive process and one of its declared subprocesses may not share a scope (`XS014`,
    /// e.g. inclusive `zh` + `ggzh`).
    fn check_subprocess_overlaps(&mut self) {
        let mut reported = BTreeSet::new();
        for bound in std::mem::take(&mut self.bound_processes).values() {
            for inclusive in bound {
                for subprocess in &inclusive.subprocesses {
                    let target = canonical_process_id(subprocess);
                    for BoundProcess {
                        sample, process_id, ..
                    } in bound
                    {
                        let pair = (&inclusive.sample.name, &sample.name);
                        if pair.0 == pair.1 || *process_id != target || !reported.insert(pair) {
                            continue;
                        }
                        self.lint_sample(
                            sample,
                            LintRule::DatasetOverlapDoubleCount,
                            format!(
                                "sample '{}' ({process_id}) overlaps with inclusive sample '{}' ({}, which already includes 'subprocess:{subprocess}')",
                                sample.name, inclusive.sample.name, inclusive.process_id
                            ),
                        );
                    }
                }
            }
        }
    }

    /// Report inline suppressions (`XS018`) and overrides (`XS007`) that matched nothing.
    fn check_unused_rules(&mut self) {
        for sample in &self.manifest.samples {
            let used = self
                .used_suppressions
                .get(sample.name.as_str())
                .cloned()
                .unwrap_or_default();
            for (idx, allow) in sample.allow_lints.iter().enumerate() {
                if !used.contains(&idx) {
                    self.lint(
                        LintRule::UnusedSuppression,
                        Some(&sample.name),
                        format!(
                            "unused lint suppression for rule '{}' on sample '{}'",
                            allow.rule, sample.name
                        ),
                    );
                }
            }
        }
        for rule in &self.manifest.overrides {
            if !self.samples.contains_key(&rule.sample) {
                self.lint(
                    LintRule::UnusedOverride,
                    Some(&rule.sample),
                    format!(
                        "[[override]] targets unknown sample '{}' (matches no [[sample]] entry)",
                        rule.sample
                    ),
                );
            }
        }
    }

    /// Exclusive samples of one process may not sum to more than the inclusive value (`XS012`).
    fn check_br_closure(&mut self) {
        for (scope, (exclusive, inclusive)) in std::mem::take(&mut self.exclusive_sums) {
            if exclusive <= inclusive * 1.005 {
                continue;
            }
            let (process_id, energy, campaign, partition) = scope;
            let labels: String = [("campaign", campaign), ("partition", partition)]
                .into_iter()
                .filter_map(|(label, value)| Some(format!(", {label}={}", value?)))
                .collect();
            self.lint(
                LintRule::BrClosure,
                None,
                format!(
                    "exclusive samples bound to '{process_id}' ({} TeV{labels}) sum to {exclusive:.4} pb, exceeding inclusive {inclusive:.4} pb",
                    f64::from(energy) / 1000.0
                ),
            );
        }
    }

    /// Cross sections of an opt-in `[[family]]` must follow its declared trend (`XS013`).
    fn check_monotonicity(&mut self, family: &FamilySpec) -> Result<()> {
        let pattern = CapturePattern::parse(&family.pattern).map_err(XsecError::InvalidAnalysis)?;
        let mut members: Vec<(f64, &str, f64)> = self
            .resolved_pb
            .iter()
            .filter_map(|(&name, &xsec_pb)| {
                let captures = pattern.capture(name)?;
                let position = captures.get(&family.ordered_by)?.parse().ok()?;
                Some((position, name, xsec_pb))
            })
            .collect();
        members.sort_by(|a, b| a.0.total_cmp(&b.0));
        for pair in members.windows(2) {
            let [(x0, name0, pb0), (x1, name1, pb1)] = *pair else {
                continue;
            };
            let is_violated = match family.expect {
                MonotonicityExpect::Decreasing => pb1 > pb0,
                MonotonicityExpect::Increasing => pb1 < pb0,
            };
            if is_violated {
                self.lint(
                    LintRule::MonotonicityOutlier,
                    Some(name1),
                    format!(
                        "family '{}' expected {:?} cross section along '{}': '{name0}' ({x0} -> {pb0} pb) followed by '{name1}' ({x1} -> {pb1} pb)",
                        family.name, family.expect, family.ordered_by
                    ),
                );
            }
        }
        Ok(())
    }
}

/// A sample's branching-ratio term after its reference, if any, is resolved.
enum BoundTerm<'a> {
    Pack(&'a str, BoundBr<'a>),
    Literal(&'a BrLiteral),
}

/// Fill in the numbers a lock may record.
///
/// Decision 10.2: exact `xsec_pb`, `factors`, and `unc` are stored only when zero transcendentals
/// enter the lock, so its bytes stay identical across platforms:
/// - an overridden sample stores the user's literal as its single term, and no `factors` that
///   could disagree with it;
/// - an off-node sample stores the pinned recipe, the tabulated brackets, and the exact terms.
fn record_numbers(
    locked: &mut LockedSample,
    sample: &SampleSpec,
    anchor: Anchor,
    brs: BrFactors,
    scalars: &Scalars,
    rule: Option<&OverrideSpec>,
) -> Result<()> {
    let is_exact = anchor.is_exact && brs.from_packs.iter().all(|br| br.is_exact);
    let mut br_uncs = BTreeMap::new();
    let mut br_terms = Vec::new();
    let mut br_brackets = Vec::new();
    for br in brs.from_packs {
        br_uncs.insert(br.canonical_key, (br.unc, br.term.power as usize));
        if br.is_exact {
            br_terms.push(br.term);
        } else {
            br_brackets.extend(br.bracket);
        }
    }
    let unc = combine_repeated_brs(locked.process.as_deref(), anchor.unc.as_ref(), br_uncs)?;
    if is_exact {
        locked.unc = unc;
    }

    if let (Some(rule), Some(xsec_pb)) = (rule, locked.xsec_pb) {
        let mut term = LockedTerm::new("override", Some(rule.source.clone()), xsec_pb);
        term.unit = Some(XsecUnit::Pb);
        term.locator = Some(rule.reason.clone());
        locked.terms.push(term);
        return Ok(());
    }

    locked.terms.extend(anchor.term);
    locked.terms.extend(br_terms);
    locked.terms.extend(brs.literals);
    let declared = [
        ("filter_eff", sample.filter_eff),
        ("multiplicity", sample.multiplicity),
        ("k_factor", sample.k_factor),
        ("k_ew", sample.k_ew),
    ];
    let scalar_terms = declared
        .into_iter()
        .filter_map(|(role, value)| Some(LockedTerm::new(role, None, value?)));
    locked.terms.extend(scalar_terms);

    let &Scalars {
        filter_eff,
        multiplicity,
        k_factor,
        k_ew,
    } = scalars;
    if is_exact {
        locked.factors = anchor.xsec.map(|xsec| LockedFactors {
            anchor_pb: xsec.pb(),
            br: brs.product,
            filter_eff,
            multiplicity,
            k_factor,
            k_ew,
        });
        return Ok(());
    }
    locked.exact_node = false;
    locked.xsec_pb = None;
    locked.implied_k = None;
    locked.deferred_recipe = Some(DeferredRecipe {
        br: brs.pinned,
        filter_eff,
        multiplicity,
        k_factor,
        k_ew,
    });
    if anchor.bracket.is_some() || !br_brackets.is_empty() {
        locked.deferred_brackets = Some(DeferredBrackets {
            process: anchor.bracket,
            brs: br_brackets,
        });
    }
    Ok(())
}

fn generator_anchor(
    witness: &GeneratorWitness,
    xsec: Option<CrossSection>,
    refs: &mut BTreeSet<String>,
) -> Anchor {
    refs.insert(witness.source.clone());
    let includes: BTreeSet<IncludeKind> = witness.includes.iter().map(|tag| tag.kind).collect();
    let ew = if includes.contains(&IncludeKind::Ew) {
        EwTreatment::IncludedMultiplicative
    } else {
        EwTreatment::None
    };
    let term = xsec.map(|xsec| {
        let mut term = LockedTerm::new("anchor", Some(witness.source.clone()), xsec.pb());
        term.unit = Some(XsecUnit::Pb);
        term.matching = Some(witness.matching).filter(|&m| m != MatchingScheme::Unknown);
        term
    });
    Anchor {
        process: None,
        order: None,
        xsec,
        unc: None,
        params: BTreeMap::new(),
        includes,
        ew,
        term,
        is_exact: true,
        bracket: None,
    }
}

/// Check that every pack in `packs = [...]` is mounted, collecting the `pack@edition` pins.
fn required_pack_pins(
    manifest: &AnalysisManifest,
    registry: &PackRegistry,
) -> Result<Option<BTreeMap<String, BTreeSet<String>>>> {
    let mut pins: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for required in &manifest.packs {
        let name = required.trim();
        let pinned = name
            .split_once('@')
            .filter(|(id, edition)| !id.is_empty() && !edition.is_empty());
        let is_mounted = match pinned {
            Some((id, edition)) => {
                let editions = pins.entry(id.to_string()).or_default();
                editions.insert(edition.to_string());
                registry.get_pack(id, edition).is_some()
            }
            None => registry.mounted_packs().any(|pack| pack.id == name),
        };
        if !is_mounted {
            let mounted: Vec<String> = registry
                .mounted_packs()
                .map(|pack| format!("{}@{}", pack.id, pack.edition))
                .collect();
            return invalid(format!(
                "manifest declares required pack '{required}', which is not mounted in registry (mounted: [{}])",
                mounted.join(", ")
            ));
        }
    }
    Ok(Some(pins).filter(|pins| !pins.is_empty()))
}

fn find_process_at_other_energy(
    registry: &PackRegistry,
    query: &str,
    pins: Option<&BTreeMap<String, BTreeSet<String>>>,
) -> Option<SqrtSGeV> {
    let found = match parse_pinned_ref(query) {
        Some((pack_id, edition, slug)) => {
            let mut processes = registry.get_pack(pack_id, edition)?.processes.iter();
            processes.find(|process| process.id.slug == slug)
        }
        None => registry
            .mounted_packs()
            .filter(|pack| is_edition_allowed(pins, &pack.id, &pack.edition))
            .flat_map(|pack| &pack.processes)
            .find(|process| {
                process.id.to_string() == query || process.aliases.iter().any(|a| a == query)
            }),
    };
    found.map(|process| process.sqrt_s)
}

/// A process reference with its edition removed.
fn canonical_process_id(reference: &str) -> String {
    match parse_process_edition_ref(reference) {
        Some((pack_id, _, slug)) => format!("{pack_id}:{slug}"),
        None => reference.to_string(),
    }
}

impl LockedTerm {
    /// Record where the pack entry behind this term was transcribed, derived, or imported from.
    fn with_origin(mut self, origin: Option<&EntryOrigin>) -> Self {
        match origin {
            Some(EntryOrigin::Transcribed {
                locator,
                printed,
                printed_unit,
            }) => {
                self.locator = Some(locator.clone());
                self.printed = Some(match printed_unit {
                    Some(unit) => format!("{printed} {unit}"),
                    None => printed.clone(),
                });
            }
            Some(EntryOrigin::Imported { file, location, .. }) => {
                self.locator = Some(format!("{file} ({location})"));
            }
            Some(EntryOrigin::Derived { note, .. }) => self.locator.clone_from(note),
            None => {}
        }
        self
    }
}

/// The tabulated knots around an interpolated 1D value, scaled by the algebraic unit factor only
/// (zero transcendentals). `None` for N-D grids.
fn deferred_bracket(
    derivation: &Derivation,
    reference: &str,
    source_key: &str,
    unit: Option<XsecUnit>,
) -> Option<DeferredBracket1D> {
    let (interpolated, factor) = match derivation {
        Derivation::UnitConversion { factor, inner, .. } => (&**inner, *factor),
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
    } = interpolated
    else {
        return None;
    };
    let (lo_x, locator) = transcribed_knot(lower, axis)?;
    let (hi_x, _) = transcribed_knot(upper, axis)?;
    Some(DeferredBracket1D {
        reference: reference.to_string(),
        axis: axis.clone(),
        scale: *scale,
        method: *method,
        query: *query,
        lo_x,
        lo_val: lower.value() * factor,
        hi_x,
        hi_val: upper.value() * factor,
        unit,
        power: 1,
        locator,
        source_key: Some(source_key.to_string()).filter(|key| !key.is_empty()),
    })
}

/// Coordinate and locator of a knot transcribed from a 1D table.
fn transcribed_knot(node: &Derivation, axis: &str) -> Option<(f64, Option<String>)> {
    match node {
        Derivation::Transcribed {
            coords, locator, ..
        } if coords.len() == 1 => Some((*coords.get(axis)?, locator.clone())),
        _ => None,
    }
}

fn is_likely_unit_slip(ratio: f64) -> bool {
    [1e-9, 1e-6, 1e-3, 1e3, 1e6, 1e9]
        .into_iter()
        .any(|target| (ratio.abs() - target).abs() / target <= 0.25)
}
