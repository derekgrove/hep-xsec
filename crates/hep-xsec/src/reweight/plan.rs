//! Decides, sample by sample, whether two snapshots can be reweighted and by how much.

use std::collections::{BTreeMap, BTreeSet};

use super::{
    blocked_samples, ReskimReason, ReweightEntry, ReweightKind, ReweightOptions, ReweightPayload,
    ReweightPlan, ReweightStatus, REWEIGHT_SCHEMA,
};
use crate::error::{Result, XsecError};
use crate::ledger::{LedgerSample, NormLedger};
use crate::lock::{
    parse_process_edition_ref, split_non_empty, LockFile, LockedSample, PackRegistry,
};
use crate::pairing::{pair_samples, DatasetSample, Pairing};
use crate::provenance::{Derivation, ProductFactor};
use crate::units::SignedNormPolicy;
use crate::util::{agrees_within, short_hash};

/// Ratios this close to one count as unchanged.
const UNCHANGED_TOL: f64 = 1e-15;

/// Plan safe cross-section reweighting `r_s = sigma_new / sigma_old` between two [`LockFile`] snapshots.
pub fn plan_reweight(
    old_lock: &LockFile,
    new_lock: &LockFile,
    registry: Option<&PackRegistry>,
) -> Result<ReweightPlan> {
    plan_reweight_with_options(
        old_lock,
        new_lock,
        registry,
        registry,
        &ReweightOptions::default(),
    )
}

/// Plan safe cross-section reweighting with explicit safety overrides and optional separate
/// old/new [`PackRegistry`] instances.
pub fn plan_reweight_with_options(
    old_lock: &LockFile,
    new_lock: &LockFile,
    old_registry: Option<&PackRegistry>,
    new_registry: Option<&PackRegistry>,
    opts: &ReweightOptions,
) -> Result<ReweightPlan> {
    old_lock.verify_hash()?;
    new_lock.verify_hash()?;
    for (lock, registry) in [(old_lock, old_registry), (new_lock, new_registry)] {
        if let Some(registry) = registry {
            lock.verify_lock_packs(registry)?;
        }
    }
    build_plan(
        &LockSnapshots {
            old_lock,
            new_lock,
            old_registry,
            new_registry,
        },
        opts,
    )
}

/// Plan safe event-weight reweighting `r_s = w_new / w_old` between two [`NormLedger`] snapshots.
pub fn plan_ledger_reweight(
    old_ledger: &NormLedger,
    new_ledger: &NormLedger,
) -> Result<ReweightPlan> {
    plan_ledger_reweight_with_options(old_ledger, new_ledger, &ReweightOptions::default())
}

/// Plan safe event-weight reweighting between two [`NormLedger`] snapshots with explicit safety
/// overrides and acknowledgements.
pub fn plan_ledger_reweight_with_options(
    old_ledger: &NormLedger,
    new_ledger: &NormLedger,
    opts: &ReweightOptions,
) -> Result<ReweightPlan> {
    old_ledger.verify_hash()?;
    new_ledger.verify_hash()?;
    build_plan(
        &LedgerSnapshots {
            old_ledger,
            new_ledger,
        },
        opts,
    )
}

/// One snapshot's samples and digest.
type Snapshot<'a, S> = (&'a BTreeMap<String, S>, &'a str);

/// Two verified snapshots of the same kind, and how to compare their samples.
trait SnapshotPair {
    type Sample: DatasetSample;
    const KIND: ReweightKind;

    fn old_snapshot(&self) -> Snapshot<'_, Self::Sample>;
    fn new_snapshot(&self) -> Snapshot<'_, Self::Sample>;
    fn invalid(reason: String) -> XsecError;

    fn name(sample: &Self::Sample) -> &str;
    fn refs(sample: &Self::Sample) -> &[String];
    /// The value reported for a sample that only one snapshot has.
    fn recorded_value(sample: &Self::Sample) -> Option<f64>;

    /// Record everything that blocks or qualifies the transition; returns the old and new values.
    fn review(
        &self,
        old: &Self::Sample,
        new: &Self::Sample,
        review: &mut PairReview<'_>,
    ) -> Result<(Option<f64>, Option<f64>)>;

    /// Derivations of the old and new values themselves.
    fn value_derivations(
        &self,
        old: (&Self::Sample, f64),
        new: (&Self::Sample, f64),
    ) -> (Derivation, Derivation);
}

fn build_plan<P: SnapshotPair>(pair: &P, opts: &ReweightOptions) -> Result<ReweightPlan> {
    let (old_samples, old_sha256) = pair.old_snapshot();
    let (new_samples, new_sha256) = pair.new_snapshot();
    let mut entries: BTreeMap<String, ReweightEntry> = BTreeMap::new();
    let mut acknowledged = BTreeSet::new();
    for pairing in pair_samples(old_samples, new_samples, opts.match_by, P::invalid)? {
        let entry = match pairing {
            Pairing::Removed((name, sample)) => {
                let is_taken =
                    |key: &str| entries.contains_key(key) || new_samples.contains_key(key);
                let key = removed_entry_name(name, sample.dataset(), is_taken);
                ReweightEntry {
                    old_name: (key != name).then(|| name.to_string()),
                    old_value: P::recorded_value(sample),
                    old_refs: P::refs(sample).to_vec(),
                    ..ReweightEntry::blocked(key, vec![ReskimReason::SampleRemoved])
                }
            }
            Pairing::Added((name, sample)) => ReweightEntry {
                new_value: P::recorded_value(sample),
                new_refs: P::refs(sample).to_vec(),
                ..ReweightEntry::blocked(name, vec![ReskimReason::SampleAdded])
            },
            Pairing::Matched {
                old: (old_name, old),
                new: (name, new),
            } => {
                let same_dataset = old.dataset().is_some() && old.dataset() == new.dataset();
                let mut review = PairReview::new(opts, old_name, name, same_dataset);
                let (old_value, new_value) = pair.review(old, new, &mut review)?;
                let derivation = |old_value, new_value, ratio| {
                    let (old_label, new_label) = (P::name(old), P::name(new));
                    let (old_node, new_node) =
                        pair.value_derivations((old, old_value), (new, new_value));
                    let rebuilt = ratio_of_nodes(
                        P::KIND,
                        (old_label, old_node),
                        (new_label, new_node),
                        ratio,
                    );
                    if rebuilt.recompute_value().is_ok() {
                        return rebuilt;
                    }
                    ratio_of_literals(
                        P::KIND,
                        (old_label, old_value, old_sha256),
                        (new_label, new_value, new_sha256),
                        ratio,
                    )
                };
                ReweightEntry {
                    old_refs: P::refs(old).to_vec(),
                    new_refs: P::refs(new).to_vec(),
                    ..review.into_entry(old_value, new_value, &mut acknowledged, derivation)
                }
            }
        };
        entries.insert(entry.name.clone(), entry);
    }

    let blocked_samples = blocked_samples(&entries);
    ReweightPlan::from_payload(ReweightPayload {
        schema: REWEIGHT_SCHEMA.to_string(),
        kind: P::KIND,
        old_sha256: old_sha256.to_string(),
        new_sha256: new_sha256.to_string(),
        entries,
        any_must_reskim: !blocked_samples.is_empty(),
        blocked_samples,
        acknowledged: acknowledged.into_iter().collect(),
    })
}

/// Entry name for a removed sample; its own name may since have been given to another sample.
fn removed_entry_name(
    name: &str,
    dataset: Option<&str>,
    is_taken: impl Fn(&str) -> bool,
) -> String {
    if !is_taken(name) {
        return name.to_string();
    }
    let base = format!("{name} (removed:{})", dataset.unwrap_or("unknown"));
    let mut candidate = base.clone();
    let mut suffix = 2;
    while is_taken(&candidate) {
        candidate = format!("{base}#{suffix}");
        suffix += 1;
    }
    candidate
}

/// Safety review of one sample present in both snapshots.
struct PairReview<'a> {
    opts: &'a ReweightOptions,
    old_name: &'a str,
    name: &'a str,
    /// Both snapshots name the same dataset, so the events are known to be the same.
    same_dataset: bool,
    reasons: Vec<ReskimReason>,
    notes: Vec<String>,
    /// Overrides that were needed, as recorded on the entry and on the whole plan.
    entry_flags: BTreeSet<String>,
    plan_flags: Vec<String>,
}

impl<'a> PairReview<'a> {
    fn new(
        opts: &'a ReweightOptions,
        old_name: &'a str,
        name: &'a str,
        same_dataset: bool,
    ) -> Self {
        Self {
            opts,
            old_name,
            name,
            same_dataset,
            reasons: Vec::new(),
            notes: Vec::new(),
            entry_flags: BTreeSet::new(),
            plan_flags: Vec::new(),
        }
    }

    fn block_if_changed<T: PartialEq + Clone>(
        &mut self,
        old: &T,
        new: &T,
        reason: impl FnOnce(T, T) -> ReskimReason,
    ) {
        if old != new {
            self.reasons.push(reason(old.clone(), new.clone()));
        }
    }

    fn block_support(&mut self, reason: impl Into<String>) {
        self.reasons.push(ReskimReason::SupportChanged {
            reason: reason.into(),
        });
    }

    fn acknowledge(&mut self, flag: &str) {
        self.entry_flags.insert(flag.to_string());
        self.plan_flags.push(flag.to_string());
    }

    /// A change of anchor blocks unless the events are the same and the user opted this sample in.
    fn acknowledge_anchor_or_block(&mut self, change: String) {
        let allowed = &self.opts.allow_anchor_change;
        let opted_in = allowed.contains(self.name) || allowed.contains(self.old_name);
        if self.same_dataset && opted_in {
            self.entry_flags
                .insert(format!("allow_anchor_change:{change}"));
            self.plan_flags
                .push(format!("allow_anchor_change:{}", self.name));
        } else {
            self.block_support(change);
        }
    }

    fn check_process(&mut self, old: Option<&str>, new: Option<&str>) {
        let change = format!("({} -> {})", old.unwrap_or("none"), new.unwrap_or("none"));
        match (old, new) {
            (None, None) => {}
            (Some(old), Some(new)) => {
                if !is_same_process(old, new) {
                    self.acknowledge_anchor_or_block(format!("process anchor changed {change}"));
                }
            }
            _ if self.same_dataset => {
                self.notes.push(format!("re-anchored process {change}"));
            }
            _ => self.block_support(format!("process anchor changed {change}")),
        }
    }

    fn check_exact_node(&mut self, old: bool, new: bool) {
        if old != new {
            let change = format!("exact_node support changed ({old} -> {new})");
            if self.same_dataset {
                self.notes.push(change);
            } else {
                self.block_support(change);
            }
        }
    }

    /// `gained_or_lost_process`: exactly one side is anchored to a pack process, so parameters
    /// may appear or disappear along with it.
    fn check_params(
        &mut self,
        old: &BTreeMap<String, f64>,
        new: &BTreeMap<String, f64>,
        gained_or_lost_process: bool,
    ) {
        if old == new {
            return;
        }
        let only_one_side_has_params = old.is_empty() || new.is_empty();
        if self.same_dataset && gained_or_lost_process && only_one_side_has_params {
            self.notes
                .push(format!("re-anchored grid parameters ({old:?} -> {new:?})"));
        } else {
            self.acknowledge_anchor_or_block(format!(
                "grid parameters changed ({old:?} -> {new:?})"
            ));
        }
    }

    /// Whether `new / old` is a usable scale; blocks the transition when it is not.
    fn check_signs(&mut self, old: f64, new: f64, both_unsigned: bool) -> bool {
        let usable = old.is_finite()
            && new.is_finite()
            && if both_unsigned {
                old > 0.0 && new > 0.0
            } else {
                old != 0.0 && new != 0.0 && (old > 0.0) == (new > 0.0)
            };
        if !usable {
            self.block_signs(old, new);
        }
        usable
    }

    fn block_signs(&mut self, old_value: f64, new_value: f64) {
        self.reasons.push(ReskimReason::SignFlipOrNonPositive {
            old_value,
            new_value,
        });
    }

    /// Without a dataset on either side, only the sample name says the events are the same.
    fn check_identity_known(&mut self, old: f64, new: f64) {
        let ratio = new / old;
        if ratio.is_finite() && (ratio - 1.0).abs() > UNCHANGED_TOL {
            if self.opts.trust_sample_names {
                self.acknowledge("trust_sample_names");
            } else {
                self.reasons.push(ReskimReason::IdentityUnverifiable {
                    reason: "sample has no dataset identifier; pass --trust-sample-names to reweight by sample name alone".to_string(),
                });
            }
        }
    }

    /// The verdict: a scale factor for a pair that passed every check, a blocked entry otherwise.
    fn into_entry(
        mut self,
        old_value: Option<f64>,
        new_value: Option<f64>,
        plan_flags: &mut BTreeSet<String>,
        derivation: impl FnOnce(f64, f64, f64) -> Derivation,
    ) -> ReweightEntry {
        let old_name = (self.old_name != self.name).then(|| self.old_name.to_string());
        let rename_note = old_name.as_ref().map(|old_name| {
            let name = self.name;
            format!("matched by dataset across alias rename ('{old_name}' -> '{name}')")
        });
        if let (Some(old), Some(new), true) = (old_value, new_value, self.reasons.is_empty()) {
            let ratio = new / old;
            if ratio.is_finite() && ratio > 0.0 {
                plan_flags.extend(self.plan_flags);
                let is_unchanged = (ratio - 1.0).abs() <= UNCHANGED_TOL;
                return ReweightEntry {
                    old_name,
                    status: if is_unchanged {
                        ReweightStatus::Unchanged
                    } else {
                        ReweightStatus::Safe
                    },
                    must_reskim: false,
                    old_value,
                    new_value,
                    scale_factor: Some(ratio),
                    notes: rename_note.into_iter().chain(self.notes).collect(),
                    acknowledged: self.entry_flags.into_iter().collect(),
                    derivation: Some(derivation(old, new, ratio)),
                    ..ReweightEntry::blocked(self.name, Vec::new())
                };
            }
            self.block_signs(old, new);
        }
        ReweightEntry {
            old_name,
            old_value,
            new_value,
            notes: rename_note.into_iter().collect(),
            ..ReweightEntry::blocked(self.name, self.reasons)
        }
    }
}

/// Whether two references name the same process, whatever pack edition they pin.
fn is_same_process(old: &str, new: &str) -> bool {
    fn identity(reference: &str) -> Option<(&str, &str)> {
        match parse_process_edition_ref(reference) {
            Some((pack, _edition, slug)) => Some((pack, slug)),
            None => split_non_empty(reference, ':'),
        }
    }
    match (identity(old), identity(new)) {
        (Some(old), Some(new)) => old == new,
        _ => old == new,
    }
}

struct LockSnapshots<'a> {
    old_lock: &'a LockFile,
    new_lock: &'a LockFile,
    old_registry: Option<&'a PackRegistry>,
    new_registry: Option<&'a PackRegistry>,
}

impl DatasetSample for LockedSample {
    fn dataset(&self) -> Option<&str> {
        self.dataset.as_deref()
    }

    fn campaign(&self) -> Option<&str> {
        self.campaign.as_deref()
    }
}

impl SnapshotPair for LockSnapshots<'_> {
    type Sample = LockedSample;
    const KIND: ReweightKind = ReweightKind::LockXsec;

    fn old_snapshot(&self) -> Snapshot<'_, LockedSample> {
        (&self.old_lock.payload.samples, &self.old_lock.lock_sha256)
    }

    fn new_snapshot(&self) -> Snapshot<'_, LockedSample> {
        (&self.new_lock.payload.samples, &self.new_lock.lock_sha256)
    }

    fn invalid(reason: String) -> XsecError {
        XsecError::InvalidLock(reason)
    }

    fn name(sample: &LockedSample) -> &str {
        &sample.name
    }

    fn refs(sample: &LockedSample) -> &[String] {
        &sample.refs
    }

    fn recorded_value(sample: &LockedSample) -> Option<f64> {
        sample.xsec_pb
    }

    fn review(
        &self,
        old: &LockedSample,
        new: &LockedSample,
        review: &mut PairReview<'_>,
    ) -> Result<(Option<f64>, Option<f64>)> {
        review.block_if_changed(&old.sqrt_s_gev, &new.sqrt_s_gev, energy_changed);
        review.block_if_changed(&old.dataset, &new.dataset, dataset_changed);
        review.block_if_changed(&old.campaign, &new.campaign, campaign_changed);
        review.block_if_changed(&old.signed, &new.signed, sign_policy_changed);
        review.check_process(old.process.as_deref(), new.process.as_deref());
        review.check_exact_node(old.exact_node, new.exact_node);
        let gained_or_lost_process = old.process.is_none() != new.process.is_none();
        review.check_params(&old.params, &new.params, gained_or_lost_process);

        let values = (
            resolved_xsec_pb(old, self.old_registry)?,
            resolved_xsec_pb(new, self.new_registry)?,
        );
        if let (Some(old_pb), Some(new_pb)) = values {
            let usable = review.check_signs(old_pb, new_pb, !old.signed && !new.signed);
            if usable && old.dataset.is_none() && new.dataset.is_none() {
                review.check_identity_known(old_pb, new_pb);
            }
        } else {
            review.block_support(
                "deferred off-node sample requires a PackRegistry to resolve cross section",
            );
        }
        Ok(values)
    }

    fn value_derivations(
        &self,
        (old, old_pb): (&LockedSample, f64),
        (new, new_pb): (&LockedSample, f64),
    ) -> (Derivation, Derivation) {
        let derivation = |side, sample: &LockedSample, pb, lock: &LockFile, registry| {
            sample
                .explain(lock, registry)
                .map(|report| report.derivation)
                .unwrap_or_else(|_| {
                    Derivation::literal(
                        format!("sigma_{side}({})", sample.name),
                        Some("pb"),
                        pb,
                        Some(format!("{side} lockfile {}", short_hash(&lock.lock_sha256))),
                    )
                })
        };
        (
            derivation("old", old, old_pb, self.old_lock, self.old_registry),
            derivation("new", new, new_pb, self.new_lock, self.new_registry),
        )
    }
}

/// The locked cross section, or the one an off-node sample interpolates to in `registry`.
fn resolved_xsec_pb(sample: &LockedSample, registry: Option<&PackRegistry>) -> Result<Option<f64>> {
    match (sample.xsec_pb, registry) {
        (None, Some(registry)) if !sample.overridden => {
            let resolved = crate::export::json::resolve_off_node_sample(sample, registry)?;
            Ok(resolved.map(|resolved| resolved.xsec_pb))
        }
        (recorded, _) => Ok(recorded),
    }
}

struct LedgerSnapshots<'a> {
    old_ledger: &'a NormLedger,
    new_ledger: &'a NormLedger,
}

impl DatasetSample for LedgerSample {
    fn dataset(&self) -> Option<&str> {
        self.dataset.as_deref()
    }

    fn campaign(&self) -> Option<&str> {
        self.campaign.as_deref()
    }
}

impl SnapshotPair for LedgerSnapshots<'_> {
    type Sample = LedgerSample;
    const KIND: ReweightKind = ReweightKind::LedgerWeight;

    fn old_snapshot(&self) -> Snapshot<'_, LedgerSample> {
        (
            &self.old_ledger.payload.samples,
            &self.old_ledger.ledger_sha256,
        )
    }

    fn new_snapshot(&self) -> Snapshot<'_, LedgerSample> {
        (
            &self.new_ledger.payload.samples,
            &self.new_ledger.ledger_sha256,
        )
    }

    fn invalid(reason: String) -> XsecError {
        XsecError::InvalidLedger(reason)
    }

    fn name(sample: &LedgerSample) -> &str {
        &sample.name
    }

    fn refs(sample: &LedgerSample) -> &[String] {
        &sample.refs
    }

    fn recorded_value(sample: &LedgerSample) -> Option<f64> {
        Some(sample.lumi_weight.weight())
    }

    fn review(
        &self,
        old: &LedgerSample,
        new: &LedgerSample,
        review: &mut PairReview<'_>,
    ) -> Result<(Option<f64>, Option<f64>)> {
        review.block_if_changed(&old.sqrt_s_gev, &new.sqrt_s_gev, energy_changed);
        review.block_if_changed(&old.dataset, &new.dataset, dataset_changed);
        review.block_if_changed(&old.era, &new.era, |old, new| ReskimReason::EraChanged {
            old,
            new,
        });
        review.block_if_changed(&old.campaign, &new.campaign, campaign_changed);
        review.check_process(old.process.as_deref(), new.process.as_deref());
        let gained_or_lost_process = old.process.is_none() != new.process.is_none();
        review.check_params(&old.params, &new.params, gained_or_lost_process);
        review.block_if_changed(&old.signed, &new.signed, sign_policy_changed);
        if old.signed && new.signed && old.signed_norm_policy != new.signed_norm_policy {
            review.block_support(format!(
                "signed_norm_policy changed ({:?} -> {:?})",
                old.signed_norm_policy, new.signed_norm_policy
            ));
        }
        review_generated_events(old, new, review);

        let (old_weight, new_weight) = (old.lumi_weight.weight(), new.lumi_weight.weight());
        let both_unsigned = !old.signed && !new.signed;
        let usable = review.check_signs(old_weight, new_weight, both_unsigned);
        review.check_signs(old.xsec_pb, new.xsec_pb, both_unsigned);
        review.check_signs(old.sum_gen_weights, new.sum_gen_weights, both_unsigned);
        if usable && old.dataset.is_none() && new.dataset.is_none() {
            review.check_identity_known(old_weight, new_weight);
        }
        Ok((Some(old_weight), Some(new_weight)))
    }

    fn value_derivations(
        &self,
        (old, _): (&LedgerSample, f64),
        (new, _): (&LedgerSample, f64),
    ) -> (Derivation, Derivation) {
        (
            weight_derivation("old", old, &self.old_ledger.ledger_sha256),
            weight_derivation("new", new, &self.new_ledger.ledger_sha256),
        )
    }
}

/// The generated events must be the same ones. Different input digests always block; with equal
/// digests a changed `sum_gen_weights` is a bookkeeping fix rather than a different sample.
fn review_generated_events(old: &LedgerSample, new: &LedgerSample, review: &mut PairReview<'_>) {
    let mut same_input = false;
    if let (Some(old), Some(new)) = (&old.input_digest, &new.input_digest) {
        same_input = old == new;
        review.block_if_changed(old, new, |old, new| ReskimReason::InputDigestChanged {
            old,
            new,
        });
    }
    if old.n_events_raw != new.n_events_raw {
        review.reasons.push(ReskimReason::McEventsChanged {
            old_n_events_raw: old.n_events_raw,
            new_n_events_raw: new.n_events_raw,
        });
    } else if !agrees_within(old.sum_gen_weights, new.sum_gen_weights, 1e-12) {
        if same_input {
            review
                .notes
                .push("sum_gen_weights updated with matching input_digest".to_string());
        } else if review.opts.allow_sumw_change {
            review.acknowledge("allow_sumw_change");
        } else {
            review.reasons.push(ReskimReason::SumGenWeightsChanged {
                old_sum_gen_weights: old.sum_gen_weights,
                new_sum_gen_weights: new.sum_gen_weights,
            });
        }
    }
}

/// `sigma * L / sumW` of one ledger sample.
fn weight_derivation(side: &str, sample: &LedgerSample, ledger_sha256: &str) -> Derivation {
    let name = &sample.name;
    let weight = sample.lumi_weight.weight();
    let ledger_note = format!("{side} ledger {}", short_hash(ledger_sha256));
    let mut factors = vec![ProductFactor::literal(
        "xsec",
        format!("sigma_{side}({name})"),
        1,
        Some("pb"),
        sample.xsec_pb,
        ledger_note.clone(),
    )];
    if sample.signed
        && sample.signed_norm_policy == Some(SignedNormPolicy::AbsoluteMagnitude)
        && sample.xsec_pb < 0.0
    {
        factors.push(ProductFactor::literal(
            "sign_policy",
            format!("sgn_abs_{side}"),
            1,
            None,
            -1.0,
            "SignedNormPolicy::AbsoluteMagnitude sign factor",
        ));
    }
    factors.push(ProductFactor::literal(
        "lumi",
        format!("L_{side}"),
        1,
        Some("pb^-1"),
        sample.lumi_inv_pb,
        format!("{side} ledger integrated luminosity"),
    ));
    factors.push(ProductFactor::literal(
        "sum_gen_weights",
        format!("sumW_{side}"),
        -1,
        None,
        sample.sum_gen_weights,
        format!(
            "{side} sum of generator weights (N_raw={})",
            sample.n_events_raw
        ),
    ));
    let product = Derivation::Product {
        factors,
        unit: None,
        value: weight,
    };
    if product.recompute_value().is_ok() {
        product
    } else {
        Derivation::literal(format!("w_{side}({name})"), None, weight, Some(ledger_note))
    }
}

fn energy_changed(old_sqrt_s_gev: u32, new_sqrt_s_gev: u32) -> ReskimReason {
    ReskimReason::EnergyChanged {
        old_sqrt_s_gev,
        new_sqrt_s_gev,
    }
}

fn dataset_changed(old: Option<String>, new: Option<String>) -> ReskimReason {
    ReskimReason::DatasetChanged { old, new }
}

fn campaign_changed(old: Option<String>, new: Option<String>) -> ReskimReason {
    ReskimReason::CampaignChanged { old, new }
}

fn sign_policy_changed(old_signed: bool, new_signed: bool) -> ReskimReason {
    ReskimReason::SignPolicyChanged {
        old_signed,
        new_signed,
    }
}

const fn symbol(kind: ReweightKind) -> &'static str {
    match kind {
        ReweightKind::LockXsec => "sigma",
        ReweightKind::LedgerWeight => "w",
    }
}

/// `new / old` with the derivation of each side kept in full.
pub(super) fn ratio_of_nodes(
    kind: ReweightKind,
    (old_name, old_node): (&str, Derivation),
    (new_name, new_node): (&str, Derivation),
    ratio: f64,
) -> Derivation {
    let symbol = symbol(kind);
    let (old_role, new_role) = match kind {
        ReweightKind::LockXsec => ("old_xsec", "new_xsec"),
        ReweightKind::LedgerWeight => ("old_weight", "new_weight"),
    };
    Derivation::Product {
        factors: vec![
            ProductFactor::new(new_role, format!("{symbol}_new({new_name})"), 1, new_node),
            ProductFactor::new(old_role, format!("{symbol}_old({old_name})"), -1, old_node),
        ],
        unit: None,
        value: ratio,
    }
}

/// `new / old` from `(sample name, value, snapshot digest)` alone.
pub(super) fn ratio_of_literals(
    kind: ReweightKind,
    old: (&str, f64, &str),
    new: (&str, f64, &str),
    ratio: f64,
) -> Derivation {
    let symbol = symbol(kind);
    let unit = (kind == ReweightKind::LockXsec).then_some("pb");
    let factor = |role, side, power, (name, value, sha256): (&str, f64, &str)| {
        ProductFactor::literal(
            role,
            format!("{symbol}_{side}({name})"),
            power,
            unit,
            value,
            format!("{side} snapshot {}", short_hash(sha256)),
        )
    };
    Derivation::Product {
        factors: vec![
            factor("new_value", "new", 1, new),
            factor("old_value", "old", -1, old),
        ],
        unit: None,
        value: ratio,
    }
}
