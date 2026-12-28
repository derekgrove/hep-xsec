//! The view of locked and ledger samples that the plotting and fitting exporters share.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use crate::error::{Result, XsecError};
use crate::ledger::{LedgerSample, NormLedger};
use crate::lock::{LockFile, LockedPackRef, LockedSample, PackRegistry, SampleNumbers};
use crate::unc::TheoryUnc;
use crate::util::unused_name;

pub(super) struct ExportSample<'a> {
    pub(super) name: &'a str,
    pub(super) process: Option<&'a str>,
    /// Era label, falling back to `campaign` if absent.
    pub(super) era: Option<&'a str>,
    /// Cross section in pb, luminosity weight, or expected yield, depending on the exporter.
    pub(super) value: f64,
    pub(super) signed: bool,
    pub(super) unc: Option<Cow<'a, TheoryUnc>>,
    pub(super) refs: &'a [String],
}

/// Every sample of a verified lock, evaluating deferred off-node samples through `registry`.
pub(super) fn lock_samples<'a>(
    lock: &'a LockFile,
    registry: Option<&PackRegistry>,
    exporter: &str,
) -> Result<Vec<ExportSample<'a>>> {
    verify_lock(lock, registry)?;
    let samples = lock.payload.samples.iter();
    samples
        .map(|(name, sample)| {
            let numbers = require_numbers(name, sample, registry, exporter)?;
            Ok(ExportSample {
                name,
                process: sample.process.as_deref(),
                era: sample.campaign.as_deref(),
                value: numbers.xsec_pb,
                signed: sample.signed,
                unc: numbers.unc,
                refs: &sample.refs,
            })
        })
        .collect()
}

/// Every sample of a verified ledger, with the value that `value` picks.
pub(super) fn ledger_samples(
    ledger: &NormLedger,
    value: impl Fn(&LedgerSample) -> f64,
) -> Result<Vec<ExportSample<'_>>> {
    ledger.verify_hash()?;
    let filled =
        |label: &Option<String>| label.as_ref().is_some_and(|text| !text.trim().is_empty());
    let samples = ledger.payload.samples.iter();
    Ok(samples
        .map(|(name, sample)| ExportSample {
            name,
            process: sample.process.as_deref(),
            era: [&sample.era, &sample.campaign]
                .into_iter()
                .find(|label| filled(label))
                .and_then(|label| label.as_deref()),
            value: value(sample),
            signed: sample.signed || sample.lumi_weight.is_signed(),
            unc: sample.unc.as_ref().map(Cow::Borrowed),
            refs: &sample.refs,
        })
        .collect())
}

pub(super) fn verify_lock(lock: &LockFile, registry: Option<&PackRegistry>) -> Result<()> {
    lock.verify_hash()?;
    registry.map_or(Ok(()), |registry| lock.verify_lock_packs(registry))
}

/// Resolves a locked sample's cross section and uncertainties, or returns an `ExportError` if
/// deferred without a registry.
pub(super) fn require_numbers<'a>(
    name: &str,
    sample: &'a LockedSample,
    registry: Option<&PackRegistry>,
    exporter: &str,
) -> Result<SampleNumbers<'a>> {
    sample.numbers(registry)?.ok_or_else(|| {
        let needs_registry = format!("; a PackRegistry is required to evaluate deferred off-node samples for {exporter} export");
        XsecError::ExportError(unresolved_reason(name, sample, registry, &needs_registry))
    })
}

/// Formats an error explaining why [`LockedSample::numbers`] returned `None`; `needs_registry`
/// provides the exporter-specific suffix when `registry` is absent.
pub(super) fn unresolved_reason(
    name: &str,
    sample: &LockedSample,
    registry: Option<&PackRegistry>,
    needs_registry: &str,
) -> String {
    if sample.overridden {
        format!("overridden sample '{name}' is missing xsec_pb")
    } else if registry.is_none() {
        format!("sample '{name}' is deferred off-node{needs_registry}")
    } else {
        format!("deferred sample '{name}' could not be resolved against the provided PackRegistry")
    }
}

/// `pack@edition=sha256` for every pinned pack.
pub(super) fn packs_provenance(packs: &BTreeMap<String, LockedPackRef>) -> String {
    if packs.is_empty() {
        return "none".to_string();
    }
    let pins: Vec<String> = packs
        .iter()
        .map(|(id, pin)| format!("{id}={}", pin.sha256))
        .collect();
    pins.join(", ")
}

/// Assigns one nuisance name to each key, adding `_2`, `_3`, ... when two keys want the same name.
#[derive(Default)]
pub(super) struct NuisanceNames {
    by_key: BTreeMap<String, String>,
    used: BTreeSet<String>,
}

impl NuisanceNames {
    /// Returns the name already assigned to `key`, or allocates a unique name (appending `_2`, `_3`,
    /// ... on collision). When `key` is `None`, always allocates a fresh unique name.
    pub(super) fn assign(&mut self, key: Option<&str>, base: &str) -> String {
        if let Some(name) = key.and_then(|key| self.by_key.get(key)) {
            return name.clone();
        }
        let name = unused_name(base, |name| self.used.contains(name));
        self.used.insert(name.clone());
        if let Some(key) = key {
            self.by_key.insert(key.to_string(), name.clone());
        }
        name
    }
}
