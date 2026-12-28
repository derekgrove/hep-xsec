//! Pairing of samples between an old and a new snapshot of the same analysis.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::{Result, XsecError};
use crate::reweight::MatchMode;

/// Dataset identity of a sample recorded in a lock or ledger.
pub(crate) trait DatasetSample {
    fn dataset(&self) -> Option<&str>;
    fn campaign(&self) -> Option<&str>;
}

/// A sample together with the name it has in its snapshot.
type Named<'a, S> = (&'a str, &'a S);

/// Classification of a sample between two snapshots.
pub(crate) enum Pairing<'a, S> {
    Matched {
        old: Named<'a, S>,
        new: Named<'a, S>,
    },
    Removed(Named<'a, S>),
    Added(Named<'a, S>),
}

/// Every key present in either map, in order.
pub(crate) fn key_union<'a, V>(
    old: &'a BTreeMap<String, V>,
    new: &'a BTreeMap<String, V>,
) -> BTreeSet<&'a str> {
    old.keys().chain(new.keys()).map(String::as_str).collect()
}

/// Pair samples across two snapshots according to `match_by`.
pub(crate) fn pair_samples<'a, S: DatasetSample>(
    old: &'a BTreeMap<String, S>,
    new: &'a BTreeMap<String, S>,
    match_by: MatchMode,
    invalid: fn(String) -> XsecError,
) -> Result<Vec<Pairing<'a, S>>> {
    match match_by {
        MatchMode::Name => Ok(pair_by_name(old, new)),
        MatchMode::Dataset => pair_by_dataset(old, new).map_err(invalid),
    }
}

pub(crate) fn pair_by_name<'a, S>(
    old: &'a BTreeMap<String, S>,
    new: &'a BTreeMap<String, S>,
) -> Vec<Pairing<'a, S>> {
    key_union(old, new)
        .into_iter()
        .filter_map(|name| match (old.get(name), new.get(name)) {
            (Some(old), Some(new)) => Some(Pairing::Matched {
                old: (name, old),
                new: (name, new),
            }),
            (Some(old), None) => Some(Pairing::Removed((name, old))),
            (None, new) => new.map(|new| Pairing::Added((name, new))),
        })
        .collect()
}

/// Samples of one snapshot by dataset, then campaign.
type DatasetIndex<'a, S> = BTreeMap<&'a str, BTreeMap<Option<&'a str>, Named<'a, S>>>;

/// Indexes samples by `(dataset, campaign)`, requiring every sample to specify a non-empty dataset
/// and rejecting duplicate `(dataset, campaign)` keys.
fn index_by_dataset<'a, S: DatasetSample>(
    samples: &'a BTreeMap<String, S>,
    side: &str,
) -> std::result::Result<DatasetIndex<'a, S>, String> {
    let mut index = DatasetIndex::new();
    for (name, sample) in samples {
        let dataset = sample
            .dataset()
            .filter(|dataset| !dataset.trim().is_empty())
            .ok_or_else(|| {
                format!("match_by=dataset requires a non-empty 'dataset' on every sample (missing on {side} sample '{name}')")
            })?;
        let campaign = sample.campaign();
        let campaigns = index.entry(dataset).or_default();
        if let Some((previous, _)) = campaigns.insert(campaign, (name, sample)) {
            return Err(format!(
                "duplicate (dataset='{dataset}', campaign={campaign:?}) in {side} snapshot on samples '{previous}' and '{name}'"
            ));
        }
    }
    Ok(index)
}

/// Pair samples with equal `(dataset, campaign)`. When one side does not name a campaign, fall
/// back to `dataset` alone, but only where that dataset is unique in both snapshots.
fn pair_by_dataset<'a, S: DatasetSample>(
    old: &'a BTreeMap<String, S>,
    new: &'a BTreeMap<String, S>,
) -> std::result::Result<Vec<Pairing<'a, S>>, String> {
    let old_index = index_by_dataset(old, "old")?;
    let new_index = index_by_dataset(new, "new")?;

    let mut pairings = Vec::with_capacity(new.len());
    let mut paired_old = BTreeSet::new();
    for (dataset, campaigns) in &new_index {
        let old_campaigns = old_index.get(dataset);
        for (campaign, &new) in campaigns {
            let same_campaign = old_campaigns.and_then(|old| old.get(campaign));
            let only_candidate = || {
                let (old_campaign, candidate) = old_campaigns?.first_key_value()?;
                let unique = campaigns.len() == 1 && old_campaigns?.len() == 1;
                (unique && (campaign.is_none() || old_campaign.is_none())).then_some(candidate)
            };
            pairings.push(match same_campaign.or_else(only_candidate) {
                Some(&old) => {
                    paired_old.insert(old.0);
                    Pairing::Matched { old, new }
                }
                None => Pairing::Added(new),
            });
        }
    }
    pairings.extend(
        old.iter()
            .map(|(name, sample)| (name.as_str(), sample))
            .filter(|(name, _)| !paired_old.contains(name))
            .map(Pairing::Removed),
    );

    // Order by displayed name; one name can be both a rename target and a removed sample.
    pairings.sort_by_key(|pairing| match *pairing {
        Pairing::Matched { new: (name, _), .. } => (name, 0),
        Pairing::Added((name, _)) => (name, 1),
        Pairing::Removed((name, _)) => (name, 2),
    });
    Ok(pairings)
}
