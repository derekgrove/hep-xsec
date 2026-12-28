use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use crate::error::{Result, XsecError};
use crate::lock::{split_non_empty, LockFile, LockedPackRef, LockedSample};
use crate::pairing::{key_union, pair_by_name, pair_samples, Pairing};
use crate::reweight::{optional_number, MatchMode};
use crate::util::short_hash;

/// Output format for [`LockDiff::format`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffFormat {
    Text,
    Markdown,
    Json,
}

/// Difference in a mounted pack's edition between two lockfiles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackEditionChange {
    pub pack: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_edition: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_edition: Option<String>,
}

/// Difference in a pinned pack's content SHA-256 or license for the same `pack@edition` key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackDigestChange {
    pub pack: String,
    pub old_sha256: String,
    pub new_sha256: String,
    pub old_license: String,
    pub new_license: String,
}

/// Kind of per-sample change between two lockfiles.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SampleDiffKind {
    Added,
    Removed,
    Changed,
}

/// Detailed change record for one sample between two lockfiles.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SampleDiff {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_name: Option<String>,
    pub kind: SampleDiffKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_xsec_pb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_xsec_pb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ratio_new_over_old: Option<f64>,
    #[serde(default)]
    pub unc_changed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_unc_down_rel: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_unc_up_rel: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_unc_down_rel: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_unc_up_rel: Option<f64>,
    pub old_refs: Vec<String>,
    pub new_refs: Vec<String>,
    pub override_changed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_override_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_override_reason: Option<String>,
    pub must_reskim: bool,
}

/// Complete structural diff between two `xsec-lock/0` files.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LockDiff {
    pub old_lock_sha256: String,
    pub new_lock_sha256: String,
    pub pack_changes: Vec<PackEditionChange>,
    #[serde(default)]
    pub pack_digest_changes: Vec<PackDigestChange>,
    #[serde(default)]
    pub pack_digest_changed: bool,
    #[serde(default)]
    pub suppressed_lints_changed: bool,
    #[serde(default)]
    pub sources_changed: bool,
    #[serde(default)]
    pub changed_source_keys: Vec<String>,
    pub samples: Vec<SampleDiff>,
    pub any_must_reskim: bool,
}

/// Compute a deterministic, audit-grade diff between two [`LockFile`] snapshots, pairing samples
/// according to `match_by` (`MatchMode::Name` or `MatchMode::Dataset`).
pub fn diff_locks_with_options(
    old: &LockFile,
    new: &LockFile,
    match_by: MatchMode,
) -> Result<LockDiff> {
    let pairings = pair_samples(
        &old.payload.samples,
        &new.payload.samples,
        match_by,
        XsecError::InvalidLock,
    )?;
    Ok(diff_paired(old, new, pairings))
}

/// Compute a deterministic, audit-grade diff between two [`LockFile`] snapshots.
pub fn diff_locks(old: &LockFile, new: &LockFile) -> LockDiff {
    let pairings = pair_by_name(&old.payload.samples, &new.payload.samples);
    diff_paired(old, new, pairings)
}

fn diff_paired(
    old: &LockFile,
    new: &LockFile,
    pairings: Vec<Pairing<'_, LockedSample>>,
) -> LockDiff {
    let samples: Vec<SampleDiff> = pairings.iter().filter_map(SampleDiff::between).collect();
    let (old_payload, new_payload) = (&old.payload, &new.payload);
    let pack_digest_changes = diff_pack_digests(&old_payload.packs, &new_payload.packs);
    let changed_source_keys: Vec<String> = key_union(&old_payload.sources, &new_payload.sources)
        .into_iter()
        .filter(|&key| old_payload.sources.get(key) != new_payload.sources.get(key))
        .map(str::to_string)
        .collect();
    LockDiff {
        old_lock_sha256: old.lock_sha256.clone(),
        new_lock_sha256: new.lock_sha256.clone(),
        pack_changes: diff_pack_editions(&old_payload.packs, &new_payload.packs),
        pack_digest_changed: !pack_digest_changes.is_empty(),
        pack_digest_changes,
        suppressed_lints_changed: old_payload.suppressed_lints != new_payload.suppressed_lints,
        sources_changed: !changed_source_keys.is_empty(),
        changed_source_keys,
        any_must_reskim: samples.iter().any(|sample| sample.must_reskim),
        samples,
    }
}

impl SampleDiff {
    /// The change record of one pairing, or `None` when the sample did not change.
    fn between(pairing: &Pairing<'_, LockedSample>) -> Option<Self> {
        let (kind, old, new) = match *pairing {
            Pairing::Matched { old, new } if old.1 == new.1 => return None,
            Pairing::Matched { old, new } => (SampleDiffKind::Changed, Some(old), Some(new)),
            Pairing::Removed(old) => (SampleDiffKind::Removed, Some(old), None),
            Pairing::Added(new) => (SampleDiffKind::Added, None, Some(new)),
        };
        let name = new.or(old)?.0;
        let old_name = old.map(|(old_name, _)| old_name);
        let (old, new) = (old.map(|(_, old)| old), new.map(|(_, new)| new));

        let (unc_changed, override_changed, must_reskim) = match (old, new) {
            (Some(old), Some(new)) => (
                old.unc != new.unc,
                old.overridden != new.overridden || old.override_reason != new.override_reason,
                pair_must_reskim(old, new),
            ),
            _ => {
                let only = old.or(new)?;
                (false, only.overridden, has_invalid_weight(only))
            }
        };
        let xsec_pb = |sample: Option<&LockedSample>| sample.and_then(|sample| sample.xsec_pb);
        let unc = |sample: Option<&LockedSample>| {
            let total = sample.and_then(|sample| sample.unc.as_ref()?.total().ok());
            total.map(|total| (total.down, total.up)).unzip()
        };
        let refs = |sample: Option<&LockedSample>| {
            sample.map_or_else(Vec::new, |sample| sample.refs.clone())
        };
        let override_reason = |sample: Option<&LockedSample>| {
            sample.and_then(|sample| sample.override_reason.clone())
        };

        let (old_xsec_pb, new_xsec_pb) = (xsec_pb(old), xsec_pb(new));
        let (old_unc_down_rel, old_unc_up_rel) = unc(old);
        let (new_unc_down_rel, new_unc_up_rel) = unc(new);
        Some(Self {
            name: name.to_string(),
            old_name: old_name.filter(|&old| old != name).map(str::to_string),
            kind,
            old_xsec_pb,
            new_xsec_pb,
            ratio_new_over_old: old_xsec_pb
                .zip(new_xsec_pb)
                .filter(|(old, new)| old.is_finite() && new.is_finite() && *old != 0.0)
                .map(|(old, new)| new / old),
            unc_changed,
            old_unc_down_rel,
            old_unc_up_rel,
            new_unc_down_rel,
            new_unc_up_rel,
            old_refs: refs(old),
            new_refs: refs(new),
            override_changed,
            old_override_reason: override_reason(old),
            new_override_reason: override_reason(new),
            must_reskim,
        })
    }

    fn display_name(&self) -> String {
        match &self.old_name {
            Some(old_name) => format!("{old_name} -> {}", self.name),
            None => self.name.clone(),
        }
    }

    /// Changed uncertainty, references, and override, one line each.
    fn change_notes(&self) -> Vec<String> {
        let mut notes = Vec::new();
        if self.unc_changed {
            notes.push(format!(
                "unc: {} -> {}",
                format_unc_pct(self.old_unc_down_rel, self.old_unc_up_rel),
                format_unc_pct(self.new_unc_down_rel, self.new_unc_up_rel)
            ));
        }
        if self.old_refs != self.new_refs {
            notes.push(format!(
                "refs: [{}] -> [{}]",
                self.old_refs.join(", "),
                self.new_refs.join(", ")
            ));
        }
        if self.override_changed {
            notes.push(format!(
                "override: {} -> {}",
                self.old_override_reason.as_deref().unwrap_or("none"),
                self.new_override_reason.as_deref().unwrap_or("none")
            ));
        }
        notes
    }
}

impl LockDiff {
    /// Returns `true` ONLY when lock hashes match AND there are no pack, digest, sample,
    /// suppressed-lint, or source differences.
    pub fn is_empty(&self) -> bool {
        self.old_lock_sha256 == self.new_lock_sha256
            && self.pack_changes.is_empty()
            && !self.pack_digest_changed
            && !self.suppressed_lints_changed
            && !self.sources_changed
            && self.samples.is_empty()
    }

    /// Returns `true` when no report section (packs, digests, sources, suppressed lints, samples)
    /// contains differences.
    fn has_no_section(&self) -> bool {
        self.pack_changes.is_empty()
            && self.pack_digest_changes.is_empty()
            && !self.sources_changed
            && !self.suppressed_lints_changed
            && self.samples.is_empty()
    }

    /// Format this diff as plain text, Markdown, or pretty-printed JSON.
    pub fn format(&self, fmt: DiffFormat) -> Result<String> {
        let mut out = String::new();
        let _ = match fmt {
            DiffFormat::Json => return Ok(serde_json::to_string_pretty(self)?),
            DiffFormat::Text => self.write_text(&mut out),
            DiffFormat::Markdown => self.write_markdown(&mut out),
        };
        Ok(out)
    }

    fn write_text(&self, out: &mut String) -> fmt::Result {
        writeln!(
            out,
            "Lock diff: {} -> {}",
            short_hash(&self.old_lock_sha256),
            short_hash(&self.new_lock_sha256)
        )?;
        if self.any_must_reskim {
            writeln!(
                out,
                "WARNING: MUST RESKIM — one or more samples cannot be reweighted in-place."
            )?;
        }
        if self.is_empty() {
            return writeln!(out, "No differences.");
        }
        if !self.pack_changes.is_empty() {
            writeln!(out, "\nPack editions:")?;
            for change in &self.pack_changes {
                let pack = &change.pack;
                match (&change.old_edition, &change.new_edition) {
                    (None, Some(new)) => writeln!(out, "  + {pack}@{new}")?,
                    (Some(old), None) => writeln!(out, "  - {pack}@{old}")?,
                    (Some(old), Some(new)) => writeln!(out, "  ~ {pack}: {old} -> {new}")?,
                    (None, None) => {}
                }
            }
        }
        if !self.pack_digest_changes.is_empty() {
            writeln!(out, "\nPack digests:")?;
            for change in &self.pack_digest_changes {
                writeln!(
                    out,
                    "  ~ {}: sha256 {} -> {} (license: {} -> {})",
                    change.pack,
                    short_hash(&change.old_sha256),
                    short_hash(&change.new_sha256),
                    change.old_license,
                    change.new_license
                )?;
            }
        }
        if self.sources_changed {
            let keys = self.changed_source_keys.join(", ");
            writeln!(out, "\nSources changed: [{keys}]")?;
        }
        if self.suppressed_lints_changed {
            writeln!(out, "\nSuppressed lints changed.")?;
        }
        if !self.samples.is_empty() {
            writeln!(out, "\nSamples ({}):", self.samples.len())?;
        }
        for sample in &self.samples {
            let tag = match sample.kind {
                SampleDiffKind::Added => "[+]",
                SampleDiffKind::Removed => "[-]",
                SampleDiffKind::Changed => "[~]",
            };
            write!(
                out,
                "  {tag} {}: {} -> {}",
                sample.display_name(),
                optional_number(sample.old_xsec_pb),
                optional_number(sample.new_xsec_pb)
            )?;
            if let Some(ratio) = sample.ratio_new_over_old {
                write!(out, "  (ratio={ratio:.6}, {:+.2}%)", percent_change(ratio))?;
            }
            if sample.must_reskim {
                write!(out, "  [MUST RESKIM]")?;
            }
            writeln!(out)?;
            for note in sample.change_notes() {
                writeln!(out, "      {note}")?;
            }
        }
        if self.has_no_section() {
            writeln!(
                out,
                "\nLock payload digest differs (metadata/structural change)."
            )?;
        }
        Ok(())
    }

    fn write_markdown(&self, out: &mut String) -> fmt::Result {
        writeln!(
            out,
            "### Lock diff: `{}` -> `{}`\n",
            short_hash(&self.old_lock_sha256),
            short_hash(&self.new_lock_sha256)
        )?;
        if self.any_must_reskim {
            writeln!(
                out,
                "> **WARNING: MUST RESKIM** — one or more samples have non-positive/non-finite cross sections, sign flips, energy/dataset/campaign changes, or unresolved off-node/exactness changes and cannot be reweighted in-place.\n"
            )?;
        }
        if self.is_empty() {
            return writeln!(out, "No differences.");
        }
        if !self.pack_changes.is_empty() {
            writeln!(out, "#### Pack edition changes\n")?;
            writeln!(out, "| Pack | Old edition | New edition |")?;
            writeln!(out, "| --- | --- | --- |")?;
            for change in &self.pack_changes {
                writeln!(
                    out,
                    "| `{}` | {} | {} |",
                    escape_md_cell(&change.pack),
                    escape_md_cell(change.old_edition.as_deref().unwrap_or("-")),
                    escape_md_cell(change.new_edition.as_deref().unwrap_or("-"))
                )?;
            }
            writeln!(out)?;
        }
        if !self.pack_digest_changes.is_empty() {
            writeln!(out, "#### Pack digest changes\n")?;
            writeln!(out, "| Pack | Old SHA-256 | New SHA-256 | License |")?;
            writeln!(out, "| --- | --- | --- | --- |")?;
            for change in &self.pack_digest_changes {
                let license = if change.old_license == change.new_license {
                    change.new_license.clone()
                } else {
                    format!("{} -> {}", change.old_license, change.new_license)
                };
                writeln!(
                    out,
                    "| `{}` | `{}` | `{}` | {} |",
                    escape_md_cell(&change.pack),
                    short_hash(&change.old_sha256),
                    short_hash(&change.new_sha256),
                    escape_md_cell(&license)
                )?;
            }
            writeln!(out)?;
        }
        if self.sources_changed {
            let keys = self.changed_source_keys.join("`, `");
            writeln!(out, "- **Sources changed:** `{keys}`\n")?;
        }
        if self.suppressed_lints_changed {
            writeln!(out, "- **Suppressed lints changed.**\n")?;
        }
        if !self.samples.is_empty() {
            writeln!(out, "#### Sample changes\n")?;
            writeln!(
                out,
                "| Status | Sample | Old sigma (pb) | New sigma (pb) | Ratio (new/old) | Notes |"
            )?;
            writeln!(out, "| --- | --- | ---: | ---: | ---: | --- |")?;
        }
        for sample in &self.samples {
            let status = match sample.kind {
                SampleDiffKind::Added => "Added",
                SampleDiffKind::Removed => "Removed",
                SampleDiffKind::Changed => "Changed",
            };
            let ratio = match sample.ratio_new_over_old {
                Some(ratio) => format!("{ratio:.6} ({:+.2}%)", percent_change(ratio)),
                None => "-".to_string(),
            };
            let mut notes = sample.change_notes();
            if sample.must_reskim {
                notes.insert(0, "**MUST RESKIM**".to_string());
            }
            if notes.is_empty() {
                notes.push("-".to_string());
            }
            writeln!(
                out,
                "| {status} | `{}` | {} | {} | {ratio} | {} |",
                escape_md_cell(&sample.display_name()),
                optional_number(sample.old_xsec_pb),
                optional_number(sample.new_xsec_pb),
                escape_md_cell(&notes.join("; "))
            )?;
        }
        if self.has_no_section() {
            writeln!(
                out,
                "Lock payload digest differs (metadata/structural change)."
            )?;
        }
        Ok(())
    }
}

fn percent_change(ratio: f64) -> f64 {
    (ratio - 1.0) * 100.0
}

fn format_unc_pct(down: Option<f64>, up: Option<f64>) -> String {
    match (down, up) {
        (Some(down), Some(up)) => format!("+{:.2}%/-{:.2}%", up * 100.0, down * 100.0),
        _ => "none".to_string(),
    }
}

/// Added, removed, and changed editions of each pack. One edition replaced by exactly one other
/// is reported as a change.
fn diff_pack_editions(
    old_packs: &BTreeMap<String, LockedPackRef>,
    new_packs: &BTreeMap<String, LockedPackRef>,
) -> Vec<PackEditionChange> {
    let old = editions_by_pack(old_packs);
    let new = editions_by_pack(new_packs);
    let packs: BTreeSet<&str> = old.keys().chain(new.keys()).copied().collect();
    let none = BTreeSet::new();

    let mut changes = Vec::new();
    for pack in packs {
        let old_editions = old.get(pack).unwrap_or(&none);
        let new_editions = new.get(pack).unwrap_or(&none);
        let removed: Vec<&str> = old_editions.difference(new_editions).copied().collect();
        let added: Vec<&str> = new_editions.difference(old_editions).copied().collect();
        let change = |old: Option<&str>, new: Option<&str>| PackEditionChange {
            pack: pack.to_string(),
            old_edition: old.map(str::to_string),
            new_edition: new.map(str::to_string),
        };
        if let ([old], [new]) = (removed.as_slice(), added.as_slice()) {
            changes.push(change(Some(old), Some(new)));
        } else {
            changes.extend(removed.iter().map(|old| change(Some(old), None)));
            changes.extend(added.iter().map(|new| change(None, Some(new))));
        }
    }
    changes
}

/// Groups editions by pack ID, falling back to the license string for keys without `@edition`.
fn editions_by_pack(packs: &BTreeMap<String, LockedPackRef>) -> BTreeMap<&str, BTreeSet<&str>> {
    let mut editions: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (key, pinned) in packs {
        let (pack, edition) = split_non_empty(key, '@').unwrap_or((key, &pinned.license));
        editions.entry(pack).or_default().insert(edition);
    }
    editions
}

fn diff_pack_digests(
    old_packs: &BTreeMap<String, LockedPackRef>,
    new_packs: &BTreeMap<String, LockedPackRef>,
) -> Vec<PackDigestChange> {
    old_packs
        .iter()
        .filter_map(|(key, old)| {
            let new = new_packs.get(key).filter(|&new| new != old)?;
            Some(PackDigestChange {
                pack: key.clone(),
                old_sha256: old.sha256.clone(),
                new_sha256: new.sha256.clone(),
                old_license: old.license.clone(),
                new_license: new.license.clone(),
            })
        })
        .collect()
}

fn has_invalid_weight(sample: &LockedSample) -> bool {
    let is_invalid = |value: f64| !value.is_finite() || value <= 0.0;
    // An on-node sample always has a cross section unless its lookup failed.
    sample.xsec_pb.map_or(sample.exact_node, is_invalid)
        || sample.generator_xsec_pb.is_some_and(is_invalid)
        || sample.factors.as_ref().is_some_and(|factors| {
            [
                factors.anchor_pb,
                factors.br,
                factors.filter_eff,
                factors.multiplicity,
                factors.k_factor,
                factors.k_ew,
            ]
            .into_iter()
            .any(is_invalid)
        })
}

fn pair_must_reskim(old: &LockedSample, new: &LockedSample) -> bool {
    let is_off_node = old.xsec_pb.is_none() && new.xsec_pb.is_none();
    has_invalid_weight(old)
        || has_invalid_weight(new)
        || old.sqrt_s_gev != new.sqrt_s_gev
        || old.dataset != new.dataset
        || old.campaign != new.campaign
        || old.exact_node != new.exact_node
        || old.xsec_pb.is_some() != new.xsec_pb.is_some()
        || (is_off_node
            && (old.params != new.params
                || old.process != new.process
                || old.deferred_recipe != new.deferred_recipe))
}

fn escape_md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lint::SuppressedLint;
    use crate::lock::{LockPayload, LockedFactors};
    use crate::process::SourceEntry;
    use crate::unc::{AsymRel, TheoryUnc, TotalRule};

    fn pref(lic: &str) -> LockedPackRef {
        LockedPackRef::new(lic, "a".repeat(64))
    }

    fn make_sample(name: &str, xsec_pb: Option<f64>) -> LockedSample {
        LockedSample {
            name: name.to_string(),
            dataset: None,
            campaign: Some("Summer22EE".to_string()),
            sqrt_s_gev: 13600,
            process: Some("lhc-top:ttbar@2022.07".to_string()),
            order: None,
            exact_node: xsec_pb.is_some(),
            signed: false,
            params: BTreeMap::new(),
            xsec_pb,
            generator_xsec_pb: xsec_pb,
            factors: xsec_pb.map(|v| LockedFactors {
                anchor_pb: v,
                br: 1.0,
                filter_eff: 1.0,
                multiplicity: 1.0,
                k_factor: 1.0,
                k_ew: 1.0,
            }),
            deferred_recipe: None,
            deferred_brackets: None,
            terms: Vec::new(),
            implied_k: Some(1.0),
            unc: None,
            overridden: false,
            override_reason: None,
            refs: vec!["Czakon:2013goa".to_string()],
        }
    }

    fn make_lock(packs: BTreeMap<String, LockedPackRef>, samples: Vec<LockedSample>) -> LockFile {
        let mut smap = BTreeMap::new();
        for s in samples {
            smap.insert(s.name.clone(), s);
        }
        LockFile::from_payload(LockPayload {
            schema: "xsec-lock/0".to_string(),
            packs,
            samples: smap,
            sources: BTreeMap::new(),
            suppressed_lints: Vec::new(),
        })
        .unwrap()
    }

    #[test]
    fn diff_detects_added_removed_changed_and_exact_ratio() {
        let old = make_lock(
            BTreeMap::from([("lhc-top@2022.07".into(), pref("CC-BY-4.0"))]),
            vec![
                make_sample("TT_keep", Some(833.9)),
                make_sample("TT_change", Some(800.0)),
                make_sample("TT_remove", Some(100.0)),
            ],
        );
        let new = make_lock(
            BTreeMap::from([("lhc-top@2022.07".into(), pref("CC-BY-4.0"))]),
            vec![
                make_sample("TT_keep", Some(833.9)),
                make_sample("TT_change", Some(920.0)),
                make_sample("TT_add", Some(50.0)),
            ],
        );

        let diff = diff_locks(&old, &new);
        assert!(!diff.any_must_reskim);
        assert!(diff.pack_changes.is_empty());
        assert_eq!(diff.samples.len(), 3);

        let by_name: BTreeMap<&str, &SampleDiff> =
            diff.samples.iter().map(|s| (s.name.as_str(), s)).collect();

        assert_eq!(by_name["TT_add"].kind, SampleDiffKind::Added);
        assert_eq!(by_name["TT_add"].old_xsec_pb, None);
        assert_eq!(by_name["TT_add"].new_xsec_pb, Some(50.0));
        assert_eq!(by_name["TT_add"].ratio_new_over_old, None);

        assert_eq!(by_name["TT_remove"].kind, SampleDiffKind::Removed);
        assert_eq!(by_name["TT_remove"].old_xsec_pb, Some(100.0));
        assert_eq!(by_name["TT_remove"].new_xsec_pb, None);

        assert_eq!(by_name["TT_change"].kind, SampleDiffKind::Changed);
        assert_eq!(by_name["TT_change"].ratio_new_over_old, Some(920.0 / 800.0));
        assert!(!by_name["TT_change"].must_reskim);
    }

    #[test]
    fn diff_handles_multi_edition_and_digest_changes() {
        let old = make_lock(
            BTreeMap::from([
                (
                    "lhc-higgs-wg@yr4".into(),
                    LockedPackRef::new("CC-BY-4.0", "1".repeat(64)),
                ),
                ("lhc-higgs-wg@interim-2024".into(), pref("CC-BY-4.0")),
                ("old-pack@1.0".into(), pref("CC0-1.0")),
            ]),
            vec![],
        );
        let new = make_lock(
            BTreeMap::from([
                (
                    "lhc-higgs-wg@yr4".into(),
                    LockedPackRef::new("CC-BY-4.0", "2".repeat(64)),
                ),
                ("lhc-higgs-wg@r5-2026".into(), pref("CC-BY-4.0")),
                ("new-pack@2.0".into(), pref("CC-BY-4.0")),
            ]),
            vec![],
        );

        let diff = diff_locks(&old, &new);
        assert!(diff.pack_digest_changed);
        assert_eq!(diff.pack_digest_changes.len(), 1);
        assert_eq!(diff.pack_digest_changes[0].pack, "lhc-higgs-wg@yr4");
        assert_eq!(
            diff.pack_changes,
            vec![
                PackEditionChange {
                    pack: "lhc-higgs-wg".into(),
                    old_edition: Some("interim-2024".into()),
                    new_edition: Some("r5-2026".into()),
                },
                PackEditionChange {
                    pack: "new-pack".into(),
                    old_edition: None,
                    new_edition: Some("2.0".into()),
                },
                PackEditionChange {
                    pack: "old-pack".into(),
                    old_edition: Some("1.0".into()),
                    new_edition: None,
                },
            ]
        );
    }

    #[test]
    fn diff_never_emits_no_differences_on_suppressed_lints_sources_or_digest_changes() {
        let base = make_lock(
            BTreeMap::from([(
                "lhc-top@2022.07".into(),
                LockedPackRef::new("CC-BY-4.0", "a".repeat(64)),
            )]),
            vec![make_sample("TT", Some(923.6))],
        );

        // 1. Only suppressed_lints changed.
        let mut p_sup = base.payload.clone();
        p_sup.suppressed_lints.push(SuppressedLint {
            code: "XS010".into(),
            rule: "PROVENANCE_INCOMPLETE".into(),
            sample: "TT".into(),
            reason: "Benchmark".into(),
        });
        let lock_sup = LockFile::from_payload(p_sup).unwrap();
        let d_sup = diff_locks(&base, &lock_sup);
        assert!(!d_sup.is_empty());
        assert!(d_sup.suppressed_lints_changed);
        let txt = d_sup.format(DiffFormat::Text).unwrap();
        assert!(!txt.contains("No differences."));
        assert!(txt.contains("Suppressed lints changed"));

        // 2. Only sources changed.
        let mut p_src = base.payload.clone();
        p_src.sources.insert(
            "Czakon:2013goa".into(),
            SourceEntry {
                key: "Czakon:2013goa".into(),
                doi: Some("10.1103/PhysRevLett.110.252004".into()),
                arxiv: None,
                url: None,
                see_also: None,
                bibtex: None,
                kind: None,
                revision: None,
                accessed: None,
                license: None,
            },
        );
        let lock_src = LockFile::from_payload(p_src).unwrap();
        let d_src = diff_locks(&base, &lock_src);
        assert!(!d_src.is_empty());
        assert!(d_src.sources_changed);
        assert!(!d_src
            .format(DiffFormat::Text)
            .unwrap()
            .contains("No differences."));

        // 3. Only pack digest changed.
        let mut p_dig = base.payload.clone();
        p_dig.packs.insert(
            "lhc-top@2022.07".into(),
            LockedPackRef::new("CC-BY-4.0", "b".repeat(64)),
        );
        let lock_dig = LockFile::from_payload(p_dig).unwrap();
        let d_dig = diff_locks(&base, &lock_dig);
        assert!(!d_dig.is_empty());
        assert!(d_dig.pack_digest_changed);
        assert!(!d_dig
            .format(DiffFormat::Markdown)
            .unwrap()
            .contains("No differences."));
    }

    #[test]
    fn diff_detects_citation_override_process_params_and_unc_changes() {
        let s1 = make_sample("S_ref", Some(10.0));
        let mut s1_new = s1.clone();
        s1_new.refs.push("LHCHWG:2024interim".into());

        let s2 = make_sample("S_override", Some(10.0));
        let mut s2_new = s2.clone();
        s2_new.overridden = true;
        s2_new.override_reason = Some("NNLO update".into());

        let s3 = make_sample("S_params", Some(52.17));
        let mut s3_new = s3.clone();
        s3_new.params.insert("m_h".into(), 125.09);

        let s4 = make_sample("S_unc", Some(52.17));
        let mut s4_new = s4.clone();
        s4_new.unc = Some(
            TheoryUnc::new(
                TotalRule::Given,
                Some(AsymRel::new(0.05, 0.04).unwrap()),
                BTreeMap::new(),
            )
            .unwrap(),
        );

        let s5 = make_sample("S_proc", Some(52.17));
        let mut s5_new = s5.clone();
        s5_new.process = Some("lhc-higgs-wg:ggf@interim-2024".into());

        let old = make_lock(BTreeMap::new(), vec![s1, s2, s3, s4, s5]);
        let new = make_lock(
            BTreeMap::new(),
            vec![s1_new, s2_new, s3_new, s4_new, s5_new],
        );

        let diff = diff_locks(&old, &new);
        assert_eq!(diff.samples.len(), 5);
        let by_name: BTreeMap<&str, &SampleDiff> =
            diff.samples.iter().map(|s| (s.name.as_str(), s)).collect();

        assert_eq!(by_name["S_ref"].new_refs.len(), 2);
        assert!(by_name["S_override"].override_changed);
        assert_eq!(
            by_name["S_override"].new_override_reason.as_deref(),
            Some("NNLO update")
        );
        assert_eq!(by_name["S_params"].kind, SampleDiffKind::Changed);
        assert_eq!(by_name["S_unc"].kind, SampleDiffKind::Changed);
        assert!(by_name["S_unc"].unc_changed);
        assert_eq!(by_name["S_unc"].new_unc_down_rel, Some(0.05));
        assert_eq!(by_name["S_unc"].new_unc_up_rel, Some(0.04));
        assert!(diff
            .format(DiffFormat::Text)
            .unwrap()
            .contains("+4.00%/-5.00%"));
        assert_eq!(by_name["S_proc"].kind, SampleDiffKind::Changed);
    }

    #[test]
    fn diff_flags_must_reskim_on_non_positive_sign_flip_or_exactness_change() {
        let mut neg_old = make_sample("ggH_int", Some(1.5));
        let mut neg_new = make_sample("ggH_int", Some(-0.4));
        neg_old.factors = None;
        neg_new.factors = None;

        let mut zero_old = make_sample("ZeroOld", Some(0.0));
        zero_old.factors = None;
        let zero_new = make_sample("ZeroOld", Some(2.0));

        let mut exact_old = make_sample("Higgs_mh", None);
        exact_old.exact_node = false;
        let exact_new = make_sample("Higgs_mh", Some(52.17));

        let mut nan_old = make_sample("NanSample", Some(f64::NAN));
        nan_old.factors = None;
        let nan_new = make_sample("NanSample", Some(10.0));

        let mut missing_old = make_sample("BrokenWeight", None);
        missing_old.exact_node = true;
        let missing_new = make_sample("BrokenWeight", Some(5.0));

        let old = make_lock(
            BTreeMap::new(),
            vec![neg_old, zero_old, exact_old, nan_old, missing_old],
        );
        let new = make_lock(
            BTreeMap::new(),
            vec![neg_new, zero_new, exact_new, nan_new, missing_new],
        );

        let diff = diff_locks(&old, &new);
        assert!(diff.any_must_reskim);
        assert_eq!(diff.samples.len(), 5);
        for s in &diff.samples {
            assert!(
                s.must_reskim,
                "sample '{}' must trigger must_reskim",
                s.name
            );
        }
        let zero_entry = diff.samples.iter().find(|s| s.name == "ZeroOld").unwrap();
        assert_eq!(zero_entry.ratio_new_over_old, None);
        let nan_entry = diff.samples.iter().find(|s| s.name == "NanSample").unwrap();
        assert_eq!(nan_entry.ratio_new_over_old, None);
    }

    #[test]
    fn diff_formats_text_markdown_and_json_cleanly() {
        let old = make_lock(
            BTreeMap::from([("lhc-top@2022.07".into(), pref("CC-BY-4.0"))]),
            vec![make_sample("TT", Some(833.9))],
        );
        let mut new_tt = make_sample("TT", Some(-1.0));
        new_tt.overridden = true;
        new_tt.override_reason = Some("Signed interference check".into());
        let new = make_lock(
            BTreeMap::from([("lhc-top@2026.01".into(), pref("CC-BY-4.0"))]),
            vec![new_tt],
        );

        let diff = diff_locks(&old, &new);
        let text = diff.format(DiffFormat::Text).unwrap();
        assert!(text.contains("MUST RESKIM"));
        assert!(text.contains("lhc-top: 2022.07 -> 2026.01"));
        assert!(text.contains("TT"));
        assert!(text.contains("Signed interference check"));

        let md = diff.format(DiffFormat::Markdown).unwrap();
        assert!(md.contains("| Pack | Old edition | New edition |"));
        assert!(md.contains("| Status | Sample |"));
        assert!(md.contains("MUST RESKIM"));

        let json = diff.format(DiffFormat::Json).unwrap();
        let roundtrip: LockDiff = serde_json::from_str(&json).unwrap();
        assert_eq!(roundtrip, diff);
    }

    #[test]
    fn diff_flags_must_reskim_on_energy_dataset_campaign_and_off_node_changes() {
        use crate::lock::DeferredRecipe;

        let mut s_energy_old = make_sample("TT_energy", Some(833.9));
        s_energy_old.sqrt_s_gev = 13000;
        let s_energy_new = make_sample("TT_energy", Some(923.6));

        let mut s_ds_old = make_sample("TT_ds", Some(923.6));
        s_ds_old.dataset = Some("/TT_v1/NANOAODSIM".into());
        let mut s_ds_new = s_ds_old.clone();
        s_ds_new.dataset = Some("/TT_v2/NANOAODSIM".into());

        let mut s_camp_old = make_sample("TT_camp", Some(923.6));
        s_camp_old.campaign = Some("Summer22".into());
        let mut s_camp_new = s_camp_old.clone();
        s_camp_new.campaign = Some("Summer22EE".into());

        let mut s_off_params_old = make_sample("ggF_off_params", None);
        s_off_params_old.exact_node = false;
        s_off_params_old.params.insert("m_h".into(), 125.04);
        let mut s_off_params_new = s_off_params_old.clone();
        s_off_params_new.params.insert("m_h".into(), 125.05);

        let mut s_off_recipe_old = make_sample("ggF_off_recipe", None);
        s_off_recipe_old.exact_node = false;
        s_off_recipe_old.deferred_recipe = Some(DeferredRecipe {
            br: vec![],
            filter_eff: 0.5,
            multiplicity: 1.0,
            k_factor: 1.0,
            k_ew: 1.0,
        });
        let mut s_off_recipe_new = s_off_recipe_old.clone();
        s_off_recipe_new.deferred_recipe = Some(DeferredRecipe {
            br: vec![],
            filter_eff: 0.75,
            multiplicity: 1.0,
            k_factor: 1.0,
            k_ew: 1.0,
        });

        let old = make_lock(
            BTreeMap::new(),
            vec![
                s_energy_old,
                s_ds_old,
                s_camp_old,
                s_off_params_old,
                s_off_recipe_old,
            ],
        );
        let new = make_lock(
            BTreeMap::new(),
            vec![
                s_energy_new,
                s_ds_new,
                s_camp_new,
                s_off_params_new,
                s_off_recipe_new,
            ],
        );

        let diff = diff_locks(&old, &new);
        assert!(diff.any_must_reskim);
        assert_eq!(diff.samples.len(), 5);
        for s in &diff.samples {
            assert!(
                s.must_reskim,
                "sample '{}' must flag must_reskim = true",
                s.name
            );
        }
    }

    #[test]
    fn diff_match_by_dataset_tracks_alias_renames_multi_campaign_fallback_and_guards() {
        let mut s_22_old = make_sample("TT_22_old", Some(833.9));
        s_22_old.dataset = Some("/TTto2L2Nu/NANOAODSIM".into());
        s_22_old.campaign = Some("Summer22".into());

        let mut s_22ee_old = make_sample("TT_22EE_old", Some(833.9));
        s_22ee_old.dataset = Some("/TTto2L2Nu/NANOAODSIM".into());
        s_22ee_old.campaign = Some("Summer22EE".into());

        let mut s_fallback_old = make_sample("DY_legacy", Some(6000.0));
        s_fallback_old.dataset = Some("/DYJets/NANOAODSIM".into());
        s_fallback_old.campaign = None;

        let mut s_22_new = s_22_old.clone();
        s_22_new.name = "TT_22_new".into();
        s_22_new.xsec_pb = Some(923.6);

        let mut s_22ee_new = s_22ee_old.clone();
        s_22ee_new.name = "TT_22EE_new".into();

        let mut s_fallback_new = s_fallback_old.clone();
        s_fallback_new.name = "DY_modern".into();
        s_fallback_new.campaign = Some("Summer22".into());

        let old = make_lock(BTreeMap::new(), vec![s_22_old, s_22ee_old, s_fallback_old]);
        let new = make_lock(BTreeMap::new(), vec![s_22_new, s_22ee_new, s_fallback_new]);

        let diff = diff_locks_with_options(&old, &new, MatchMode::Dataset).unwrap();
        assert_eq!(diff.samples.len(), 3);
        let by_name: BTreeMap<&str, &SampleDiff> =
            diff.samples.iter().map(|s| (s.name.as_str(), s)).collect();

        // Multi-campaign exact `(dataset, campaign)` pairs cleanly with alias rename.
        let e22 = by_name["TT_22_new"];
        assert_eq!(e22.kind, SampleDiffKind::Changed);
        assert_eq!(e22.old_name.as_deref(), Some("TT_22_old"));
        assert!(!e22.must_reskim);
        assert!((e22.ratio_new_over_old.unwrap() - 923.6 / 833.9).abs() < 1e-12);

        let e22ee = by_name["TT_22EE_new"];
        assert_eq!(e22ee.kind, SampleDiffKind::Changed);
        assert_eq!(e22ee.old_name.as_deref(), Some("TT_22EE_old"));
        assert!(!e22ee.must_reskim);
        assert!((e22ee.ratio_new_over_old.unwrap() - 1.0).abs() < 1e-12);

        // Unique-dataset fallback pairs `campaign=None` -> `campaign=Some("Summer22")` and flags reskim.
        let ef = by_name["DY_modern"];
        assert_eq!(ef.kind, SampleDiffKind::Changed);
        assert_eq!(ef.old_name.as_deref(), Some("DY_legacy"));
        assert!(ef.must_reskim);

        let txt = diff.format(DiffFormat::Text).unwrap();
        assert!(txt.contains("TT_22_old -> TT_22_new"));
        assert!(txt.contains("DY_legacy -> DY_modern"));
        let md = diff.format(DiffFormat::Markdown).unwrap();
        assert!(md.contains("`TT_22_old -> TT_22_new`"));
        let json = diff.format(DiffFormat::Json).unwrap();
        let parsed: LockDiff = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, diff);

        // Missing dataset errors cleanly with InvalidLock.
        let missing_ds_lock = make_lock(BTreeMap::new(), vec![make_sample("NoDS", Some(10.0))]);
        assert!(matches!(
            diff_locks_with_options(&missing_ds_lock, &new, MatchMode::Dataset),
            Err(XsecError::InvalidLock(_))
        ));

        // Duplicate `(dataset, campaign)` within one snapshot errors cleanly with InvalidLock.
        let mut dup1 = make_sample("D1", Some(10.0));
        dup1.dataset = Some("/Dup/SIM".into());
        let mut dup2 = make_sample("D2", Some(20.0));
        dup2.dataset = Some("/Dup/SIM".into());
        let dup_lock = make_lock(BTreeMap::new(), vec![dup1, dup2]);
        assert!(matches!(
            diff_locks_with_options(&dup_lock, &new, MatchMode::Dataset),
            Err(XsecError::InvalidLock(_))
        ));
    }
}
