use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::error::{Result, XsecError};
use crate::lock::{LockFile, LockedPackRef, LockedSample};
use crate::reweight::{pair_samples, MatchMode, SamplePairing};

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
        |s| s.dataset.as_deref(),
        |s| s.campaign.as_deref(),
        XsecError::InvalidLock,
    )?;
    Ok(diff_locks_from_pairings(old, new, pairings))
}

/// Compute a deterministic, audit-grade diff between two [`LockFile`] snapshots.
pub fn diff_locks(old: &LockFile, new: &LockFile) -> LockDiff {
    let mut all_names: BTreeSet<&str> = BTreeSet::new();
    for k in old.payload.samples.keys() {
        all_names.insert(k.as_str());
    }
    for k in new.payload.samples.keys() {
        all_names.insert(k.as_str());
    }
    let pairings: Vec<SamplePairing<'_>> = all_names
        .into_iter()
        .map(|name| {
            match (
                old.payload.samples.contains_key(name),
                new.payload.samples.contains_key(name),
            ) {
                (true, true) => SamplePairing::Matched {
                    old_name: name,
                    new_name: name,
                },
                (true, false) => SamplePairing::Removed { old_name: name },
                (false, true) => SamplePairing::Added { new_name: name },
                (false, false) => unreachable!(),
            }
        })
        .collect();
    diff_locks_from_pairings(old, new, pairings)
}

fn diff_locks_from_pairings(
    old: &LockFile,
    new: &LockFile,
    pairings: Vec<SamplePairing<'_>>,
) -> LockDiff {
    let pack_changes = diff_pack_editions(&old.payload.packs, &new.payload.packs);
    let pack_digest_changes = diff_pack_digests(&old.payload.packs, &new.payload.packs);
    let pack_digest_changed = !pack_digest_changes.is_empty();
    let suppressed_lints_changed = old.payload.suppressed_lints != new.payload.suppressed_lints;

    let mut changed_source_keys = Vec::new();
    let mut all_source_keys: BTreeSet<&str> = BTreeSet::new();
    for k in old.payload.sources.keys() {
        all_source_keys.insert(k.as_str());
    }
    for k in new.payload.sources.keys() {
        all_source_keys.insert(k.as_str());
    }
    for k in all_source_keys {
        if old.payload.sources.get(k) != new.payload.sources.get(k) {
            changed_source_keys.push(k.to_string());
        }
    }
    let sources_changed = !changed_source_keys.is_empty();

    let mut samples = Vec::new();
    for pairing in pairings {
        match pairing {
            SamplePairing::Added { new_name } => {
                let ns = &new.payload.samples[new_name];
                let must_reskim = sample_has_invalid_weight(ns);
                let (new_dn, new_up) = extract_unc_pair(ns);
                samples.push(SampleDiff {
                    name: new_name.to_string(),
                    old_name: None,
                    kind: SampleDiffKind::Added,
                    old_xsec_pb: None,
                    new_xsec_pb: ns.xsec_pb,
                    ratio_new_over_old: None,
                    unc_changed: false,
                    old_unc_down_rel: None,
                    old_unc_up_rel: None,
                    new_unc_down_rel: new_dn,
                    new_unc_up_rel: new_up,
                    old_refs: Vec::new(),
                    new_refs: ns.refs.clone(),
                    override_changed: ns.overridden,
                    old_override_reason: None,
                    new_override_reason: ns.override_reason.clone(),
                    must_reskim,
                });
            }
            SamplePairing::Removed { old_name } => {
                let os = &old.payload.samples[old_name];
                let must_reskim = sample_has_invalid_weight(os);
                let (old_dn, old_up) = extract_unc_pair(os);
                samples.push(SampleDiff {
                    name: old_name.to_string(),
                    old_name: None,
                    kind: SampleDiffKind::Removed,
                    old_xsec_pb: os.xsec_pb,
                    new_xsec_pb: None,
                    ratio_new_over_old: None,
                    unc_changed: false,
                    old_unc_down_rel: old_dn,
                    old_unc_up_rel: old_up,
                    new_unc_down_rel: None,
                    new_unc_up_rel: None,
                    old_refs: os.refs.clone(),
                    new_refs: Vec::new(),
                    override_changed: os.overridden,
                    old_override_reason: os.override_reason.clone(),
                    new_override_reason: None,
                    must_reskim,
                });
            }
            SamplePairing::Matched { old_name, new_name } => {
                let os = &old.payload.samples[old_name];
                let ns = &new.payload.samples[new_name];
                if !sample_changed(os, ns) {
                    continue;
                }
                let ratio_new_over_old = match (os.xsec_pb, ns.xsec_pb) {
                    (Some(o), Some(n)) if o.is_finite() && n.is_finite() && o != 0.0 => Some(n / o),
                    _ => None,
                };
                let unc_changed = os.unc != ns.unc;
                let (old_dn, old_up) = extract_unc_pair(os);
                let (new_dn, new_up) = extract_unc_pair(ns);
                let override_changed =
                    os.overridden != ns.overridden || os.override_reason != ns.override_reason;
                let must_reskim = pair_must_reskim(os, ns);
                samples.push(SampleDiff {
                    name: new_name.to_string(),
                    old_name: (old_name != new_name).then(|| old_name.to_string()),
                    kind: SampleDiffKind::Changed,
                    old_xsec_pb: os.xsec_pb,
                    new_xsec_pb: ns.xsec_pb,
                    ratio_new_over_old,
                    unc_changed,
                    old_unc_down_rel: old_dn,
                    old_unc_up_rel: old_up,
                    new_unc_down_rel: new_dn,
                    new_unc_up_rel: new_up,
                    old_refs: os.refs.clone(),
                    new_refs: ns.refs.clone(),
                    override_changed,
                    old_override_reason: os.override_reason.clone(),
                    new_override_reason: ns.override_reason.clone(),
                    must_reskim,
                });
            }
        }
    }

    let any_must_reskim = samples.iter().any(|s| s.must_reskim);

    LockDiff {
        old_lock_sha256: old.lock_sha256.clone(),
        new_lock_sha256: new.lock_sha256.clone(),
        pack_changes,
        pack_digest_changes,
        pack_digest_changed,
        suppressed_lints_changed,
        sources_changed,
        changed_source_keys,
        samples,
        any_must_reskim,
    }
}

fn extract_unc_pair(s: &LockedSample) -> (Option<f64>, Option<f64>) {
    match s.unc.as_ref().and_then(|u| u.total().ok()) {
        Some(t) => (Some(t.down), Some(t.up)),
        None => (None, None),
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

    /// Format this diff as plain text, Markdown, or pretty-printed JSON.
    pub fn format(&self, fmt: DiffFormat) -> Result<String> {
        match fmt {
            DiffFormat::Json => Ok(serde_json::to_string_pretty(self)?),
            DiffFormat::Text => Ok(self.format_text()),
            DiffFormat::Markdown => Ok(self.format_markdown()),
        }
    }

    fn format_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            &mut out,
            "Lock diff: {} -> {}",
            short_hash(&self.old_lock_sha256),
            short_hash(&self.new_lock_sha256)
        );
        if self.any_must_reskim {
            let _ = writeln!(
                &mut out,
                "WARNING: MUST RESKIM — one or more samples cannot be reweighted in-place."
            );
        }
        if self.is_empty() {
            let _ = writeln!(&mut out, "No differences.");
            return out;
        }

        let mut printed_section = false;

        if !self.pack_changes.is_empty() {
            printed_section = true;
            let _ = writeln!(&mut out, "\nPack editions:");
            for pc in &self.pack_changes {
                match (&pc.old_edition, &pc.new_edition) {
                    (None, Some(new_ed)) => {
                        let _ = writeln!(&mut out, "  + {}@{new_ed}", pc.pack);
                    }
                    (Some(old_ed), None) => {
                        let _ = writeln!(&mut out, "  - {}@{old_ed}", pc.pack);
                    }
                    (Some(old_ed), Some(new_ed)) => {
                        let _ = writeln!(&mut out, "  ~ {}: {old_ed} -> {new_ed}", pc.pack);
                    }
                    (None, None) => {}
                }
            }
        }

        if !self.pack_digest_changes.is_empty() {
            printed_section = true;
            let _ = writeln!(&mut out, "\nPack digests:");
            for pd in &self.pack_digest_changes {
                let _ = writeln!(
                    &mut out,
                    "  ~ {}: sha256 {} -> {} (license: {} -> {})",
                    pd.pack,
                    short_hash(&pd.old_sha256),
                    short_hash(&pd.new_sha256),
                    pd.old_license,
                    pd.new_license
                );
            }
        }

        if self.sources_changed {
            printed_section = true;
            let _ = writeln!(
                &mut out,
                "\nSources changed: [{}]",
                self.changed_source_keys.join(", ")
            );
        }

        if self.suppressed_lints_changed {
            printed_section = true;
            let _ = writeln!(&mut out, "\nSuppressed lints changed.");
        }

        if !self.samples.is_empty() {
            printed_section = true;
            let _ = writeln!(&mut out, "\nSamples ({}):", self.samples.len());
            for s in &self.samples {
                let tag = match s.kind {
                    SampleDiffKind::Added => "[+]",
                    SampleDiffKind::Removed => "[-]",
                    SampleDiffKind::Changed => "[~]",
                };
                let old_str = format_opt_pb(s.old_xsec_pb);
                let new_str = format_opt_pb(s.new_xsec_pb);
                let ratio_str = match s.ratio_new_over_old {
                    Some(r) => {
                        let pct = (r - 1.0) * 100.0;
                        format!("  (ratio={r:.6}, {pct:+.2}%)")
                    }
                    None => String::new(),
                };
                let display_name = match &s.old_name {
                    Some(prev) => format!("{prev} -> {}", s.name),
                    None => s.name.clone(),
                };
                let reskim_tag = if s.must_reskim { "  [MUST RESKIM]" } else { "" };
                let _ = writeln!(
                    &mut out,
                    "  {tag} {display_name}: {old_str} -> {new_str}{ratio_str}{reskim_tag}",
                );
                if s.unc_changed {
                    let _ = writeln!(
                        &mut out,
                        "      unc: {} -> {}",
                        format_unc_pct(s.old_unc_down_rel, s.old_unc_up_rel),
                        format_unc_pct(s.new_unc_down_rel, s.new_unc_up_rel)
                    );
                }
                if s.old_refs != s.new_refs {
                    let _ = writeln!(
                        &mut out,
                        "      refs: [{}] -> [{}]",
                        s.old_refs.join(", "),
                        s.new_refs.join(", ")
                    );
                }
                if s.override_changed {
                    let old_ov = s.old_override_reason.as_deref().unwrap_or("none");
                    let new_ov = s.new_override_reason.as_deref().unwrap_or("none");
                    let _ = writeln!(&mut out, "      override: {old_ov} -> {new_ov}");
                }
            }
        }

        if !printed_section {
            let _ = writeln!(
                &mut out,
                "\nLock payload digest differs (metadata/structural change)."
            );
        }

        out
    }

    fn format_markdown(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            &mut out,
            "### Lock diff: `{}` -> `{}`\n",
            short_hash(&self.old_lock_sha256),
            short_hash(&self.new_lock_sha256)
        );
        if self.any_must_reskim {
            let _ = writeln!(
                &mut out,
                "> **WARNING: MUST RESKIM** — one or more samples have non-positive/non-finite cross sections, sign flips, energy/dataset/campaign changes, or unresolved off-node/exactness changes and cannot be reweighted in-place.\n"
            );
        }
        if self.is_empty() {
            let _ = writeln!(&mut out, "No differences.");
            return out;
        }

        let mut printed_section = false;

        if !self.pack_changes.is_empty() {
            printed_section = true;
            let _ = writeln!(&mut out, "#### Pack edition changes\n");
            let _ = writeln!(&mut out, "| Pack | Old edition | New edition |");
            let _ = writeln!(&mut out, "| --- | --- | --- |");
            for pc in &self.pack_changes {
                let old_ed = pc.old_edition.as_deref().unwrap_or("-");
                let new_ed = pc.new_edition.as_deref().unwrap_or("-");
                let _ = writeln!(
                    &mut out,
                    "| `{}` | {} | {} |",
                    escape_md_cell(&pc.pack),
                    escape_md_cell(old_ed),
                    escape_md_cell(new_ed)
                );
            }
            out.push('\n');
        }

        if !self.pack_digest_changes.is_empty() {
            printed_section = true;
            let _ = writeln!(&mut out, "#### Pack digest changes\n");
            let _ = writeln!(&mut out, "| Pack | Old SHA-256 | New SHA-256 | License |");
            let _ = writeln!(&mut out, "| --- | --- | --- | --- |");
            for pd in &self.pack_digest_changes {
                let lic = if pd.old_license == pd.new_license {
                    pd.new_license.clone()
                } else {
                    format!("{} -> {}", pd.old_license, pd.new_license)
                };
                let _ = writeln!(
                    &mut out,
                    "| `{}` | `{}` | `{}` | {} |",
                    escape_md_cell(&pd.pack),
                    short_hash(&pd.old_sha256),
                    short_hash(&pd.new_sha256),
                    escape_md_cell(&lic)
                );
            }
            out.push('\n');
        }

        if self.sources_changed {
            printed_section = true;
            let _ = writeln!(
                &mut out,
                "- **Sources changed:** `{}`\n",
                self.changed_source_keys.join("`, `")
            );
        }

        if self.suppressed_lints_changed {
            printed_section = true;
            let _ = writeln!(&mut out, "- **Suppressed lints changed.**\n");
        }

        if !self.samples.is_empty() {
            printed_section = true;
            let _ = writeln!(&mut out, "#### Sample changes\n");
            let _ = writeln!(
                &mut out,
                "| Status | Sample | Old sigma (pb) | New sigma (pb) | Ratio (new/old) | Notes |"
            );
            let _ = writeln!(&mut out, "| --- | --- | ---: | ---: | ---: | --- |");
            for s in &self.samples {
                let status = match s.kind {
                    SampleDiffKind::Added => "Added",
                    SampleDiffKind::Removed => "Removed",
                    SampleDiffKind::Changed => "Changed",
                };
                let old_str = format_opt_pb(s.old_xsec_pb);
                let new_str = format_opt_pb(s.new_xsec_pb);
                let ratio_str = match s.ratio_new_over_old {
                    Some(r) => {
                        let pct = (r - 1.0) * 100.0;
                        format!("{r:.6} ({pct:+.2}%)")
                    }
                    None => "-".to_string(),
                };
                let mut notes = Vec::new();
                if s.must_reskim {
                    notes.push("**MUST RESKIM**".to_string());
                }
                if s.unc_changed {
                    notes.push(format!(
                        "unc: {} -> {}",
                        format_unc_pct(s.old_unc_down_rel, s.old_unc_up_rel),
                        format_unc_pct(s.new_unc_down_rel, s.new_unc_up_rel)
                    ));
                }
                if s.old_refs != s.new_refs {
                    notes.push(format!(
                        "refs: [{}] -> [{}]",
                        s.old_refs.join(", "),
                        s.new_refs.join(", ")
                    ));
                }
                if s.override_changed {
                    let old_ov = s.old_override_reason.as_deref().unwrap_or("none");
                    let new_ov = s.new_override_reason.as_deref().unwrap_or("none");
                    notes.push(format!("override: {old_ov} -> {new_ov}"));
                }
                let notes_cell = if notes.is_empty() {
                    "-".to_string()
                } else {
                    escape_md_cell(&notes.join("; "))
                };
                let display_name = match &s.old_name {
                    Some(prev) => format!("{prev} -> {}", s.name),
                    None => s.name.clone(),
                };
                let _ = writeln!(
                    &mut out,
                    "| {status} | `{}` | {old_str} | {new_str} | {ratio_str} | {notes_cell} |",
                    escape_md_cell(&display_name)
                );
            }
        }

        if !printed_section {
            let _ = writeln!(
                &mut out,
                "Lock payload digest differs (metadata/structural change)."
            );
        }

        out
    }
}

fn format_unc_pct(down: Option<f64>, up: Option<f64>) -> String {
    match (down, up) {
        (Some(dn), Some(up)) => format!("+{:.2}%/-{:.2}%", up * 100.0, dn * 100.0),
        _ => "none".to_string(),
    }
}

/// Group pack entries by pack ID and emit deterministic added/removed/changed edition entries.
fn diff_pack_editions(
    old_packs: &BTreeMap<String, LockedPackRef>,
    new_packs: &BTreeMap<String, LockedPackRef>,
) -> Vec<PackEditionChange> {
    let old_map = parse_pack_editions(old_packs);
    let new_map = parse_pack_editions(new_packs);

    let mut all_ids: BTreeSet<&str> = BTreeSet::new();
    for k in old_map.keys() {
        all_ids.insert(k.as_str());
    }
    for k in new_map.keys() {
        all_ids.insert(k.as_str());
    }

    let mut changes = Vec::new();
    for pack_id in all_ids {
        let old_eds = old_map.get(pack_id);
        let new_eds = new_map.get(pack_id);

        let removed: Vec<&String> = match (old_eds, new_eds) {
            (Some(o), Some(n)) => o.difference(n).collect(),
            (Some(o), None) => o.iter().collect(),
            _ => Vec::new(),
        };
        let added: Vec<&String> = match (old_eds, new_eds) {
            (Some(o), Some(n)) => n.difference(o).collect(),
            (None, Some(n)) => n.iter().collect(),
            _ => Vec::new(),
        };

        if removed.is_empty() && added.is_empty() {
            continue;
        }
        if removed.len() == 1 && added.len() == 1 {
            changes.push(PackEditionChange {
                pack: pack_id.to_string(),
                old_edition: Some(removed[0].clone()),
                new_edition: Some(added[0].clone()),
            });
        } else {
            for r in removed {
                changes.push(PackEditionChange {
                    pack: pack_id.to_string(),
                    old_edition: Some(r.clone()),
                    new_edition: None,
                });
            }
            for a in added {
                changes.push(PackEditionChange {
                    pack: pack_id.to_string(),
                    old_edition: None,
                    new_edition: Some(a.clone()),
                });
            }
        }
    }

    changes
}

fn diff_pack_digests(
    old_packs: &BTreeMap<String, LockedPackRef>,
    new_packs: &BTreeMap<String, LockedPackRef>,
) -> Vec<PackDigestChange> {
    let mut out = Vec::new();
    for (pack_ed, old_ref) in old_packs {
        if let Some(new_ref) = new_packs.get(pack_ed) {
            if old_ref != new_ref {
                out.push(PackDigestChange {
                    pack: pack_ed.clone(),
                    old_sha256: old_ref.sha256.clone(),
                    new_sha256: new_ref.sha256.clone(),
                    old_license: old_ref.license.clone(),
                    new_license: new_ref.license.clone(),
                });
            }
        }
    }
    out
}

fn parse_pack_editions(
    packs: &BTreeMap<String, LockedPackRef>,
) -> BTreeMap<String, BTreeSet<String>> {
    let mut by_id: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (k, v) in packs {
        let (id, edition) = match k.split_once('@') {
            Some((id, ed)) if !id.is_empty() && !ed.is_empty() => (id, ed),
            _ => (k.as_str(), v.license.as_str()),
        };
        by_id
            .entry(id.to_string())
            .or_default()
            .insert(edition.to_string());
    }
    by_id
}

fn sample_changed(old: &LockedSample, new: &LockedSample) -> bool {
    old != new
}

fn sample_has_invalid_weight(s: &LockedSample) -> bool {
    if let Some(x) = s.xsec_pb {
        if !x.is_finite() || x <= 0.0 {
            return true;
        }
    } else if s.exact_node {
        // Exact sample without a valid materialized cross section (e.g. failed XS001 / zero-weight).
        return true;
    }

    if let Some(g) = s.generator_xsec_pb {
        if !g.is_finite() || g <= 0.0 {
            return true;
        }
    }

    if let Some(f) = &s.factors {
        let vals = [
            f.anchor_pb,
            f.br,
            f.filter_eff,
            f.multiplicity,
            f.k_factor,
            f.k_ew,
        ];
        if vals.iter().any(|&v| !v.is_finite() || v <= 0.0) {
            return true;
        }
    }

    false
}

fn pair_must_reskim(old: &LockedSample, new: &LockedSample) -> bool {
    if sample_has_invalid_weight(old) || sample_has_invalid_weight(new) {
        return true;
    }
    if old.sqrt_s_gev != new.sqrt_s_gev
        || old.dataset != new.dataset
        || old.campaign != new.campaign
    {
        return true;
    }
    if old.exact_node != new.exact_node {
        return true;
    }
    if old.xsec_pb.is_some() != new.xsec_pb.is_some() {
        return true;
    }
    if old.xsec_pb.is_none()
        && new.xsec_pb.is_none()
        && (old.params != new.params
            || old.process != new.process
            || old.deferred_recipe != new.deferred_recipe)
    {
        return true;
    }
    if let (Some(ox), Some(nx)) = (old.xsec_pb, new.xsec_pb) {
        if (ox > 0.0) != (nx > 0.0) || ox.is_sign_positive() != nx.is_sign_positive() {
            return true;
        }
    }
    false
}

fn short_hash(sha: &str) -> &str {
    let end = sha
        .char_indices()
        .nth(8)
        .map(|(idx, _)| idx)
        .unwrap_or(sha.len());
    &sha[..end]
}

fn format_opt_pb(val: Option<f64>) -> String {
    match val {
        Some(v) => format!("{v}"),
        None => "-".to_string(),
    }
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
