use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::error::Result;
use crate::lock::{LockFile, LockedSample};

/// Output format for [`LockDiff::format`].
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

/// Kind of per-sample change between two lockfiles.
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
    pub kind: SampleDiffKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_xsec_pb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_xsec_pb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ratio_new_over_old: Option<f64>,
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
    pub samples: Vec<SampleDiff>,
    pub any_must_reskim: bool,
}

/// Compute a deterministic, audit-grade diff between two [`LockFile`] snapshots.
pub fn diff_locks(old: &LockFile, new: &LockFile) -> LockDiff {
    let pack_changes = diff_pack_editions(&old.payload.packs, &new.payload.packs);

    let mut all_names: BTreeSet<&str> = BTreeSet::new();
    for k in old.payload.samples.keys() {
        all_names.insert(k.as_str());
    }
    for k in new.payload.samples.keys() {
        all_names.insert(k.as_str());
    }

    let mut samples = Vec::new();
    for name in all_names {
        match (old.payload.samples.get(name), new.payload.samples.get(name)) {
            (None, Some(ns)) => {
                let must_reskim = sample_has_invalid_weight(ns);
                samples.push(SampleDiff {
                    name: name.to_string(),
                    kind: SampleDiffKind::Added,
                    old_xsec_pb: None,
                    new_xsec_pb: ns.xsec_pb,
                    ratio_new_over_old: None,
                    old_refs: Vec::new(),
                    new_refs: ns.refs.clone(),
                    override_changed: ns.overridden,
                    old_override_reason: None,
                    new_override_reason: ns.override_reason.clone(),
                    must_reskim,
                });
            }
            (Some(os), None) => {
                let must_reskim = sample_has_invalid_weight(os);
                samples.push(SampleDiff {
                    name: name.to_string(),
                    kind: SampleDiffKind::Removed,
                    old_xsec_pb: os.xsec_pb,
                    new_xsec_pb: None,
                    ratio_new_over_old: None,
                    old_refs: os.refs.clone(),
                    new_refs: Vec::new(),
                    override_changed: os.overridden,
                    old_override_reason: os.override_reason.clone(),
                    new_override_reason: None,
                    must_reskim,
                });
            }
            (Some(os), Some(ns)) => {
                if !sample_changed(os, ns) {
                    continue;
                }
                let ratio_new_over_old = match (os.xsec_pb, ns.xsec_pb) {
                    (Some(o), Some(n)) if o.is_finite() && n.is_finite() && o != 0.0 => Some(n / o),
                    _ => None,
                };
                let override_changed =
                    os.overridden != ns.overridden || os.override_reason != ns.override_reason;
                let must_reskim = pair_must_reskim(os, ns);
                samples.push(SampleDiff {
                    name: name.to_string(),
                    kind: SampleDiffKind::Changed,
                    old_xsec_pb: os.xsec_pb,
                    new_xsec_pb: ns.xsec_pb,
                    ratio_new_over_old,
                    old_refs: os.refs.clone(),
                    new_refs: ns.refs.clone(),
                    override_changed,
                    old_override_reason: os.override_reason.clone(),
                    new_override_reason: ns.override_reason.clone(),
                    must_reskim,
                });
            }
            (None, None) => {}
        }
    }

    let any_must_reskim = samples.iter().any(|s| s.must_reskim);

    LockDiff {
        old_lock_sha256: old.lock_sha256.clone(),
        new_lock_sha256: new.lock_sha256.clone(),
        pack_changes,
        samples,
        any_must_reskim,
    }
}

impl LockDiff {
    /// Returns `true` when there are no pack edition changes and no sample changes.
    pub fn is_empty(&self) -> bool {
        self.pack_changes.is_empty() && self.samples.is_empty()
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

        if !self.pack_changes.is_empty() {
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

        if !self.samples.is_empty() {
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
                let reskim_tag = if s.must_reskim { "  [MUST RESKIM]" } else { "" };
                let _ = writeln!(
                    &mut out,
                    "  {tag} {}: {old_str} -> {new_str}{ratio_str}{reskim_tag}",
                    s.name
                );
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

        if !self.pack_changes.is_empty() {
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

        if !self.samples.is_empty() {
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
                let _ = writeln!(
                    &mut out,
                    "| {status} | `{}` | {old_str} | {new_str} | {ratio_str} | {notes_cell} |",
                    escape_md_cell(&s.name)
                );
            }
        }

        out
    }
}

/// Group pack entries by pack ID and emit deterministic added/removed/changed edition entries.
///
/// Supports both canonical `id@edition -> license` lock entries (including multiple simultaneous
/// editions of the same pack) and fallback `id -> edition` entries.
fn diff_pack_editions(
    old_packs: &BTreeMap<String, String>,
    new_packs: &BTreeMap<String, String>,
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

fn parse_pack_editions(packs: &BTreeMap<String, String>) -> BTreeMap<String, BTreeSet<String>> {
    let mut by_id: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (k, v) in packs {
        let (id, edition) = match k.split_once('@') {
            Some((id, ed)) if !id.is_empty() && !ed.is_empty() => (id, ed),
            _ => (k.as_str(), v.as_str()),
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
    use crate::lock::{LockPayload, LockedFactors};
    use crate::unc::{AsymRel, TheoryUnc, TotalRule};

    fn make_sample(name: &str, xsec_pb: Option<f64>) -> LockedSample {
        LockedSample {
            name: name.to_string(),
            dataset: None,
            campaign: Some("Summer22EE".to_string()),
            sqrt_s_gev: 13600,
            process: Some("lhc-top:ttbar@2022.07".to_string()),
            order: None,
            exact_node: xsec_pb.is_some(),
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
            implied_k: Some(1.0),
            unc: None,
            overridden: false,
            override_reason: None,
            refs: vec!["Czakon:2013goa".to_string()],
        }
    }

    fn make_lock(packs: BTreeMap<String, String>, samples: Vec<LockedSample>) -> LockFile {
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
            BTreeMap::from([("lhc-top@2022.07".into(), "CC-BY-4.0".into())]),
            vec![
                make_sample("TT_keep", Some(833.9)),
                make_sample("TT_change", Some(800.0)),
                make_sample("TT_remove", Some(100.0)),
            ],
        );
        let new = make_lock(
            BTreeMap::from([("lhc-top@2022.07".into(), "CC-BY-4.0".into())]),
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
    fn diff_handles_multi_edition_and_fallback_pack_changes() {
        let old = make_lock(
            BTreeMap::from([
                ("lhc-higgs-wg@yr4".into(), "CC-BY-4.0".into()),
                ("lhc-higgs-wg@interim-2024".into(), "CC-BY-4.0".into()),
                ("lhc-top".into(), "2022.07".into()),
                ("old-pack@1.0".into(), "CC0-1.0".into()),
            ]),
            vec![],
        );
        let new = make_lock(
            BTreeMap::from([
                ("lhc-higgs-wg@yr4".into(), "CC-BY-4.0".into()),
                ("lhc-higgs-wg@r5-2026".into(), "CC-BY-4.0".into()),
                ("lhc-top".into(), "2026.01".into()),
                ("new-pack@2.0".into(), "CC-BY-4.0".into()),
            ]),
            vec![],
        );

        let diff = diff_locks(&old, &new);
        assert_eq!(
            diff.pack_changes,
            vec![
                PackEditionChange {
                    pack: "lhc-higgs-wg".into(),
                    old_edition: Some("interim-2024".into()),
                    new_edition: Some("r5-2026".into()),
                },
                PackEditionChange {
                    pack: "lhc-top".into(),
                    old_edition: Some("2022.07".into()),
                    new_edition: Some("2026.01".into()),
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
        assert_eq!(by_name["S_proc"].kind, SampleDiffKind::Changed);
    }

    #[test]
    fn diff_flags_must_reskim_on_non_positive_sign_flip_or_exactness_change() {
        // Case 1: non-positive / negative interference sample.
        let mut neg_old = make_sample("ggH_int", Some(1.5));
        let mut neg_new = make_sample("ggH_int", Some(-0.4));
        neg_old.factors = None;
        neg_new.factors = None;

        // Case 2: zero cross section (cannot divide by zero).
        let mut zero_old = make_sample("ZeroOld", Some(0.0));
        zero_old.factors = None;
        let zero_new = make_sample("ZeroOld", Some(2.0));

        // Case 3: exactness switch (off-node -> exact node).
        let mut exact_old = make_sample("Higgs_mh", None);
        exact_old.exact_node = false;
        let exact_new = make_sample("Higgs_mh", Some(52.17));

        // Case 4: non-finite cross section (NaN / Inf).
        let mut nan_old = make_sample("NanSample", Some(f64::NAN));
        nan_old.factors = None;
        let nan_new = make_sample("NanSample", Some(10.0));

        // Case 5: exact_node == true with missing xsec_pb (zero-weight validity failure).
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
            BTreeMap::from([("lhc-top@2022.07".into(), "CC-BY-4.0".into())]),
            vec![make_sample("TT", Some(833.9))],
        );
        let mut new_tt = make_sample("TT", Some(-1.0));
        new_tt.overridden = true;
        new_tt.override_reason = Some("Signed interference check".into());
        let new = make_lock(
            BTreeMap::from([("lhc-top@2026.01".into(), "CC-BY-4.0".into())]),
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

        // 1. Center-of-mass energy change (13.0 TeV -> 13.6 TeV).
        let mut s_energy_old = make_sample("TT_energy", Some(833.9));
        s_energy_old.sqrt_s_gev = 13000;
        let s_energy_new = make_sample("TT_energy", Some(923.6));

        // 2. Underlying dataset change.
        let mut s_ds_old = make_sample("TT_ds", Some(923.6));
        s_ds_old.dataset = Some("/TT_v1/NANOAODSIM".into());
        let mut s_ds_new = s_ds_old.clone();
        s_ds_new.dataset = Some("/TT_v2/NANOAODSIM".into());

        // 3. Campaign change (Summer22 -> Summer22EE).
        let mut s_camp_old = make_sample("TT_camp", Some(923.6));
        s_camp_old.campaign = Some("Summer22".into());
        let mut s_camp_new = s_camp_old.clone();
        s_camp_new.campaign = Some("Summer22EE".into());

        // 4. Both unresolved off-node with changed params.
        let mut s_off_params_old = make_sample("ggF_off_params", None);
        s_off_params_old.exact_node = false;
        s_off_params_old.params.insert("m_h".into(), 125.04);
        let mut s_off_params_new = s_off_params_old.clone();
        s_off_params_new.params.insert("m_h".into(), 125.05);

        // 5. Both unresolved off-node with changed deferred_recipe.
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
}
