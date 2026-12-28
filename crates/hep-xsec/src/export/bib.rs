//! BibTeX keys and records for the references of locked samples.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use super::latex::escape_bibtex_value;
use crate::error::{Result, XsecError};
use crate::lock::LockFile;
use crate::process::SourceEntry;
use crate::util::{sanitize_token, short_hash, unused_name};

/// Convert a raw reference string into a valid, deterministic BibTeX citation key.
///
/// Standard bibliographic keys (e.g. `Czakon:2013goa`, `LHCHWG:2024interim`, `PDG:2026`)
/// are returned unchanged. Free-form override/generator source labels containing spaces
/// or punctuation are sanitized deterministically so every `\cite{...}` key in LaTeX
/// matches its `@...{key, ...}` record 1-to-1.
pub fn bibtex_cite_key(raw: &str) -> String {
    let is_key_char =
        |ch: char| ch.is_ascii_alphanumeric() || matches!(ch, ':' | '-' | '.' | '+' | '/');
    let trimmed = raw.trim();
    if !trimmed.is_empty() && trimmed.chars().all(|ch| ch == '_' || is_key_char(ch)) {
        return trimmed.to_string();
    }
    let key = sanitize_token(trimmed, is_key_char);
    if key.is_empty() {
        "unknown_source".to_string()
    } else {
        key
    }
}

/// Resolved target of a raw citation string: either a structured `SourceEntry` or a literal label.
#[derive(PartialEq)]
enum Cited<'a> {
    Source(&'a SourceEntry),
    Literal(&'a str),
}

impl<'a> Cited<'a> {
    fn new(lock: &'a LockFile, raw: &'a str, base_key: &str) -> Self {
        let sources = &lock.payload.sources;
        let source = sources.get(raw).or_else(|| sources.get(base_key));
        source.map_or(Self::Literal(raw), Self::Source)
    }
}

/// The distinct trimmed references of all samples, in order of first use.
fn distinct_refs(lock: &LockFile) -> Vec<&str> {
    let mut seen = BTreeSet::new();
    let samples = lock.payload.samples.values();
    samples
        .flat_map(|sample| &sample.refs)
        .map(|raw| raw.trim())
        .filter(|raw| !raw.is_empty() && seen.insert(*raw))
        .collect()
}

fn group_by_base_key(refs: Vec<&str>) -> BTreeMap<String, Vec<&str>> {
    let mut by_base: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for raw in refs {
        by_base.entry(bibtex_cite_key(raw)).or_default().push(raw);
    }
    by_base
}

/// Deterministic mapping from every trimmed raw reference string in `lock` to its final unique
/// BibTeX citation key.
///
/// Identical resolved source entries sharing a base key collapse cleanly to one key; distinct
/// differing entries whose raw references sanitize to the same base key are disambiguated with
/// deterministic `_2`, `_3`, ... suffixes instead of silently overwriting one another.
pub(crate) fn resolve_cite_key_map(lock: &LockFile) -> BTreeMap<&str, String> {
    let mut refs = distinct_refs(lock);
    refs.sort_unstable();
    let mut used_keys: BTreeSet<String> = BTreeSet::new();
    let mut key_by_ref = BTreeMap::new();
    for (base_key, refs) in group_by_base_key(refs) {
        let mut assigned: Vec<(Cited<'_>, String)> = Vec::new();
        for raw in refs {
            let cited = Cited::new(lock, raw, &base_key);
            let known = assigned.iter().find(|(other, _)| *other == cited);
            let key = match known {
                Some((_, key)) => key.clone(),
                None => {
                    let key = unused_name(&base_key, |key| used_keys.contains(key));
                    used_keys.insert(key.clone());
                    assigned.push((cited, key.clone()));
                    key
                }
            };
            key_by_ref.insert(raw, key);
        }
    }
    key_by_ref
}

/// Return the deterministic, alphabetically sorted set of BibTeX citation keys referenced
/// by all samples in `lock`.
pub fn cited_keys(lock: &LockFile) -> BTreeSet<String> {
    resolve_cite_key_map(lock).into_values().collect()
}

/// Export deterministic, alphabetically sorted BibTeX entries for every citation key
/// referenced in `lock.payload.samples`, returning an error if two differing references
/// collide onto the same sanitized BibTeX cite key.
pub fn export_bibtex_checked(lock: &LockFile) -> Result<String> {
    for (base_key, refs) in group_by_base_key(distinct_refs(lock)) {
        let first = Cited::new(lock, refs[0], &base_key);
        let mut others = refs.iter().skip(1);
        if let Some(other) = others.find(|raw| Cited::new(lock, raw, &base_key) != first) {
            return Err(XsecError::ExportError(format!(
                "BibTeX cite-key collision on '{base_key}': differing references '{}' and '{other}' sanitize to the same key",
                refs[0]
            )));
        }
    }
    Ok(export_bibtex(lock))
}

/// Export deterministic, alphabetically sorted BibTeX entries for every citation key
/// referenced in `lock.payload.samples`.
///
/// Uses the authoritative `SourceEntry.bibtex` when present in `lock.payload.sources`,
/// synthesizes a structured `@misc` record from `SourceEntry` metadata (DOI/arXiv/URL)
/// when `bibtex` is absent, and emits a clean `@misc` record for custom literal/override
/// sources so zero `\cite{key}` references emitted by `export_table` are ever dangling.
/// Distinct differing references that sanitize to the same base key are disambiguated
/// deterministically (matching [`cited_keys`] and `export_table` 1-to-1) rather than
/// silently overwriting one another.
pub fn export_bibtex(lock: &LockFile) -> String {
    let key_by_ref = resolve_cite_key_map(lock);
    let mut refs_by_key: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for raw in distinct_refs(lock) {
        refs_by_key.entry(&key_by_ref[raw]).or_default().push(raw);
    }
    if refs_by_key.is_empty() {
        return String::new();
    }

    let sources = &lock.payload.sources;
    let entries = refs_by_key.into_iter().map(|(key, refs)| {
        let source = refs.iter().find_map(|raw| sources.get(*raw));
        let source = source.or_else(|| sources.get(key));
        let recorded = source.and_then(|source| source.bibtex.as_deref());
        match recorded.map(str::trim).filter(|bibtex| !bibtex.is_empty()) {
            Some(bibtex) => with_cite_key(bibtex, key),
            None => misc_entry(key, source, refs[0], short_hash(&lock.lock_sha256)),
        }
    });
    let mut out = Vec::from_iter(entries).join("\n\n");
    out.push('\n');
    out
}

/// Replaces the citation key of a BibTeX record; returns text unchanged if it lacks a `@type{key,` header.
fn with_cite_key(bibtex: &str, key: &str) -> String {
    let parts = bibtex
        .split_once('{')
        .and_then(|(kind, rest)| Some((kind, rest.split_once(',')?)));
    match parts {
        Some((kind, (existing, fields))) if existing.trim() != key => {
            format!("{kind}{{{key},{fields}")
        }
        _ => bibtex.to_string(),
    }
}

/// A `@misc` record from the source's metadata, or only a title when the reference has no source.
fn misc_entry(key: &str, source: Option<&SourceEntry>, raw: &str, lock_hash: &str) -> String {
    let title = source.map_or(raw, |source| &source.key);
    let mut fields = vec![format!("title = {{{{{}}}}}", escape_bibtex_value(title))];
    if let Some(source) = source {
        if let Some(doi) = &source.doi {
            fields.push(format!("doi = {{{}}}", escape_bibtex_value(doi)));
        }
        if let Some(arxiv) = &source.arxiv {
            fields.push(format!("eprint = {{{}}}", escape_bibtex_value(arxiv)));
            fields.push("archivePrefix = {arXiv}".to_string());
        }
        if let Some(url) = source.url.as_ref().or(source.see_also.as_ref()) {
            fields.push(format!(
                "howpublished = {{\\url{{{}}}}}",
                escape_bibtex_url(url)
            ));
        }
    }
    fields.push(format!(
        "note = {{Referenced in hep-xsec lock {lock_hash}}}"
    ));
    format!("@misc{{{key},\n  {}\n}}", fields.join(",\n  "))
}

/// Inside `\url{...}` most characters must stay raw so the link works, but BibTeX must not see
/// unbalanced braces, and TeX must not see a bare `%` or `#`.
fn escape_bibtex_url(url: &str) -> String {
    let mut out = String::with_capacity(url.len());
    for ch in url.chars() {
        match ch {
            '%' => out.push_str("\\%"),
            '#' => out.push_str("\\#"),
            '\n' | '\r' => {}
            ch if ch.is_ascii() && !matches!(ch, '{' | '}') => out.push(ch),
            ch => {
                for byte in ch.encode_utf8(&mut [0; 4]).bytes() {
                    let _ = write!(out, "%{byte:02X}");
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lock::{LockPayload, LockedSample};

    #[test]
    fn bibtex_emits_real_and_fallback_entries_alphabetically() {
        let mut sources = BTreeMap::new();
        sources.insert(
            "Czakon:2013goa".to_string(),
            SourceEntry {
                key: "Czakon:2013goa".into(),
                doi: Some("10.1103/PhysRevLett.110.252004".into()),
                arxiv: Some("1303.6254".into()),
                url: None,
                see_also: None,
                bibtex: Some(
                    "@article{Czakon:2013goa,\n  author = {Czakon, Michal},\n  year = {2013}\n}"
                        .into(),
                ),
                kind: None,
                revision: None,
                accessed: None,
                license: None,
            },
        );
        sources.insert(
            "NoBib:2025".to_string(),
            SourceEntry {
                key: "NoBib:2025".into(),
                doi: Some("10.1000/test".into()),
                arxiv: Some("2501.00001".into()),
                url: Some("https://example.org/xsec".into()),
                see_also: None,
                bibtex: None,
                kind: None,
                revision: None,
                accessed: None,
                license: None,
            },
        );

        let mut samples = BTreeMap::new();
        samples.insert(
            "S1".to_string(),
            LockedSample {
                name: "S1".into(),
                dataset: None,
                campaign: None,
                sqrt_s_gev: 13600,
                process: None,
                order: None,
                exact_node: true,
                signed: false,
                params: BTreeMap::new(),
                xsec_pb: Some(100.0),
                generator_xsec_pb: None,
                factors: None,
                deferred_recipe: None,
                deferred_brackets: None,
                terms: Vec::new(),
                implied_k: None,
                unc: None,
                overridden: true,
                override_reason: Some("Manual update".into()),
                refs: vec![
                    "NoBib:2025".into(),
                    "Czakon:2013goa".into(),
                    "Audit log".into(),
                ],
            },
        );

        let lock = LockFile::from_payload(LockPayload {
            schema: "xsec-lock/0".into(),
            packs: BTreeMap::new(),
            samples,
            sources,
            suppressed_lints: Vec::new(),
        })
        .unwrap();

        let keys = cited_keys(&lock);
        assert_eq!(
            keys.iter().cloned().collect::<Vec<_>>(),
            vec!["Audit_log", "Czakon:2013goa", "NoBib:2025"]
        );

        let bib = export_bibtex(&lock);
        let pos_audit = bib.find("@misc{Audit_log,").unwrap();
        let pos_czakon = bib.find("@article{Czakon:2013goa,").unwrap();
        let pos_nobib = bib.find("@misc{NoBib:2025,").unwrap();
        assert!(pos_audit < pos_czakon && pos_czakon < pos_nobib);
        assert!(bib.contains("title = {{Audit log}}"));
        assert!(bib.contains("title = {{NoBib:2025}}"));
        assert!(bib.contains("eprint = {2501.00001}"));
        assert!(bib.contains("doi = {10.1000/test}"));
    }

    #[test]
    fn bibtex_keeps_raw_underscores_in_url_and_escapes_specials_braces_and_unicode() {
        let mut sources = BTreeMap::new();
        sources.insert(
            "UrlSource:2026".to_string(),
            SourceEntry {
                key: "Special \\ ^ ~ _ {unbalanced ℓ ⊗ g\u{0303} title".into(),
                doi: None,
                arxiv: None,
                url: Some("https://twiki.cern.ch/twiki/bin/view/LHCPhysics/CERNYellowReportPageAt13TeV_2026".into()),
                see_also: None,
                bibtex: None,
                kind: None,
                revision: None,
                accessed: None,
                license: None,
            },
        );
        let mut samples = BTreeMap::new();
        samples.insert(
            "S1".to_string(),
            LockedSample {
                name: "S1".into(),
                dataset: None,
                campaign: None,
                sqrt_s_gev: 13600,
                process: None,
                order: None,
                exact_node: true,
                signed: false,
                params: BTreeMap::new(),
                xsec_pb: Some(1.0),
                generator_xsec_pb: None,
                factors: None,
                deferred_recipe: None,
                deferred_brackets: None,
                terms: Vec::new(),
                implied_k: None,
                unc: None,
                overridden: false,
                override_reason: None,
                refs: vec!["UrlSource:2026".into()],
            },
        );
        let lock = LockFile::from_payload(LockPayload {
            schema: "xsec-lock/0".into(),
            packs: BTreeMap::new(),
            samples,
            sources,
            suppressed_lints: Vec::new(),
        })
        .unwrap();

        let bib = export_bibtex(&lock);
        assert!(bib.is_ascii(), "BibTeX output must be pure ASCII:\n{bib}");
        assert!(bib.contains(
            r"howpublished = {\url{https://twiki.cern.ch/twiki/bin/view/LHCPhysics/CERNYellowReportPageAt13TeV_2026}}"
        ));
        assert!(bib.contains(r"\textbackslash{}"));
        assert!(bib.contains(r"\textasciicircum{}"));
        assert!(bib.contains(r"\textasciitilde{}"));
        assert!(bib.contains(r"\textbraceleft{}"));
        assert!(!bib.contains(r"\{"));
        assert!(bib.contains(r"\_"));
        assert!(bib.contains(r"\ensuremath{\ell}"));
        assert!(bib.contains(r"\ensuremath{\otimes}"));
        assert!(bib.contains(r"\ensuremath{\tilde{g}}"));

        // Verify exact brace balance across the entire generated BibTeX document.
        let mut depth = 0i32;
        for ch in bib.chars() {
            if ch == '{' {
                depth += 1;
            } else if ch == '}' {
                depth -= 1;
                assert!(depth >= 0, "negative brace depth in BibTeX:\n{bib}");
            }
        }
        assert_eq!(depth, 0, "unbalanced braces in BibTeX:\n{bib}");
    }

    #[test]
    fn bibtex_guards_cite_key_collisions_instead_of_silently_overwriting() {
        let mut samples = BTreeMap::new();
        samples.insert(
            "S1".to_string(),
            LockedSample {
                name: "S1".into(),
                dataset: None,
                campaign: None,
                sqrt_s_gev: 13600,
                process: None,
                order: None,
                exact_node: true,
                signed: false,
                params: BTreeMap::new(),
                xsec_pb: Some(1.0),
                generator_xsec_pb: None,
                factors: None,
                deferred_recipe: None,
                deferred_brackets: None,
                terms: Vec::new(),
                implied_k: None,
                unc: None,
                overridden: true,
                override_reason: Some("collision test".into()),
                refs: vec!["Audit log".into(), "Audit;log".into()],
            },
        );
        let lock = LockFile::from_payload(LockPayload {
            schema: "xsec-lock/0".into(),
            packs: BTreeMap::new(),
            samples,
            sources: BTreeMap::new(),
            suppressed_lints: Vec::new(),
        })
        .unwrap();

        // Checked export explicitly errors on differing refs colliding to the same base key.
        assert!(matches!(
            export_bibtex_checked(&lock),
            Err(XsecError::ExportError(_))
        ));

        // Standard export disambiguates deterministically and matches cited_keys 1-to-1!
        let keys = cited_keys(&lock);
        assert_eq!(
            keys.iter().cloned().collect::<Vec<_>>(),
            vec!["Audit_log", "Audit_log_2"]
        );
        let bib = export_bibtex(&lock);
        assert!(bib.contains("@misc{Audit_log,"));
        assert!(bib.contains("@misc{Audit_log_2,"));
        assert!(bib.contains("title = {{Audit log}}"));
        assert!(bib.contains("title = {{Audit;log}}"));
    }
}
