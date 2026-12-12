use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::lock::LockFile;
use crate::process::SourceEntry;

/// Convert a raw reference string into a valid, deterministic BibTeX citation key.
///
/// Standard bibliographic keys (e.g. `Czakon:2013goa`, `LHCHWG:2024interim`, `PDG:2026`)
/// are returned unchanged. Free-form override/generator source labels containing spaces
/// or punctuation are sanitized deterministically so every `\cite{...}` key in LaTeX
/// matches its `@...{key, ...}` record 1-to-1.
pub fn bibtex_cite_key(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "unknown_source".to_string();
    }
    let is_clean = trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-' | b'.' | b'+' | b'/'));
    if is_clean {
        return trimmed.to_string();
    }
    let mut out = String::with_capacity(trimmed.len());
    let mut prev_underscore = false;
    for ch in trimmed.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, ':' | '-' | '.' | '+' | '/') {
            out.push(ch);
            prev_underscore = false;
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        "unknown_source".to_string()
    } else {
        out
    }
}

/// Return the deterministic, alphabetically sorted set of BibTeX citation keys referenced
/// by all samples in `lock`.
pub fn cited_keys(lock: &LockFile) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    for sample in lock.payload.samples.values() {
        for r in &sample.refs {
            if !r.trim().is_empty() {
                keys.insert(bibtex_cite_key(r));
            }
        }
    }
    keys
}

/// Export deterministic, alphabetically sorted BibTeX entries for every citation key
/// referenced in `lock.payload.samples`.
///
/// Uses the authoritative `SourceEntry.bibtex` when present in `lock.payload.sources`,
/// synthesizes a structured `@misc` record from `SourceEntry` metadata (DOI/arXiv/URL)
/// when `bibtex` is absent, and emits a clean `@misc` record for custom literal/override
/// sources so zero `\cite{key}` references emitted by `export_table` are ever dangling.
pub fn export_bibtex(lock: &LockFile) -> String {
    let mut by_cite_key: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for sample in lock.payload.samples.values() {
        for r in &sample.refs {
            let trimmed = r.trim();
            if trimmed.is_empty() {
                continue;
            }
            let key = bibtex_cite_key(trimmed);
            let list = by_cite_key.entry(key).or_default();
            if !list.contains(&trimmed) {
                list.push(trimmed);
            }
        }
    }

    if by_cite_key.is_empty() {
        return String::new();
    }

    let short8: String = lock.lock_sha256.chars().take(8).collect();
    let mut entries = Vec::with_capacity(by_cite_key.len());

    for (cite_key, raw_refs) in by_cite_key {
        let matched_source = raw_refs
            .iter()
            .find_map(|raw| lock.payload.sources.get(*raw))
            .or_else(|| lock.payload.sources.get(&cite_key));

        if let Some(src) = matched_source {
            if let Some(bib) = &src.bibtex {
                let trimmed_bib = bib.trim();
                if !trimmed_bib.is_empty() {
                    entries.push(rewrite_bibtex_key_if_needed(trimmed_bib, &cite_key));
                    continue;
                }
            }
            entries.push(synthesize_source_misc(&cite_key, src, &short8));
        } else {
            let label = raw_refs.first().copied().unwrap_or(cite_key.as_str());
            entries.push(synthesize_literal_misc(&cite_key, label, &short8));
        }
    }

    let mut out = entries.join("\n\n");
    out.push('\n');
    out
}

fn rewrite_bibtex_key_if_needed(bibtex: &str, expected_key: &str) -> String {
    let Some(brace_pos) = bibtex.find('{') else {
        return bibtex.to_string();
    };
    let rest = &bibtex[brace_pos + 1..];
    let Some(comma_rel) = rest.find(',') else {
        return bibtex.to_string();
    };
    let existing_key = rest[..comma_rel].trim();
    if existing_key == expected_key {
        return bibtex.to_string();
    }
    format!(
        "{}{{{expected_key}{}",
        &bibtex[..brace_pos],
        &rest[comma_rel..]
    )
}

fn synthesize_source_misc(cite_key: &str, src: &SourceEntry, short8: &str) -> String {
    let mut out = String::new();
    let _ = writeln!(&mut out, "@misc{{{cite_key},");
    let _ = writeln!(&mut out, "  title = {{{}}},", escape_bibtex_value(&src.key));
    if let Some(doi) = &src.doi {
        let _ = writeln!(&mut out, "  doi = {{{}}},", escape_bibtex_value(doi));
    }
    if let Some(arxiv) = &src.arxiv {
        let _ = writeln!(&mut out, "  eprint = {{{}}},", escape_bibtex_value(arxiv));
        let _ = writeln!(&mut out, "  archivePrefix = {{arXiv}},");
    }
    if let Some(url) = src.url.as_deref().or(src.see_also.as_deref()) {
        let _ = writeln!(
            &mut out,
            "  howpublished = {{\\url{{{}}}}},",
            escape_bibtex_url(url)
        );
    }
    let _ = writeln!(
        &mut out,
        "  note = {{Referenced in hep-xsec lock {short8}}}"
    );
    out.push('}');
    out
}

fn synthesize_literal_misc(cite_key: &str, raw_label: &str, short8: &str) -> String {
    format!(
        "@misc{{{cite_key},\n  title = {{{}}},\n  note = {{Referenced in hep-xsec lock {short8}}}\n}}",
        escape_bibtex_value(raw_label)
    )
}

fn escape_bibtex_url(url: &str) -> String {
    // Inside verbatim `\url{...}`, underscores, ampersands, tildes, etc. must stay raw
    // so clickable URLs are preserved; only escape TeX comment/macro/brace breakers.
    let mut out = String::with_capacity(url.len());
    for ch in url.chars() {
        match ch {
            '{' => out.push_str("\\{"),
            '}' => out.push_str("\\}"),
            '%' => out.push_str("\\%"),
            '#' => out.push_str("\\#"),
            '\n' | '\r' => {}
            c => out.push(c),
        }
    }
    out
}

fn escape_bibtex_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\textbackslash{}"),
            '{' => out.push_str("\\{"),
            '}' => out.push_str("\\}"),
            '%' => out.push_str("\\%"),
            '&' => out.push_str("\\&"),
            '#' => out.push_str("\\#"),
            '$' => out.push_str("\\$"),
            '_' => out.push_str("\\_"),
            '^' => out.push_str("\\textasciicircum{}"),
            '~' => out.push_str("\\textasciitilde{}"),
            '\n' | '\r' => out.push(' '),
            c => out.push(c),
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
        assert!(bib.contains("eprint = {2501.00001}"));
        assert!(bib.contains("doi = {10.1000/test}"));
    }

    #[test]
    fn bibtex_keeps_raw_underscores_in_url_and_escapes_specials_in_values() {
        let mut sources = BTreeMap::new();
        sources.insert(
            "UrlSource:2026".to_string(),
            SourceEntry {
                key: r"Special \ ^ ~ _ title".into(),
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
        assert!(bib.contains(
            r"howpublished = {\url{https://twiki.cern.ch/twiki/bin/view/LHCPhysics/CERNYellowReportPageAt13TeV_2026}}"
        ));
        assert!(bib.contains(r"\textbackslash{}"));
        assert!(bib.contains(r"\textasciicircum{}"));
        assert!(bib.contains(r"\textasciitilde{}"));
        assert!(bib.contains(r"\_"));
    }
}
