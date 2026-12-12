use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::error::{Result, XsecError};
use crate::export::latex::escape_latex;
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

#[derive(Debug, Clone, PartialEq, Eq)]
enum ResolvedBibIdentity<'a> {
    Source(&'a SourceEntry),
    Literal(&'a str),
}

fn bib_identity<'a>(lock: &'a LockFile, raw: &'a str, base_key: &str) -> ResolvedBibIdentity<'a> {
    if let Some(src) = lock
        .payload
        .sources
        .get(raw)
        .or_else(|| lock.payload.sources.get(base_key))
    {
        ResolvedBibIdentity::Source(src)
    } else {
        ResolvedBibIdentity::Literal(raw)
    }
}

/// Deterministic mapping from every trimmed raw reference string in `lock` to its final unique
/// BibTeX citation key.
///
/// Identical resolved source entries sharing a base key collapse cleanly to one key; distinct
/// differing entries whose raw references sanitize to the same base key are disambiguated with
/// deterministic `_2`, `_3`, ... suffixes instead of silently overwriting one another.
pub(crate) fn resolve_cite_key_map(lock: &LockFile) -> BTreeMap<String, String> {
    let mut raw_refs: BTreeSet<&str> = BTreeSet::new();
    for sample in lock.payload.samples.values() {
        for r in &sample.refs {
            let trimmed = r.trim();
            if !trimmed.is_empty() {
                raw_refs.insert(trimmed);
            }
        }
    }

    let mut by_base: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for raw in raw_refs {
        by_base.entry(bibtex_cite_key(raw)).or_default().push(raw);
    }

    let mut used_keys: BTreeSet<String> = BTreeSet::new();
    let mut map: BTreeMap<String, String> = BTreeMap::new();

    for (base_key, raws) in by_base {
        let mut groups: Vec<(ResolvedBibIdentity<'_>, Vec<&str>)> = Vec::new();
        for raw in raws {
            let id = bib_identity(lock, raw, &base_key);
            if let Some((_, members)) = groups.iter_mut().find(|(existing, _)| *existing == id) {
                members.push(raw);
            } else {
                groups.push((id, vec![raw]));
            }
        }

        for (_, members) in groups {
            let assigned = if used_keys.insert(base_key.clone()) {
                base_key.clone()
            } else {
                let mut suffix = 2usize;
                loop {
                    let cand = format!("{base_key}_{suffix}");
                    if used_keys.insert(cand.clone()) {
                        break cand;
                    }
                    suffix += 1;
                }
            };
            for raw in members {
                map.insert(raw.to_string(), assigned.clone());
            }
        }
    }

    map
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
    let mut by_base: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for sample in lock.payload.samples.values() {
        for r in &sample.refs {
            let trimmed = r.trim();
            if trimmed.is_empty() {
                continue;
            }
            let list = by_base.entry(bibtex_cite_key(trimmed)).or_default();
            if !list.contains(&trimmed) {
                list.push(trimmed);
            }
        }
    }

    for (base_key, raws) in &by_base {
        if raws.len() <= 1 {
            continue;
        }
        let first_id = bib_identity(lock, raws[0], base_key);
        for other in &raws[1..] {
            if bib_identity(lock, other, base_key) != first_id {
                return Err(XsecError::ExportError(format!(
                    "BibTeX cite-key collision on '{base_key}': differing references '{}' and '{}' sanitize to the same key",
                    raws[0], other
                )));
            }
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
    let key_map = resolve_cite_key_map(lock);
    let mut by_cite_key: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for sample in lock.payload.samples.values() {
        for r in &sample.refs {
            let trimmed = r.trim();
            if trimmed.is_empty() {
                continue;
            }
            let key = key_map
                .get(trimmed)
                .cloned()
                .unwrap_or_else(|| bibtex_cite_key(trimmed));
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
    let _ = writeln!(
        &mut out,
        "  title = {{{{{}}}}},",
        escape_bibtex_value(&src.key)
    );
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
        "@misc{{{cite_key},\n  title = {{{{{}}}}},\n  note = {{Referenced in hep-xsec lock {short8}}}\n}}",
        escape_bibtex_value(raw_label)
    )
}

fn escape_bibtex_url(url: &str) -> String {
    // Inside verbatim `\url{...}`, underscores, ampersands, tildes, etc. must stay raw
    // so clickable URLs are preserved; percent-encode braces (so BibTeX never sees
    // unbalanced `{`/`}` tokens) and any non-ASCII UTF-8 bytes, and escape TeX `%`/`#`.
    let mut out = String::with_capacity(url.len());
    for ch in url.chars() {
        match ch {
            '{' => out.push_str("%7B"),
            '}' => out.push_str("%7D"),
            '%' => out.push_str("\\%"),
            '#' => out.push_str("\\#"),
            '\n' | '\r' => {}
            c if !c.is_ascii() => {
                let mut buf = [0u8; 4];
                for b in c.encode_utf8(&mut buf).as_bytes() {
                    let _ = write!(&mut out, "%{:02X}", b);
                }
            }
            c => out.push(c),
        }
    }
    out
}

fn escape_bibtex_value(s: &str) -> String {
    // Escape ASCII LaTeX specials using brace-balanced macros (`\textbraceleft{}` /
    // `\textbraceright{}` instead of raw `\{`/`\}`, which BibTeX counts as unbalanced
    // field delimiters), and map all non-ASCII Unicode (including combining accents)
    // to pure-ASCII balanced `\ensuremath{...}` / `\texttt{U+XXXX}` via `escape_latex`.
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if matches!(
            chars.peek().copied(),
            Some('\u{0302}' | '\u{0303}' | '\u{0304}')
        ) {
            let comb = chars.next().unwrap();
            let mut pair = String::with_capacity(8);
            pair.push(ch);
            pair.push(comb);
            out.push_str(&escape_latex(&pair));
            continue;
        }
        match ch {
            '\\' => out.push_str("\\textbackslash{}"),
            '{' => out.push_str("\\textbraceleft{}"),
            '}' => out.push_str("\\textbraceright{}"),
            '%' => out.push_str("\\%"),
            '&' => out.push_str("\\&"),
            '#' => out.push_str("\\#"),
            '$' => out.push_str("\\$"),
            '_' => out.push_str("\\_"),
            '^' => out.push_str("\\textasciicircum{}"),
            '~' => out.push_str("\\textasciitilde{}"),
            '\n' | '\r' => out.push(' '),
            c if !c.is_ascii() => {
                let mut buf = [0u8; 4];
                out.push_str(&escape_latex(c.encode_utf8(&mut buf)));
            }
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
