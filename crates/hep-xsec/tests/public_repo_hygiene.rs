//! # Public Repository Hygiene, Licensing & Architecture Purity Suite
//!
//! Offline automated guardrails verifying that the public `hep-xsec` repository upholds every
//! open-source, licensing, footprint, privacy, memory-safety, and `wasm32` purity guarantee:
//!
//! 1. **Licenses & Attributions:** `LICENSES/{MIT,Apache-2.0,CC-BY-4.0}.txt` and `NOTICE` exist,
//!    are non-empty, and `NOTICE` explicitly attributes PDG, LHCHWG, and LHCTopWG.
//! 2. **Data Footprint Cap:** total uncompressed bytes under `crates/hep-xsec-data/{packs,provenance}`
//!    stay strictly below `1.5 MB` (`1,500,000` bytes).
//! 3. **Public Hygiene & Zero Internal Leakage:** scans fixtures, bundled packs, provenance
//!    ledgers, schemas, and public docs (strictly skipping `docs/internal/` and `target/`) to
//!    prove zero CMS-internal paths/strings (`/store/mc/`, `mcm_`, `cms-internal`) and zero
//!    private outreach email addresses, while ensuring `.gitignore` protects `docs/internal/`.
//! 4. **Memory Safety (`#![forbid(unsafe_code)]`):** verifies every Rust crate root enforces
//!    `#![forbid(unsafe_code)]` and zero `unsafe` blocks/items exist anywhere under `crates/`,
//!    `xtask/`, or `python/src/`.
//! 5. **`wasm32` Library Purity:** verifies zero `std::fs`, `std::time::SystemTime`, or
//!    `std::net` usage anywhere inside `crates/hep-xsec/src/` library modules (excluding `src/bin/`).

use std::fs;
use std::path::{Path, PathBuf};

/// Hard uncompressed footprint cap for `crates/hep-xsec-data/{packs,provenance}`.
const MAX_DATA_BYTES: u64 = 1_500_000;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/ directory")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn collect_files_skipping(dir: &Path, skip_dirs: &[&str]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if !dir.exists() {
        return out;
    }
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", dir.display()))
        .map(|r| r.unwrap().path())
        .collect();
    entries.sort();

    for path in entries {
        if path.is_dir() {
            let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if skip_dirs.contains(&name) {
                continue;
            }
            out.extend(collect_files_skipping(&path, skip_dirs));
        } else if path.is_file() {
            out.push(path);
        }
    }
    out
}

/// Detect email addresses like `user@domain.tld` (with >= 2 ASCII letters in the TLD) while
/// ignoring pack editions (`lhc-top@2026.12`, `lhc-higgs-wg@yr4`), BibTeX (`@article{`), and
/// generator names (`aMC@NLO`).
fn find_email_like_token(text: &str) -> Option<String> {
    for raw_tok in text.split_whitespace() {
        let tok = raw_tok.trim_matches(|c: char| {
            matches!(
                c,
                '<' | '>' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | ':' | '"' | '\'' | '`'
            )
        });
        let Some((local, domain)) = tok.split_once('@') else {
            continue;
        };
        if local.is_empty() || domain.is_empty() || domain.contains('@') {
            continue;
        }
        // Ignore URLs with userinfo or paths like `https://...`
        if local.contains("://") || domain.contains('/') {
            continue;
        }
        let local_ok = local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'));
        if !local_ok {
            continue;
        }
        let Some((host, tld)) = domain.rsplit_once('.') else {
            continue;
        };
        let host_ok = !host.is_empty()
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
        let tld_ok = tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic());
        if host_ok && tld_ok {
            return Some(tok.to_string());
        }
    }
    None
}

/// Strip single-line `//` comments and quoted string literals from a Rust line before scanning for
/// `unsafe` tokens, preventing false positives on doc comments or error messages.
fn strip_line_comment_and_strings(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut in_str = false;
    while i < bytes.len() {
        if !in_str && i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            break;
        }
        if bytes[i] == b'"' {
            if in_str {
                // Count preceding backslashes to handle escaped quotes.
                let mut bs = 0;
                let mut j = i;
                while j > 0 && bytes[j - 1] == b'\\' {
                    bs += 1;
                    j -= 1;
                }
                if bs % 2 == 0 {
                    in_str = false;
                }
            } else {
                in_str = true;
            }
            out.push(' ');
            i += 1;
            continue;
        }
        if !in_str {
            out.push(bytes[i] as char);
        }
        i += 1;
    }
    out
}

#[test]
fn licenses_and_notice_exist_and_attribute_primary_working_groups() {
    let root = workspace_root();

    for (rel, min_bytes) in [
        ("LICENSES/MIT.txt", 500usize),
        ("LICENSES/Apache-2.0.txt", 10_000usize),
        ("LICENSES/CC-BY-4.0.txt", 15_000usize),
    ] {
        let p = root.join(rel);
        assert!(p.is_file(), "required license file missing: {rel}");
        let content = fs::read_to_string(&p).unwrap();
        assert!(
            content.len() > min_bytes,
            "license file {rel} looks truncated ({} bytes, expected > {min_bytes} bytes full legal text)",
            content.len()
        );
    }

    let notice_path = root.join("NOTICE");
    assert!(notice_path.is_file(), "NOTICE file must exist at repo root");
    let notice = fs::read_to_string(&notice_path).unwrap();
    assert!(!notice.trim().is_empty(), "NOTICE must be non-empty");
    assert!(
        notice.contains("Particle Data Group") && notice.contains("PDG") && notice.contains("2026"),
        "NOTICE must attribute Particle Data Group (PDG 2026)"
    );
    assert!(
        notice.contains("LHC Higgs") && notice.contains("LHCHWG"),
        "NOTICE must attribute LHC Higgs Working Group (LHCHWG)"
    );
    assert!(
        notice.contains("Report 5") && notice.contains("arXiv:2611.26281"),
        "NOTICE must attribute LHCHWG Report 5 (arXiv:2611.26281)"
    );
    assert!(
        notice.contains("LHC Top") && notice.contains("LHCTopWG"),
        "NOTICE must attribute LHC Top Working Group (LHCTopWG)"
    );
    assert!(
        notice.contains("ATL-PHYS-PUB-2025-035"),
        "NOTICE must attribute single-top report ATL-PHYS-PUB-2025-035"
    );
    assert!(
        notice.contains("Buonocore:2023ljm"),
        "NOTICE must attribute Buonocore:2023ljm (ttW)"
    );
    assert!(
        notice.contains("vanBeekveld:2025ghw"),
        "NOTICE must attribute vanBeekveld:2025ghw (tttt)"
    );
}

#[test]
fn hep_xsec_data_uncompressed_footprint_stays_under_1_5_mb() {
    let root = workspace_root();
    let data_root = root.join("crates/hep-xsec-data");
    let mut total_bytes = 0u64;

    for sub in ["packs", "provenance"] {
        let dir = data_root.join(sub);
        assert!(dir.is_dir(), "expected directory {}", dir.display());
        for file in collect_files_skipping(&dir, &["target"]) {
            total_bytes += fs::metadata(&file).unwrap().len();
        }
    }

    assert!(total_bytes > 0, "bundled data footprint must be non-zero");
    assert!(
        total_bytes < MAX_DATA_BYTES,
        "crates/hep-xsec-data uncompressed packs + provenance footprint ({total_bytes} bytes) exceeds 1.5 MB ({MAX_DATA_BYTES} bytes) cap"
    );
}

#[test]
fn public_fixtures_packs_provenance_and_docs_contain_zero_internal_strings_or_private_emails() {
    let root = workspace_root();

    // 1. `.gitignore` MUST keep `docs/internal/` untracked.
    let gitignore = fs::read_to_string(root.join(".gitignore")).expect(".gitignore must exist");
    assert!(
        gitignore.lines().any(|l| l.trim() == "docs/internal/"),
        ".gitignore must explicitly ignore 'docs/internal/'"
    );

    // 2. Scan all public fixtures, packs, provenance ledgers, schemas, and public docs
    //    (STRICTLY skipping `docs/internal/` and `target/`).
    let mut files_to_scan: Vec<PathBuf> = Vec::new();
    for rel_dir in [
        "crates/hep-xsec/tests/fixtures",
        "crates/hep-xsec-data/packs",
        "crates/hep-xsec-data/provenance",
        "docs",
        "schemas",
    ] {
        files_to_scan.extend(collect_files_skipping(
            &root.join(rel_dir),
            &["internal", "target"],
        ));
    }
    for rel_file in [
        "README.md",
        "NOTICE",
        "CHANGELOG.md",
        "CITATION.cff",
        "python/README.md",
    ] {
        let p = root.join(rel_file);
        if p.is_file() {
            files_to_scan.push(p);
        }
    }

    assert!(
        !files_to_scan.is_empty(),
        "expected public files to scan for repo hygiene"
    );

    // Construct forbidden tokens cleanly so this test file itself stays hygiene-clean.
    let forbidden_literals = [
        concat!("/store", "/mc/"),
        concat!("mcm", "_"),
        concat!("cms-", "internal"),
    ];

    for path in files_to_scan {
        let rel = path.strip_prefix(&root).unwrap_or(&path);
        // Double-check we never scan anything under `docs/internal/`.
        assert!(
            !rel.starts_with("docs/internal"),
            "hygiene scanner must skip docs/internal/"
        );

        let content = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", rel.display()));
        let lower = content.to_ascii_lowercase();

        for needle in forbidden_literals {
            assert!(
                !lower.contains(needle),
                "forbidden internal string '{needle}' found in public asset {}",
                rel.display()
            );
        }

        if let Some(email) = find_email_like_token(&content) {
            panic!(
                "unexpected email address '{email}' found in public asset {}",
                rel.display()
            );
        }
    }

    // Also scan Rust and Python test suites for CMS-internal paths/strings (excluding this hygiene
    // file itself; note `public_import_xsdb.rs` legitimately tests the `mcm_prepid` schema field).
    let test_forbidden = [concat!("/store", "/mc/"), concat!("cms-", "internal")];
    let mut test_files = Vec::new();
    test_files.extend(collect_files_skipping(
        &root.join("crates/hep-xsec/tests"),
        &["internal", "target"],
    ));
    test_files.extend(collect_files_skipping(
        &root.join("python/tests"),
        &["__pycache__", "target"],
    ));
    for path in test_files {
        if path.file_name().and_then(|s| s.to_str()) == Some("public_repo_hygiene.rs") {
            continue;
        }
        if !matches!(path.extension().and_then(|s| s.to_str()), Some("rs" | "py")) {
            continue;
        }
        let rel = path.strip_prefix(&root).unwrap_or(&path);
        let content = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", rel.display()));
        let lower = content.to_ascii_lowercase();
        for needle in test_forbidden {
            assert!(
                !lower.contains(needle),
                "forbidden internal string '{needle}' found in test file {}",
                rel.display()
            );
        }
    }
}

/// Return true if `haystack` contains `needle` starting at an identifier word boundary
/// (i.e. not immediately preceded by an ASCII alphanumeric character or `_`).
fn contains_at_word_boundary(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut offset = 0usize;
    while let Some(rel) = haystack[offset..].find(needle) {
        let start = offset + rel;
        let preceded_by_ident =
            start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
        if !preceded_by_ident {
            return true;
        }
        offset = start + 1;
    }
    false
}

#[test]
fn zero_unsafe_code_across_all_rust_crates_xtask_and_python_bindings() {
    let root = workspace_root();

    // Every workspace crate root (and CLI binary + Python extension) must declare `#![forbid(unsafe_code)]`.
    for crate_root in [
        "crates/hep-xsec/src/lib.rs",
        "crates/hep-xsec/src/bin/hep-xsec.rs",
        "crates/hep-xsec-data/src/lib.rs",
        "xtask/src/main.rs",
        "python/src/lib.rs",
    ] {
        let content = fs::read_to_string(root.join(crate_root)).unwrap();
        assert!(
            content.contains("#![forbid(unsafe_code)]"),
            "{crate_root} must declare #![forbid(unsafe_code)]"
        );
    }

    // Scan every `.rs` file under `crates/`, `xtask/`, and `python/src/` for any unsafe construct.
    let forbidden_patterns = [
        concat!("un", "safe {"),
        concat!("un", "safe\t{"),
        concat!("un", "safe fn "),
        concat!("un", "safe trait "),
        concat!("un", "safe impl "),
        concat!("un", "safe extern "),
        concat!("allow(un", "safe_code)"),
    ];

    let mut rs_files = Vec::new();
    for dir in ["crates", "xtask", "python/src"] {
        for f in collect_files_skipping(&root.join(dir), &["target"]) {
            if f.extension().and_then(|e| e.to_str()) == Some("rs") {
                rs_files.push(f);
            }
        }
    }
    assert!(!rs_files.is_empty());

    for path in rs_files {
        let rel = path.strip_prefix(&root).unwrap_or(&path);
        let content = fs::read_to_string(&path).unwrap();
        for (idx, line) in content.lines().enumerate() {
            let code = strip_line_comment_and_strings(line);
            for pat in forbidden_patterns {
                assert!(
                    !contains_at_word_boundary(&code, pat),
                    "forbidden unsafe construct '{pat}' found at {}:{}",
                    rel.display(),
                    idx + 1
                );
            }
        }
    }
}

#[test]
fn hep_xsec_library_modules_contain_zero_fs_wallclock_or_network_calls() {
    let root = workspace_root();
    let lib_src = root.join("crates/hep-xsec/src");

    // Collect every core library `.rs` file under `crates/hep-xsec/src/`, excluding `src/bin/`
    // and `src/cli.rs` (which is gated strictly behind `#[cfg(feature = "cli")]`; core library
    // wasm32 purity is independently verified by `cargo build --no-default-features --target wasm32-unknown-unknown`).
    let lib_files: Vec<PathBuf> = collect_files_skipping(&lib_src, &["bin", "target"])
        .into_iter()
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("rs"))
        .filter(|p| p.file_name().and_then(|n| n.to_str()) != Some("cli.rs"))
        .collect();
    assert!(!lib_files.is_empty());

    // Explicitly verify every v0.2 library module is covered by this wasm32 purity scan.
    let scanned_rel: std::collections::BTreeSet<String> = lib_files
        .iter()
        .map(|p| {
            p.strip_prefix(&root)
                .unwrap_or(p)
                .to_string_lossy()
                .replace('\\', "/")
        })
        .collect();
    for required_v02_mod in [
        "crates/hep-xsec/src/ledger.rs",
        "crates/hep-xsec/src/reweight.rs",
        "crates/hep-xsec/src/export/correctionlib.rs",
        "crates/hep-xsec/src/export/combine.rs",
        "crates/hep-xsec/src/export/fig.rs",
    ] {
        assert!(
            scanned_rel.contains(required_v02_mod),
            "expected v0.2 library module '{required_v02_mod}' to be scanned for wasm32 purity"
        );
    }

    let forbidden_std = [
        concat!("std::", "fs"),
        concat!("std::time::", "SystemTime"),
        concat!("std::", "net"),
    ];

    for path in lib_files {
        let rel = path.strip_prefix(&root).unwrap_or(&path);
        let content = fs::read_to_string(&path).unwrap();
        for (idx, line) in content.lines().enumerate() {
            let code = strip_line_comment_and_strings(line);
            for pat in forbidden_std {
                assert!(
                    !code.contains(pat),
                    "non-wasm32 host API '{pat}' found in library module {}:{}",
                    rel.display(),
                    idx + 1
                );
            }
        }
    }
}

#[test]
fn v02_release_metadata_and_ledger_schema_exist_and_pass_hygiene() {
    let root = workspace_root();
    let forbidden_literals = [
        concat!("/store", "/mc/"),
        concat!("mcm", "_"),
        concat!("cms-", "internal"),
    ];

    for (rel, expected_schema) in [
        ("schemas/xsec-pack-0.schema.json", "xsec-pack/0"),
        ("schemas/xsec-analysis-0.schema.json", "xsec-analysis/0"),
        ("schemas/xsec-lock-0.schema.json", "xsec-lock/0"),
        ("schemas/xsec-export-0.schema.json", "xsec-export/0"),
        ("schemas/xsec-ledger-0.schema.json", "xsec-ledger/0"),
        ("schemas/xsec-reweight-0.schema.json", "xsec-reweight/0"),
    ] {
        let path = root.join(rel);
        assert!(path.is_file(), "required schema asset missing: {rel}");
        let content =
            fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        assert!(
            !content.trim().is_empty(),
            "required schema asset is empty: {rel}"
        );
        let lower = content.to_ascii_lowercase();
        for needle in forbidden_literals {
            assert!(
                !lower.contains(needle),
                "forbidden internal string '{needle}' found in {rel}"
            );
        }
        if let Some(email) = find_email_like_token(&content) {
            panic!("unexpected email address '{email}' found in {rel}");
        }
        let val: serde_json::Value = serde_json::from_str(&content)
            .unwrap_or_else(|e| panic!("{rel} must be valid JSON: {e}"));
        assert!(
            val.is_object() && content.contains(expected_schema),
            "{rel} must define the {expected_schema} schema"
        );
    }

    for rel in ["CHANGELOG.md", "CITATION.cff"] {
        let path = root.join(rel);
        assert!(path.is_file(), "required release asset missing: {rel}");
        let content =
            fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        assert!(
            !content.trim().is_empty(),
            "required release asset is empty: {rel}"
        );

        let lower = content.to_ascii_lowercase();
        for needle in forbidden_literals {
            assert!(
                !lower.contains(needle),
                "forbidden internal string '{needle}' found in {rel}"
            );
        }
        if let Some(email) = find_email_like_token(&content) {
            panic!("unexpected email address '{email}' found in {rel}");
        }
    }

    let changelog = fs::read_to_string(root.join("CHANGELOG.md")).unwrap();
    assert!(
        changelog.contains("## [0.2.0]"),
        "CHANGELOG.md must document release 0.2.0"
    );

    let citation = fs::read_to_string(root.join("CITATION.cff")).unwrap();
    let has_expected_ver = citation.lines().any(|line| {
        let t = line.trim();
        matches!(
            t,
            "version: 0.2.0"
                | "version: \"0.2.0\""
                | "version: 0.3.0"
                | "version: \"0.3.0\""
                | "version: 0.3.1"
                | "version: \"0.3.1\""
        )
    });
    assert!(
        citation.contains("cff-version: 1.2.0") && has_expected_ver,
        "CITATION.cff must declare CFF 1.2.0 and a valid release version"
    );
}

#[test]
fn workflows_and_python_packaging_exclude_unsupported_313t_and_315_classifier() {
    let root = workspace_root();
    let forbidden_313t = [concat!("3.13", "t"), concat!("cp313", "t")];

    for rel in [
        ".github/workflows/ci.yml",
        ".github/workflows/release.yml",
        "python/README.md",
    ] {
        let content = fs::read_to_string(root.join(rel))
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        for tok in forbidden_313t {
            assert!(
                !content.contains(tok),
                "{rel} must not reference unsupported free-threaded Python '{tok}' (PyO3 0.30.1 requires 3.14t+)"
            );
        }
    }

    let pyproject = fs::read_to_string(root.join("python/pyproject.toml")).unwrap();
    assert!(
        !pyproject.contains("Programming Language :: Python :: 3.15"),
        "python/pyproject.toml must not claim untested Python 3.15 classifier"
    );

    let release_yml = fs::read_to_string(root.join(".github/workflows/release.yml")).unwrap();
    let release_lower = release_yml.to_ascii_lowercase();
    assert!(
        !release_lower.contains("testpypi") && !release_lower.contains("test.pypi.org"),
        ".github/workflows/release.yml must publish directly without TestPyPI references"
    );
}
