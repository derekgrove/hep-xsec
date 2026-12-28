use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::Write as _;
use std::fs;

use hep_xsec::process::BranchingRatioGrid;
use hep_xsec::{ChargeConjugate, EntryOrigin, EwTreatment, SourceKind};

use crate::verify::{process_grid_desc, repo_root, run_verification, MAX_DATA_BYTES};

pub fn write_verification_report() -> Result<String, Box<dyn Error>> {
    let summary = run_verification()?;
    let root = repo_root()?;
    let docs_dir = root.join("docs");
    fs::create_dir_all(&docs_dir)?;

    let mut md = String::new();
    writeln!(md, "# hep-xsec Verification & Provenance Report")?;
    writeln!(md)?;
    writeln!(
        md,
        "This document is generated deterministically by `cargo run --locked --offline -p xtask -- verification-report`"
    )?;
    writeln!(
        md,
        "from the curated, immutable physics reference packs in `crates/hep-xsec-data/`"
    )?;
    writeln!(
        md,
        "and their 1-to-1 golden transcription & derivation ledgers (`provenance/golden_values.toml`, `provenance/golden_br.toml`)."
    )?;
    writeln!(md)?;

    // ------------------------------------------------------------------------
    // 1. Bundled Pack Summary
    // ------------------------------------------------------------------------
    let total_processes: usize = summary.packs.iter().map(|p| p.pack.processes.len()).sum();
    let total_brs: usize = summary
        .packs
        .iter()
        .map(|p| p.pack.branching_ratios.len())
        .sum();
    let total_csvs: usize = summary.packs.iter().map(|p| p.csv_count).sum();
    let total_sources: usize = summary.packs.iter().map(|p| p.pack.sources.len()).sum();

    writeln!(md, "## 1. Bundled Pack Inventory")?;
    writeln!(md)?;
    writeln!(
        md,
        "| Pack | Edition | License | Processes | Unique Slugs | BRs | CSV Tables | Uncompressed Bytes | Superseded By |"
    )?;
    writeln!(
        md,
        "| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | :--- |"
    )?;
    for ps in &summary.packs {
        let unique_slugs: BTreeSet<&str> = ps
            .pack
            .processes
            .iter()
            .map(|p| p.id.slug.as_str())
            .collect();
        let sup = ps.superseded_by.as_deref().unwrap_or("—");
        writeln!(
            md,
            "| `{}` | `{}` | `{}` | {} | {} | {} | {} | {} | {} |",
            ps.id,
            ps.edition,
            ps.license,
            ps.pack.processes.len(),
            unique_slugs.len(),
            ps.pack.branching_ratios.len(),
            ps.csv_count,
            ps.pack_bytes,
            sup
        )?;
    }
    writeln!(md)?;
    writeln!(
        md,
        "- **Totals:** {} bundled packs, {} bibliographic sources, {} process records, {} branching ratios, {} CSV tables.",
        summary.packs.len(),
        total_sources,
        total_processes,
        total_brs,
        total_csvs
    )?;
    writeln!(
        md,
        "- **Uncompressed footprint:** `packs/` = {} bytes, `provenance/` = {} bytes, **total = {} bytes ({:.1} KB)** — well under the `{}` byte (1.5 MB) cap.",
        summary.packs_bytes,
        summary.provenance_bytes,
        summary.total_data_bytes,
        (summary.total_data_bytes as f64) / 1024.0,
        MAX_DATA_BYTES
    )?;
    writeln!(
        md,
        "- **Provenance ledger coverage:** **100% 1-to-1** across all {} bundled processes (`golden_values.toml`: {} `[[golden]]` + {} `[[golden_param]]` exact-node central + uncertainty checks) and all {} bundled branching ratios (`golden_br.toml`: {} `[[golden_br]]` exact central + uncertainty checks, with all derived entries explicitly tagged `derived = true` and recomputed from their declared inputs).",
        total_processes,
        summary.golden_process_count,
        summary.golden_param_count,
        total_brs,
        summary.golden_br_count
    )?;
    writeln!(
        md,
        "- **Scoped edition supersession (`ProcessesOnly` + `XS025`):** `lhc-higgs-wg@r5-2026` (LHCHWG Report 5, `arXiv:2611.26281` / `LHCHWG-2026-005`, `CC-BY-4.0`) is bundled and active alongside immutable `lhc-higgs-wg@yr4` and `lhc-higgs-wg@interim-2024`. Both legacy Higgs editions attach `supersession_scope = ProcessesOnly` outside their content SHA-256, so unpinned Higgs production lookups (e.g. `lhc-higgs-wg:ggf` at `13.0`, `13.6`, or `14.0` TeV) automatically resolve to `r5-2026` (emitting `XS025 EDITION_AUTO_RESOLVED` in `build_lock` and a one-time `XsecLintWarning` in Python), explicit `pack@edition:slug` pins always resolve to the pinned edition (emitting `XS017 STALE_PACK_EDITION` when targeting superseded production cross sections), and `lhc-higgs-wg:br_h_to_*` branching ratios resolve cleanly to `yr4` with zero `XS017` warnings."
    )?;
    writeln!(md)?;

    // ------------------------------------------------------------------------
    // 2. Licensing & Primary-Source Policy
    // ------------------------------------------------------------------------
    writeln!(md, "## 2. Licensing & Primary-Source Policy")?;
    writeln!(md)?;
    writeln!(
        md,
        "- **Honest per-pack and per-source licensing:** Every `[[source]]` carries explicit `kind` and `license` fields, and `xtask verify-packs` enforces that no pack may declare `CC-BY-4.0` if any entry cites a non-CC source."
    )?;
    writeln!(
        md,
        "  - `pdg-br@2026`, `lhc-top-rare@2025.05`, and `lhc-higgs-wg@r5-2026` are purely `CC-BY-4.0` (peer-reviewed open-access papers and CERN/arXiv reports: PDG 2024/2026, `Buonocore:2023ljm`, `vanBeekveld:2025ghw`, and LHCHWG Report 5 `arXiv:2611.26281` / `LHCHWG-2026-005`, transcribed verbatim from the `CC-BY-4.0` arXiv LaTeX tables)."
    )?;
    writeln!(
        md,
        "  - `lhc-top@2026.12` declares `LicenseRef-LHCTopWG-Mixed`: single-top cross sections come from `ATL-PHYS-PUB-2025-035` (CDS 2942746, `CC-BY-4.0`), while `ttbar` and `ttz` (`ttz_mt_scan`) come from LHCTopWG CERN TWiki summary tables (`LicenseRef-LHCTopWG-TWiki`, which carry no explicit Creative Commons license) with theory papers cited in `method_refs`."
    )?;
    writeln!(
        md,
        "  - `lhc-higgs-wg@yr4` and `lhc-higgs-wg@interim-2024` declare `LicenseRef-LHCHWG-Mixed`: published report tables come from `CERN-2017-002-M` and `LHCHWG-2024-001` (`CC-BY-4.0`), while TWiki-sourced entries (`twh` at 13 TeV and `ggzh` at 13.6 TeV) explicitly cite `LicenseRef-LHCHWG-TWiki` with `method_refs`."
    )?;
    writeln!(
        md,
        "- **Scoped supersession tracking (`XS017` & `XS025`):** Immutable `pack.toml` files do not hardcode `superseded_by`. Supersession of `lhc-higgs-wg@{{yr4,interim-2024}}` production cross sections by `lhc-higgs-wg@r5-2026 (LHCHWG Report 5, arXiv:2611.26281, production cross sections only)` is attached via `BundledPack` metadata (`SupersessionScope::ProcessesOnly`) strictly outside each pack's content SHA-256: unpinned production lookups auto-resolve to `r5-2026` (`XS025 EDITION_AUTO_RESOLVED`), pinned legacy production lookups emit `XS017 STALE_PACK_EDITION`, and YR4 Higgs branching-ratio lookups remain authoritative with zero `XS017` warnings."
    )?;
    writeln!(
        md,
        "- **100% entry provenance & BibTeX LaTeX hygiene:** Every bundled process and BR declares a structured `[origin]` (`transcribed` locator + printed string, or `derived` op + inputs verified by algebraic recomputation) and LaTeX `symbol`, and every BibTeX record is checked for zero unescaped bare `_` or `^` outside math mode (`$...$`)."
    )?;
    writeln!(
        md,
        "- **PDG extraction helper:** `xtask/scripts/extract_pdg_br.py` provides a maintenance helper for querying `pdg.connect()` or local CSV snapshots; PDG mode IDs and curated provenance locators are manually verified against PDG summary tables and checked against `provenance/golden_br.toml`."
    )?;
    writeln!(md)?;

    // ------------------------------------------------------------------------
    // 3. Per-Pack Citations, Inputs & Tables
    // ------------------------------------------------------------------------
    writeln!(md, "## 3. Per-Pack Verification & Primary Citations")?;
    writeln!(md)?;

    for ps in &summary.packs {
        writeln!(md, "### `{}@{}` (`{}`)", ps.id, ps.edition, ps.license)?;
        writeln!(md)?;
        if let Some(sup) = &ps.superseded_by {
            writeln!(
                md,
                "> Note: Marked `superseded_by = \"{sup}\"` on `BundledPack` metadata (triggers `XS017` info lint for production cross-section use only; BR-only use is unaffected)."
            )?;
            writeln!(md)?;
        }

        writeln!(md, "#### Sources & Per-Source Licensing")?;
        writeln!(md)?;
        writeln!(md, "| Key | Kind | License | DOI | arXiv | Reference URL |")?;
        writeln!(md, "| :--- | :--- | :--- | :--- | :--- | :--- |")?;
        for (key, src) in &ps.pack.sources {
            let kind = src.kind.map(source_kind_str).unwrap_or("—");
            let lic = src.license.as_deref().unwrap_or("—");
            let doi = src
                .doi
                .as_deref()
                .map(|d| format!("`{d}`"))
                .unwrap_or_else(|| "—".to_string());
            let arxiv = src
                .arxiv
                .as_deref()
                .map(|a| format!("`arXiv:{a}`"))
                .unwrap_or_else(|| "—".to_string());
            let url = src
                .url
                .as_deref()
                .or(src.see_also.as_deref())
                .unwrap_or("—");
            writeln!(
                md,
                "| `{key}` | `{kind}` | `{lic}` | {doi} | {arxiv} | {url} |"
            )?;
        }
        writeln!(md)?;

        if !ps.pack.processes.is_empty() {
            writeln!(
                md,
                "#### Cross-Section Processes ({})",
                ps.pack.processes.len()
            )?;
            writeln!(md)?;
            writeln!(
                md,
                "| Process | `sqrt(s)` [TeV] | Order | PDF Set | `m_top` [GeV] | CC | EW | Unit | Grid | Source | Provenance Table |"
            )?;
            writeln!(
                md,
                "| :--- | ---: | :--- | :--- | ---: | :--- | :--- | :--- | :--- | :--- | :--- |"
            )?;
            for proc in &ps.pack.processes {
                let pdf = proc.inputs.pdf.as_deref().unwrap_or("—");
                let mtop = proc
                    .inputs
                    .m_top
                    .map(|m| format!("{m:.1}"))
                    .unwrap_or_else(|| "—".to_string());
                let cc = match proc.cc {
                    ChargeConjugate::SelfConjugate => "self",
                    ChargeConjugate::Included => "included",
                    ChargeConjugate::Excluded => "excluded",
                    _ => "unknown",
                };
                let ew = match proc.ew {
                    EwTreatment::None => "none",
                    EwTreatment::IncludedMultiplicative => "incl:mult",
                    EwTreatment::IncludedAdditive => "incl:add",
                    _ => "unknown",
                };
                let nodes = process_grid_desc(&proc.grid);
                let tref = summary
                    .process_table_refs
                    .get(&(
                        ps.id.clone(),
                        ps.edition.clone(),
                        proc.id.to_string(),
                        proc.sqrt_s.gev(),
                    ))
                    .map(String::as_str)
                    .unwrap_or("—");
                writeln!(
                    md,
                    "| `{}` | {:.1} | {} | `{}` | {} | `{}` | `{}` | `{}` | {} | `{}` | {} |",
                    proc.id,
                    proc.sqrt_s.tev(),
                    proc.order.label,
                    pdf,
                    mtop,
                    cc,
                    ew,
                    proc.native_unit,
                    nodes,
                    proc.source,
                    tref
                )?;
            }
            writeln!(md)?;
        }

        if !ps.pack.branching_ratios.is_empty() {
            writeln!(
                md,
                "#### Branching Ratios ({})",
                ps.pack.branching_ratios.len()
            )?;
            writeln!(md)?;
            writeln!(
                md,
                "| Branching Ratio | Tag | Origin | Kind / Nodes | Source | Provenance Table |"
            )?;
            writeln!(md, "| :--- | :--- | :--- | :--- | :--- | :--- |")?;
            for br in &ps.pack.branching_ratios {
                let origin_tag = match br.origin.as_ref() {
                    Some(EntryOrigin::Transcribed { .. }) => "transcribed",
                    Some(EntryOrigin::Derived { .. }) => "derived",
                    Some(EntryOrigin::Imported { .. }) => "imported",
                    _ => "unknown",
                };
                let kind = match &br.value {
                    BranchingRatioGrid::Scalar { .. } => "scalar (1)".to_string(),
                    BranchingRatioGrid::Grid1D { axis, nodes_x, .. } => {
                        format!("1D `{}` ({} nodes)", axis.name, nodes_x.len())
                    }
                    _ => "other".to_string(),
                };
                let tref = summary
                    .br_table_refs
                    .get(&(ps.id.clone(), ps.edition.clone(), br.id.to_string()))
                    .map(String::as_str)
                    .unwrap_or("—");
                writeln!(
                    md,
                    "| `{}` | `{}` | `{}` | {} | `{}` | {} |",
                    br.id, br.br_source_tag, origin_tag, kind, br.source, tref
                )?;
            }
            writeln!(md)?;
        }
    }

    // ------------------------------------------------------------------------
    // 4. Primary-Source Transcription Notes
    // ------------------------------------------------------------------------
    writeln!(md, "## 4. Primary-Source Transcription & Audit Notes")?;
    writeln!(md)?;
    writeln!(
        md,
        "- **LHCTopWG vs. Rare Top split (`lhc-top@2026.12` & `lhc-top-rare@2025.05`):** Harmonised PDF4LHC21 (`m_top = 172.5 GeV`) LHCTopWG processes (`ttbar`, `single_top_tchan`, `single_top_schan`, `single_top_tw`, `ttz`, `ttz_mt_scan`) live in `lhc-top@2026.12` (`LicenseRef-LHCTopWG-Mixed`). Single-top cross sections are sourced directly to `ATL-PHYS-PUB-2025-035` (CDS 2942746, `CC-BY-4.0`, Tables 24/25, 38/39, 52/53); `ttbar` and `ttz` cite their LHCTopWG TWiki tables (`LicenseRef-LHCTopWG-TWiki`) with theory papers (`Czakon:2013goa`, `Czakon:2011xx`, `Ball:2022hsh`, `Kulesza:2018tqz`) in `method_refs`. Synthetic `ttbar_mt_scan` was removed because its `171.5`/`173.5 GeV` points were not printed in a table. Paper-sourced rare top predictions (`ttw` from `Buonocore:2023ljm` / `arXiv:2306.16311` Table I and `tttt` from `vanBeekveld:2025ghw` / `arXiv:2505.10381` Table 1) live in `lhc-top-rare@2025.05` (`CC-BY-4.0`)."
    )?;
    writeln!(
        md,
        "- **`ttbar` total uncertainty composition (`lhc-top@2026.12:ttbar`):** Default quadrature total combines `scale`, `pdf_alphas`, and `+/-1 GeV m_top` (`+4.5/-5.2%` vs. `+3.5/-4.4%` without `m_top`)."
    )?;
    writeln!(
        md,
        "- **LHCHWG Report 5 (`lhc-higgs-wg@r5-2026`, `CC-BY-4.0`):** All 10 primary inclusive Standard Model Higgs production modes (`ggf`, `vbf`, `wph`, `wmh`, `zh`, `tth`, `th_tchan`, `th_schan`, `twh`, `bbh`) at `13.0`, `13.6`, and `14.0` TeV (30 tables × 14 official mass nodes in `m_H ∈ [120, 130]` GeV including `125.00`, `125.09`, and `125.38` GeV) are transcribed verbatim from the `CC-BY-4.0` `arXiv:2611.26281` (`LHCHWG-2026-005`) LaTeX tables and cross-checked against the LHCHWG reference CSV. `ggf` (`pb`, Tables 14–16) uses `PDF4LHC21_40` with QED DGLAP evolution shift and `total_rule = \"given\"` with `thu` and `pdf_th` sharing `higgs_ggf_thu` (matching the printed `sqrt((delta_theory + delta_PDF-TH)^2 + delta_PDF^2 + delta_alphas^2)` formula within `<= 0.012%`). PDF correlation tags are split cleanly into `pdf_Higgs_gg` (`ggf`, `bbh`), `pdf_Higgs_qqbar` (`vbf`, `wph`, `wmh`, `zh`), and `pdf_Higgs_ttH` (`tth`, `th_tchan`, `th_schan`, `twh`). `bbh` (`pb`, Tables 83, 85, 84) uses re-evolved `PDF4LHC15_nnlo_mc` sets with explicit `m_b` (`higgs_bbh_mb`) uncertainty and linearly interpolated 13.6 TeV Table 85."
    )?;
    writeln!(
        md,
        "- **LHCHWG `ggF` `thu` column (`lhc-higgs-wg@{{yr4,interim-2024}}:ggf`):** Renamed from `scale` to `thu` (`higgs_ggf_thu`) because the tabulated `+4.6/-6.7%` band is the flat 100% $\\Delta\\text{{TH}}$ theory interval (scale + truncation + quark-mass + EW effects), distinct from the published Gaussian `±3.9%` pure QCD scale uncertainty."
    )?;
    writeln!(
        md,
        "- **LHCHWG `ZH`/`ggZH` overlap guard & `ttH` additive EW (`lhc-higgs-wg@{{yr4,interim-2024,r5-2026}}`):** Inclusive `zh` declares `includes = [\"subprocess:lhc-higgs-wg:ggzh\"]` so binding both inclusive `zh` and `ggzh` in one analysis scope automatically triggers `XS014 DATASET_OVERLAP_DOUBLE_COUNT`. `tth` declares `ew = \"included:additive\"`."
    )?;
    writeln!(
        md,
        "- **LHCHWG YR4 two-body BR total uncertainty prescription (`lhc-higgs-wg@yr4`):** Per CERN Yellow Report 4 (`arXiv:1610.07922`), parametric uncertainties (`PU(m_q)` and `PU(alpha_s)`) combine in quadrature and are added **linearly** to `THU` (`total = THU + sqrt(PU(m_q)^2 + PU(alpha_s)^2)`). All 7 two-body Higgs BR tables store exact YR4 `total_down`/`total_up` under `total_rule = \"given\"` while retaining `thu`, `pu_mq`, and `pu_alphas` columns for provenance breakdown."
    )?;
    writeln!(
        md,
        "- **LHCHWG YR4 four-lepton BR (`lhc-higgs-wg@yr4`):** Direct extraction from CERN YR4 gives `BR(H -> 4e) = 3.280e-5`, `BR(H -> 2e2mu) = 5.947e-5`, and `BR(H -> 4l, l=e,mu) = 1.251e-4` at `m_H = 125.09 GeV` (`2 * 3.280e-5 + 5.947e-5 = 1.2507e-4`)."
    )?;
    writeln!(
        md,
        "- **PDG 2026 branching ratios & derived convenience sums (`pdg-br@2026`):** `z_to_nunu` carries the exact PDG uncertainty `0.00055` (`(20.000 +/- 0.055)%`). Convenience sums (`w_to_lnu`, `z_to_emu`, `z_to_ll`, `tau_to_lnunu`, `tau_to_hadnu`) are explicitly marked `origin.kind = \"derived\"` and `derived = true` in `golden_br.toml`, and algebraically recomputed during verification. The SM assumption `t_to_wq = 1.0` was dropped; `t_to_wb = 0.957 +/- 0.034` carries an explicit locator warning that it is the PDG ratio `Gamma(W b) / Gamma(W q)`, not an absolute branching fraction."
    )?;
    writeln!(md)?;

    // ------------------------------------------------------------------------
    // 5. Draft 2020-12 JSON Schemas
    // ------------------------------------------------------------------------
    writeln!(md, "## 5. Draft 2020-12 JSON Schemas")?;
    writeln!(md)?;
    writeln!(
        md,
        "`schemas/` ships six canonically sorted Draft 2020-12 JSON Schemas generated and verified by `cargo run --locked --offline -p xtask -- generate-schemas --check`:"
    )?;
    writeln!(md)?;
    writeln!(md, "| Schema File | Format Tag | Scope |")?;
    writeln!(md, "| :--- | :--- | :--- |")?;
    writeln!(
        md,
        "| `schemas/xsec-pack-0.schema.json` | `xsec-pack/0` | Immutable physics cross-section and branching-ratio pack manifests (strict `deny_unknown_fields` + `x-*` extensions, `[origin]` provenance, per-source licensing). |"
    )?;
    writeln!(
        md,
        "| `schemas/xsec-analysis-0.schema.json` | `xsec-analysis/0` | Declarative analysis manifests (`xsec.toml`) with lint overrides (`XS001`..`XS025`, including `XS025` / `EDITION_AUTO_RESOLVED`), routing, families, compare-and-swap overrides, and inline suppressions. |"
    )?;
    writeln!(
        md,
        "| `schemas/xsec-lock-0.schema.json` | `xsec-lock/0` | Deterministic canonical SHA-256 lockfiles containing pinned pack digests, exact nodes, deferred off-node brackets/recipes, sources, and suppressed lints. |"
    )?;
    writeln!(
        md,
        "| `schemas/xsec-export-0.schema.json` | `xsec-export/0` | Flat resolved cross-section export tables for downstream analysis frameworks. |"
    )?;
    writeln!(
        md,
        "| `schemas/xsec-ledger-0.schema.json` | `xsec-ledger/0` | Dual-shape (`oneOf`) schema covering both declarative normalization ledger input manifests (`LedgerManifest`) and compiled SHA-256-pinned normalization ledgers (`NormLedger` with `LumiWeight`, `sum_gen_weights_sq`, `mc_stat_yield`, `mc_stat_rel`, `input_digest`, `total_mc_stat_yield`, `YieldShift`, `CorrelatedYieldShift`, and `SuppressedLint`). |"
    )?;
    writeln!(
        md,
        "| `schemas/xsec-reweight-0.schema.json` | `xsec-reweight/0` | Cryptographically pinned (`plan_sha256`) lock-to-lock and ledger-to-ledger reweight plans with `old_name` for `MatchMode::Dataset` alias renames, `ReskimReason` (including `input_digest_changed`), and self-verifying `Derivation` trees. |"
    )?;
    writeln!(md)?;

    // ------------------------------------------------------------------------
    // 6. Public Verification & Credibility Test Suites
    // ------------------------------------------------------------------------
    writeln!(md, "## 6. Public Verification & Credibility Test Suites")?;
    writeln!(md)?;
    writeln!(
        md,
        "In addition to unit tests and `phase0_invariants.rs`, `crates/hep-xsec/tests/` ships eight standalone public audit suites readable and runnable by any physicist or Analysis Review Committee (ARC) referee:"
    )?;
    writeln!(md)?;
    writeln!(md, "| Test Suite | Audit Coverage |")?;
    writeln!(md, "| :--- | :--- |")?;
    writeln!(
        md,
        "| `public_provenance_audit.rs` | Honest per-pack/per-source SPDX licenses, parseable LaTeX-clean BibTeX, explicit `pdf`/`m_top` inputs, 100% `[origin]`/`symbol` coverage, 1-to-1 bit-exact (`to_bits()`) golden central + uncertainty matching, Analysis Note LaTeX `\\caption` SHA-256 stamping, override & suppressed-lint footnotes, 1-to-1 `\\cite{{...}}` <-> `.bib` resolution, and clean JSON/CSV exports. |"
    )?;
    writeln!(
        md,
        "| `public_explain_provenance.rs` | Provenance and derivation verification (Phases 1 & 2): 100% bundled source/locator/printed-digit audit, self-checking `Derivation::recompute_value()` bit-identity across scalar, exact-node, off-node, `BR^2`, override, generator-anchored, and `Derivation::Sum` (`sum_processes`) samples, explicit PCHIP Fritsch–Carlson cubic Hermite slope/formula rendering, standalone lock `explain` without a registry, honest missing-locator reporting (zero fabrication), `pdflatex`-safe LaTeX & appendix blocks, and canonical text snapshots. |"
    )?;
    writeln!(
        md,
        "| `public_physics_verification.rs` | PDG W/Z/tau/`ttbar` BR closure & `+4.7%` LO `1/9` vs. `0.1086` bias proof, LHCHWG `W+H + W-H = WH` correlated linear scale sums, `~+10%` Pauli identical-fermion interference in `H -> 4e` vs `H -> 2e2mu`, YR4 smoothness/monotonicity & strict `m_h` enforcement, colored + EWKino PCHIP accuracy (`< 1%`), N-D `OutOfSupport` guards, and full importer round-trips (`pmg`, `genxsec`, `xsdb`, `susy-wg`). |"
    )?;
    writeln!(
        md,
        "| `public_bug_regressions.rs` | Hall-of-Fame LHC bug regression gallery: `1000x` HT-binned typos (`check_table_str` + `XS008`/`XS011`/`XS013`), `1,647x` missing Higgs BRs, `2x–10x` matched LHE `XSECUP` (`XS009`), double-counting matrix (`XS003`), stale/unused overrides (`XS006`/`XS007`), campaign prefix collisions, mixed PDF/`m_top` (`XS016`), asymmetric HH `lnN` non-symmetrization, canonical hash & `must_reskim`, plus `XS012`/`XS014` (`zh`+`ggzh` overlap)/`XS017`/`XS018`/`XS019`. |"
    )?;
    writeln!(
        md,
        "| `public_ledger_reweight.rs` | Normalization ledger (`xsec-ledger/0`) & safe reweighting (`xsec-reweight/0`) audit: exact yield closure (`sum_s w_lumi * sum_gen_weights == total_expected_yield`), `sum_gen_weights_sq` / `mc_stat_yield` / `mc_stat_rel` / `total_mc_stat_yield` and `explain_mc_stat`, negative-weight trap guards (`XS020` default-deny & `XS021` default-warn), Cauchy–Schwarz `n_eff <= n_events_raw` and `SignedInterference` policy enforcement, cross-sample correlated yield propagation, lock-digest/tamper verification, `input_digest` smart reweighting (`InputDigestChanged` hard block vs. safe `sum_gen_weights` fix), `MatchMode::Dataset` alias-rename pairing, and dual-registry `explain` trees. |"
    )?;
    writeln!(
        md,
        "| `public_ecosystem_exports.rs` | Ecosystem exporter & LaTeX Phase-2 audit: pure-Rust `correctionlib` schema v2 (`CorrectionSet`) JSON round-trips for locks, ledgers (with optional `mc_stat_rel`), and reweight plans, multi-era `hep-combine` / CMS Combine / `pyhf` datacards (`--era-bins`, `--process-map`, `--nuisance-only`, `CmsRun3`/`Lhchwg` presets, `--rename-nuisance`, plus env-gated live `hep-combine`/`hep-fig` consumer validation), `hep-fig` `curve1d` theory-band JSON specs, PDG Rule-354 LaTeX rounding + `--provenance-appendix` `\\cite{{...}}` consistency, and off-node `audit` table resolution. |"
    )?;
    writeln!(
        md,
        "| `public_adversarial_inputs.rs` | Hostile and malformed inputs: randomly damaged locks, ledgers, plans, manifests, CSV, JSON, SUSY-WG, XSDB, PMG, and GenXSecAnalyzer files never panic, any single changed value of a sealed document is detected, duplicate / `NaN` / infinite grid nodes and scattered N-D points are refused, PCHIP agrees with SciPy to `1e-12`, correlated shifts of opposite sign cancel, unit conversions report overflow and underflow, and the CLI refuses impossible arguments. |"
    )?;
    writeln!(
        md,
        "| `public_repo_hygiene.rs` | Full official `LICENSES/` + `NOTICE` primary working-group attributions, `< 1.5 MB` uncompressed data cap, zero internal strings or private emails across public assets and all 6 JSON schemas, `#![forbid(unsafe_code)]` with zero `unsafe` constructs across all Rust crates, and zero `std::fs`/`SystemTime`/`std::net` in `hep-xsec` core library modules (including `ledger`, `reweight`, and all exporters). |"
    )?;
    writeln!(md)?;

    // ------------------------------------------------------------------------
    // 7. Independent Reproducible Verification Commands
    // ------------------------------------------------------------------------
    writeln!(md, "## 7. Independent Verification Commands")?;
    writeln!(md)?;
    writeln!(
        md,
        "Any physicist or Analysis Review Committee (ARC) referee can independently reproduce every check with pinned `Cargo.lock` dependencies (run `cargo fetch --locked` once on a fresh clone if you want to pass `--offline` afterwards):"
    )?;
    writeln!(md)?;
    writeln!(md, "```bash")?;
    writeln!(
        md,
        "# 0. (Optional, once on a fresh clone) Pre-populate Cargo's cache for air-gapped runs:"
    )?;
    writeln!(md, "cargo fetch --locked")?;
    writeln!(md)?;
    writeln!(
        md,
        "# 1. Inspect tool build provenance, mounted packs, and per-pack SHA-256 digests:"
    )?;
    writeln!(md, "hep-xsec about")?;
    writeln!(md)?;
    writeln!(
        md,
        "# 2. Audit the complete mathematical derivation tree of any process, BR, lockfile, or ledger:"
    )?;
    writeln!(md, "hep-xsec explain lhc-top:ttbar --sqrt-s 13.6")?;
    writeln!(md, "hep-xsec explain pdg-br:w_to_lnu")?;
    writeln!(md, "hep-xsec explain xsec.lock.json --all")?;
    writeln!(md)?;
    writeln!(
        md,
        "# 3. Run all 8 flagship public verification & credibility suites (under 1 s):"
    )?;
    writeln!(md, "cargo test --locked -p hep-xsec --test 'public_*'")?;
    writeln!(md)?;
    writeln!(
        md,
        "# 4. Verify per-source licenses, BibTeX LaTeX hygiene, derived BR recomputation,"
    )?;
    writeln!(
        md,
        "#    1-to-1 golden central + uncertainty digits, and < 1.5 MB uncompressed budget:"
    )?;
    writeln!(md, "cargo run --locked -p xtask -- verify-packs")?;
    writeln!(md)?;
    writeln!(
        md,
        "# 5. Verify all 6 Draft 2020-12 JSON Schemas in schemas/ match the codebase:"
    )?;
    writeln!(
        md,
        "cargo run --locked -p xtask -- generate-schemas --check"
    )?;
    writeln!(md)?;
    writeln!(md, "# 6. Regenerate this verification & provenance report:")?;
    writeln!(md, "cargo run --locked -p xtask -- verification-report")?;
    writeln!(md)?;
    writeln!(
        md,
        "# 7. Run the complete workspace test suite (unit tests, Phase-0 invariants,"
    )?;
    writeln!(
        md,
        "#    all 8 public audit suites, xtask checks, and runnable Rust doctests):"
    )?;
    writeln!(md, "cargo test --locked --workspace --all-targets")?;
    writeln!(md, "cargo test --locked --doc --workspace")?;
    writeln!(md)?;
    writeln!(
        md,
        "# 8. Verify canonical lock & ledger determinism even under serde_json/preserve_order:"
    )?;
    writeln!(
        md,
        "cargo test --locked -p hep-xsec --features test-preserve-order"
    )?;
    writeln!(md)?;
    writeln!(
        md,
        "# 9. Verify pure wasm32 library compatibility, formatting, and zero clippy warnings:"
    )?;
    writeln!(
        md,
        "cargo build --locked -p hep-xsec --no-default-features --target wasm32-unknown-unknown"
    )?;
    writeln!(md, "cargo fmt --all -- --check")?;
    writeln!(
        md,
        "cargo clippy --locked --workspace --all-targets --all-features -- -D warnings"
    )?;
    writeln!(md, "```")?;

    let out_path = docs_dir.join("VERIFICATION.md");
    fs::write(&out_path, &md)?;
    Ok(out_path.display().to_string())
}

fn source_kind_str(kind: SourceKind) -> &'static str {
    match kind {
        SourceKind::Paper => "paper",
        SourceKind::Report => "report",
        SourceKind::Twiki => "twiki",
        SourceKind::Database => "database",
        SourceKind::GeneratorLog => "generator_log",
        SourceKind::Private => "private",
        _ => "other",
    }
}
