use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::Write as _;
use std::fs;

use hep_xsec::process::BranchingRatioGrid;
use hep_xsec::{ChargeConjugate, EwTreatment};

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
        "This document is generated deterministically by `cargo run --offline -p xtask -- verification-report`"
    )?;
    writeln!(
        md,
        "from the curated, open-licensed (`CC-BY-4.0` / `CC0-1.0`) physics reference packs in"
    )?;
    writeln!(
        md,
        "`crates/hep-xsec-data/` and their 1-to-1 value-as-printed provenance ledgers."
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
        "- **Totals:** {} bundled packs, {} primary bibliographic sources, {} process records, {} branching ratios, {} CSV tables.",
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
        "- **Provenance ledger coverage:** **100% 1-to-1** across all {} bundled processes (`golden_values.toml`: {} `[[golden]]` + {} `[[golden_param]]` exact-node checks) and all {} bundled branching ratios (`golden_br.toml`: {} `[[golden_br]]` exact checks).",
        total_processes,
        summary.golden_process_count,
        summary.golden_param_count,
        total_brs,
        summary.golden_br_count
    )?;
    writeln!(md)?;

    // ------------------------------------------------------------------------
    // 2. Licensing & Scope Policy
    // ------------------------------------------------------------------------
    writeln!(md, "## 2. Licensing & Primary-Source Policy")?;
    writeln!(md)?;
    writeln!(
        md,
        "- Every bundled pack in `crates/hep-xsec-data` is strictly `CC-BY-4.0` or `CC0-1.0` and transcribed directly from primary open-access publications (PDG, CERN Yellow Report 4, LHCHWG-2024-001, and LHCTopWG / SCOAP3 primary papers)."
    )?;
    writeln!(
        md,
        "- No third-party aggregate databases or copyleft/unlicensed repositories are vendored."
    )?;
    writeln!(
        md,
        "- Multi-point Higgs mass grids (`m_H in [120, 130] GeV`) and top-mass scans tabulate **only** published working-group knots with zero extrapolation beyond published bounds."
    )?;
    writeln!(
        md,
        "- Reproducible PDG branching-ratio subset extraction is documented in `xtask/scripts/extract_pdg_br.py` (supporting both the official `pdg` Python API and local CSV snapshots)."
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
                "> Note: Marked `superseded_by = \"{sup}\"` (triggers `XS017` info lint when newer edition overlays are available)."
            )?;
            writeln!(md)?;
        }

        writeln!(md, "#### Primary Sources")?;
        writeln!(md)?;
        writeln!(md, "| Key | DOI | arXiv | Reference URL |")?;
        writeln!(md, "| :--- | :--- | :--- | :--- |")?;
        for (key, src) in &ps.pack.sources {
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
            writeln!(md, "| `{key}` | {doi} | {arxiv} | {url} |")?;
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
                "| Branching Ratio | Tag | Kind / Nodes | Source | Provenance Table |"
            )?;
            writeln!(md, "| :--- | :--- | :--- | :--- | :--- |")?;
            for br in &ps.pack.branching_ratios {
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
                    "| `{}` | `{}` | {} | `{}` | {} |",
                    br.id, br.br_source_tag, kind, br.source, tref
                )?;
            }
            writeln!(md)?;
        }
    }

    // ------------------------------------------------------------------------
    // 4. Primary-Source Verification Notes
    // ------------------------------------------------------------------------
    writeln!(md, "## 4. Primary-Source Transcription Notes")?;
    writeln!(md)?;
    writeln!(
        md,
        "- **LHCHWG YR4 two-body BR total uncertainty prescription (`lhc-higgs-wg@yr4`):** Per CERN Yellow Report 4 (`arXiv:1610.07922`), parametric uncertainties (`PU(m_q)` and `PU(alpha_s)`) combine in quadrature and are added **linearly** to `THU` (`total = THU + sqrt(PU(m_q)^2 + PU(alpha_s)^2)`). All 7 two-body Higgs BR tables store exact YR4 `total_down`/`total_up` under `total_rule = \"given\"` while retaining `thu`, `pu_mq`, and `pu_alphas` columns for provenance breakdown (giving `-2.16/+2.18%` for `H -> ZZ` at `m_H = 125.00 GeV`, matching `H -> 4e`'s `2.18%`)."
    )?;
    writeln!(
        md,
        "- **LHCHWG YR4 four-lepton BR (`lhc-higgs-wg@yr4`):** Direct extraction from the CERN YR4 branching-ratio tables (`CERNYellowReportPageBR`, `arXiv:1610.07922`) gives `BR(H -> 4e) = 3.280e-5`, `BR(H -> 2e2mu) = 5.947e-5`, and `BR(H -> 4l, l=e,mu) = 1.251e-4` at `m_H = 125.09 GeV` (`2 * 3.280e-5 + 5.947e-5 = 1.2507e-4`)."
    )?;
    writeln!(
        md,
        "- **LHCHWG VH scale correlation tags (`lhc-higgs-wg@{{yr4,interim-2024}}`):** `wh`, `wph`, and `wmh` share `\"higgs_wh_scale\"` (so `W+H + W-H = WH` adds linearly), while inclusive `zh` uses `\"higgs_zh_scale\"` so loop-induced `gg -> ZH` scale variations do not correlate 100% with Drell-Yan `qq -> WH`."
    )?;
    writeln!(
        md,
        "- **PDG 2026 tau & top BRs (`pdg-br@2026`):** W and Z boson branching ratios remain unchanged from PDG 2024 (`Phys. Rev. D 110, 030001 (2024)`), while top quark and tau lepton branching ratios reflect the PDG 2026 summary tables (`Int. J. Mod. Phys. A 41, 2630011 (2026)`, including `tau -> e nu nubar = 0.1785 +/- 0.0004` and `tau -> mu nu nubar = 0.1737 +/- 0.0004`)."
    )?;
    writeln!(
        md,
        "- **LHCTopWG single-top s-channel (`lhc-top@2022.07`):** Recorded to the full 3-decimal printed precision of `SingleTopNNLORef` (`11.073 pb` at 13 TeV; `11.778 pb` at 13.6 TeV)."
    )?;
    writeln!(
        md,
        "- **LHCTopWG four-top (`lhc-top@2022.07:tttt`):** Adopts the LHCTopWG `FourTopReferenceCrossSections` recommendation from van Beekveld et al., `JHEP 10 (2025) 209` (`arXiv:2505.10381`, SCOAP3 `CC-BY-4.0`, Table 1, `mu_0 = Q/2`): `10.16 fb (+15.7% / -14.8%)` at 13 TeV and `12.00 fb (+15.8% / -14.9%)` at 13.6 TeV."
    )?;
    writeln!(
        md,
        "- **Mixed input-scheme testability (`XS016`) & `ttW` PDF uncertainty:** `lhc-top:ttw` explicitly records its published input scheme (`NNPDF3.1-luxqed`, `m_top = 173.2 GeV`, `arXiv:2306.16311` / `PRL 131 (2023) 231901`), including scale (`±6.7%`), two-loop approximation (`±1.8%`), and PDF (`±1.8%`, `nnpdf31_luxqed`) uncertainties, distinct from the `PDF4LHC21_40_pdfas` / `m_top = 172.5 GeV` scheme of `ttbar`, single-top, and `ttz`."
    )?;
    writeln!(md)?;

    // ------------------------------------------------------------------------
    // 5. Public Verification & Credibility Test Suites
    // ------------------------------------------------------------------------
    writeln!(md, "## 5. Public Verification & Credibility Test Suites")?;
    writeln!(md)?;
    writeln!(
        md,
        "In addition to unit tests and `phase0_invariants.rs`, `crates/hep-xsec/tests/` ships four standalone public audit suites readable and runnable by any physicist or Analysis Review Committee (ARC) referee:"
    )?;
    writeln!(md)?;
    writeln!(md, "| Test Suite | Audit Coverage |")?;
    writeln!(md, "| :--- | :--- |")?;
    writeln!(
        md,
        "| `public_provenance_audit.rs` | 100% `CC-BY-4.0`/`CC0-1.0` licenses, parseable primary BibTeX + DOI/arXiv, explicit `pdf`/`m_top` inputs, 1-to-1 bit-exact (`to_bits()`) golden provenance matching, Analysis Note LaTeX `\\caption` SHA-256 stamping, override & suppressed-lint footnotes, 1-to-1 `\\cite{{...}}` <-> `.bib` resolution, and clean JSON/CSV exports. |"
    )?;
    writeln!(
        md,
        "| `public_physics_verification.rs` | PDG W/Z/tau/`ttbar` BR closure & `+4.7%` LO `1/9` vs. `0.1086` bias proof, LHCHWG `W+H + W-H = WH` correlated linear scale sums, `~+10%` Pauli identical-fermion interference in `H -> 4e` vs `H -> 2e2mu`, YR4 smoothness/monotonicity & strict `m_h` enforcement, colored + EWKino PCHIP accuracy (`< 1%`), N-D `OutOfSupport` guards, and full importer round-trips (`pmg`, `genxsec`, `xsdb`, `susy-wg`). |"
    )?;
    writeln!(
        md,
        "| `public_bug_regressions.rs` | Hall-of-Fame LHC bug regression gallery: `1000x` HT-binned typos (`check_table_str` + `XS008`/`XS011`/`XS013`), `1,647x` missing Higgs BRs, `2x–10x` matched LHE `XSECUP` (`XS009`), double-counting matrix (`XS003`), stale/unused overrides (`XS006`/`XS007`), campaign prefix collisions, mixed PDF/`m_top` (`XS016`), asymmetric HH `lnN` non-symmetrization, canonical hash & `must_reskim`, plus `XS012`/`XS014`/`XS017`/`XS018`. |"
    )?;
    writeln!(
        md,
        "| `public_repo_hygiene.rs` | `LICENSES/` + `NOTICE` primary working-group attributions, `< 1.5 MB` uncompressed data cap, zero internal strings or private emails in public assets, `#![forbid(unsafe_code)]` with zero `unsafe` constructs across all Rust crates, and zero `std::fs`/`SystemTime`/`std::net` in `hep-xsec` library modules. |"
    )?;
    writeln!(md)?;

    // ------------------------------------------------------------------------
    // 6. Independent Reproducible Verification Commands
    // ------------------------------------------------------------------------
    writeln!(md, "## 6. Independent Verification Commands")?;
    writeln!(md)?;
    writeln!(
        md,
        "Any physicist or Analysis Review Committee (ARC) referee can independently reproduce every check offline with zero network access:"
    )?;
    writeln!(md)?;
    writeln!(md, "```bash")?;
    writeln!(
        md,
        "# 1. Run the 4 flagship public verification & credibility suites (~0.1 s):"
    )?;
    writeln!(md, "cargo test --offline -p hep-xsec --test 'public_*'")?;
    writeln!(md)?;
    writeln!(
        md,
        "# 2. Verify SPDX licenses, BibTeX sources, alias uniqueness, 1-to-1 golden"
    )?;
    writeln!(
        md,
        "#    bit-exact printed digits, and < 1.5 MB uncompressed data budget:"
    )?;
    writeln!(md, "cargo run --offline -p xtask -- verify-packs")?;
    writeln!(md)?;
    writeln!(
        md,
        "# 3. Verify Draft 2020-12 JSON Schemas in schemas/ match the codebase:"
    )?;
    writeln!(
        md,
        "cargo run --offline -p xtask -- generate-schemas --check"
    )?;
    writeln!(md)?;
    writeln!(md, "# 4. Regenerate this verification & provenance report:")?;
    writeln!(md, "cargo run --offline -p xtask -- verification-report")?;
    writeln!(md)?;
    writeln!(
        md,
        "# 5. Run the complete workspace test suite (unit tests, Phase-0 invariants,"
    )?;
    writeln!(
        md,
        "#    all 4 public audit suites, xtask checks, and runnable Rust doctests):"
    )?;
    writeln!(md, "cargo test --offline --workspace --all-targets")?;
    writeln!(md, "cargo test --offline --doc --workspace")?;
    writeln!(md)?;
    writeln!(
        md,
        "# 6. Verify canonical lock determinism even under serde_json/preserve_order:"
    )?;
    writeln!(
        md,
        "cargo test --offline -p hep-xsec --features test-preserve-order"
    )?;
    writeln!(md)?;
    writeln!(
        md,
        "# 7. Enforce formatting and zero compiler/clippy warnings:"
    )?;
    writeln!(md, "cargo fmt --all -- --check")?;
    writeln!(
        md,
        "cargo clippy --offline --workspace --all-targets --all-features -- -D warnings"
    )?;
    writeln!(md, "```")?;

    let out_path = docs_dir.join("VERIFICATION.md");
    fs::write(&out_path, &md)?;
    Ok(out_path.display().to_string())
}
