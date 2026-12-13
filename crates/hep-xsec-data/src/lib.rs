#![forbid(unsafe_code)]
//! Immutable, calendar-editioned physics reference packs compiled via `include_str!`.
//!
//! Zero runtime dependencies and `wasm32-unknown-unknown` compatible.
//! Each pack and every `[[source]]` entry carries its exact license identifier
//! (`CC-BY-4.0` for peer-reviewed papers and CERN reports; `LicenseRef-*-TWiki`
//! / `LicenseRef-*-Mixed` where CERN TWiki summary tables without an explicit CC
//! license are included), paired with a 1-to-1 golden transcription ledger under
//! `provenance/`.

/// Scope of edition supersession metadata attached outside a pack's content SHA-256.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupersessionScope {
    /// Supersedes both production cross sections and branching ratios.
    All,
    /// Supersedes production cross sections only; branching ratios remain authoritative.
    ProcessesOnly,
    /// Supersedes branching ratios only; production cross sections remain authoritative.
    BranchingRatiosOnly,
}

/// A compiled reference pack shipped with `hep-xsec-data`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy)]
pub struct BundledPack {
    pub id: &'static str,
    pub edition: &'static str,
    pub license: &'static str,
    pub superseded_by: Option<&'static str>,
    pub supersession_scope: SupersessionScope,
    pub content: &'static str,
    /// Relative CSV tables bundled alongside this pack (`(relative_path, csv_content)`).
    pub tables: &'static [(&'static str, &'static str)],
}

const YR4_TABLES: &[(&str, &str)] = &[
    (
        "tables/ggf_13tev.csv",
        include_str!("../packs/lhc-higgs-wg/yr4/tables/ggf_13tev.csv"),
    ),
    (
        "tables/vbf_13tev.csv",
        include_str!("../packs/lhc-higgs-wg/yr4/tables/vbf_13tev.csv"),
    ),
    (
        "tables/wh_13tev.csv",
        include_str!("../packs/lhc-higgs-wg/yr4/tables/wh_13tev.csv"),
    ),
    (
        "tables/wph_13tev.csv",
        include_str!("../packs/lhc-higgs-wg/yr4/tables/wph_13tev.csv"),
    ),
    (
        "tables/wmh_13tev.csv",
        include_str!("../packs/lhc-higgs-wg/yr4/tables/wmh_13tev.csv"),
    ),
    (
        "tables/zh_13tev.csv",
        include_str!("../packs/lhc-higgs-wg/yr4/tables/zh_13tev.csv"),
    ),
    (
        "tables/ggzh_13tev.csv",
        include_str!("../packs/lhc-higgs-wg/yr4/tables/ggzh_13tev.csv"),
    ),
    (
        "tables/tth_13tev.csv",
        include_str!("../packs/lhc-higgs-wg/yr4/tables/tth_13tev.csv"),
    ),
    (
        "tables/th_tchan_13tev.csv",
        include_str!("../packs/lhc-higgs-wg/yr4/tables/th_tchan_13tev.csv"),
    ),
    (
        "tables/th_schan_13tev.csv",
        include_str!("../packs/lhc-higgs-wg/yr4/tables/th_schan_13tev.csv"),
    ),
    (
        "tables/bbh_13tev.csv",
        include_str!("../packs/lhc-higgs-wg/yr4/tables/bbh_13tev.csv"),
    ),
    (
        "tables/br_h_to_bb.csv",
        include_str!("../packs/lhc-higgs-wg/yr4/tables/br_h_to_bb.csv"),
    ),
    (
        "tables/br_h_to_tautau.csv",
        include_str!("../packs/lhc-higgs-wg/yr4/tables/br_h_to_tautau.csv"),
    ),
    (
        "tables/br_h_to_mumu.csv",
        include_str!("../packs/lhc-higgs-wg/yr4/tables/br_h_to_mumu.csv"),
    ),
    (
        "tables/br_h_to_gamgam.csv",
        include_str!("../packs/lhc-higgs-wg/yr4/tables/br_h_to_gamgam.csv"),
    ),
    (
        "tables/br_h_to_zgam.csv",
        include_str!("../packs/lhc-higgs-wg/yr4/tables/br_h_to_zgam.csv"),
    ),
    (
        "tables/br_h_to_ww.csv",
        include_str!("../packs/lhc-higgs-wg/yr4/tables/br_h_to_ww.csv"),
    ),
    (
        "tables/br_h_to_zz.csv",
        include_str!("../packs/lhc-higgs-wg/yr4/tables/br_h_to_zz.csv"),
    ),
    (
        "tables/br_h_to_4e.csv",
        include_str!("../packs/lhc-higgs-wg/yr4/tables/br_h_to_4e.csv"),
    ),
    (
        "tables/br_h_to_2e2mu.csv",
        include_str!("../packs/lhc-higgs-wg/yr4/tables/br_h_to_2e2mu.csv"),
    ),
    (
        "tables/br_h_to_4l.csv",
        include_str!("../packs/lhc-higgs-wg/yr4/tables/br_h_to_4l.csv"),
    ),
    (
        "tables/br_h_to_4l_emt.csv",
        include_str!("../packs/lhc-higgs-wg/yr4/tables/br_h_to_4l_emt.csv"),
    ),
    (
        "tables/br_h_to_2l2nu.csv",
        include_str!("../packs/lhc-higgs-wg/yr4/tables/br_h_to_2l2nu.csv"),
    ),
    (
        "tables/br_h_to_2l2nu_emt.csv",
        include_str!("../packs/lhc-higgs-wg/yr4/tables/br_h_to_2l2nu_emt.csv"),
    ),
];

const INTERIM_2024_TABLES: &[(&str, &str)] = &[(
    "tables/ggf_13p6tev.csv",
    include_str!("../packs/lhc-higgs-wg/interim-2024/tables/ggf_13p6tev.csv"),
)];

const R5_2026_TABLES: &[(&str, &str)] = &[
    (
        "tables/ggf_13tev.csv",
        include_str!("../packs/lhc-higgs-wg/r5-2026/tables/ggf_13tev.csv"),
    ),
    (
        "tables/ggf_13p6tev.csv",
        include_str!("../packs/lhc-higgs-wg/r5-2026/tables/ggf_13p6tev.csv"),
    ),
    (
        "tables/ggf_14tev.csv",
        include_str!("../packs/lhc-higgs-wg/r5-2026/tables/ggf_14tev.csv"),
    ),
    (
        "tables/vbf_13tev.csv",
        include_str!("../packs/lhc-higgs-wg/r5-2026/tables/vbf_13tev.csv"),
    ),
    (
        "tables/vbf_13p6tev.csv",
        include_str!("../packs/lhc-higgs-wg/r5-2026/tables/vbf_13p6tev.csv"),
    ),
    (
        "tables/vbf_14tev.csv",
        include_str!("../packs/lhc-higgs-wg/r5-2026/tables/vbf_14tev.csv"),
    ),
    (
        "tables/wph_13tev.csv",
        include_str!("../packs/lhc-higgs-wg/r5-2026/tables/wph_13tev.csv"),
    ),
    (
        "tables/wph_13p6tev.csv",
        include_str!("../packs/lhc-higgs-wg/r5-2026/tables/wph_13p6tev.csv"),
    ),
    (
        "tables/wph_14tev.csv",
        include_str!("../packs/lhc-higgs-wg/r5-2026/tables/wph_14tev.csv"),
    ),
    (
        "tables/wmh_13tev.csv",
        include_str!("../packs/lhc-higgs-wg/r5-2026/tables/wmh_13tev.csv"),
    ),
    (
        "tables/wmh_13p6tev.csv",
        include_str!("../packs/lhc-higgs-wg/r5-2026/tables/wmh_13p6tev.csv"),
    ),
    (
        "tables/wmh_14tev.csv",
        include_str!("../packs/lhc-higgs-wg/r5-2026/tables/wmh_14tev.csv"),
    ),
    (
        "tables/zh_13tev.csv",
        include_str!("../packs/lhc-higgs-wg/r5-2026/tables/zh_13tev.csv"),
    ),
    (
        "tables/zh_13p6tev.csv",
        include_str!("../packs/lhc-higgs-wg/r5-2026/tables/zh_13p6tev.csv"),
    ),
    (
        "tables/zh_14tev.csv",
        include_str!("../packs/lhc-higgs-wg/r5-2026/tables/zh_14tev.csv"),
    ),
    (
        "tables/tth_13tev.csv",
        include_str!("../packs/lhc-higgs-wg/r5-2026/tables/tth_13tev.csv"),
    ),
    (
        "tables/tth_13p6tev.csv",
        include_str!("../packs/lhc-higgs-wg/r5-2026/tables/tth_13p6tev.csv"),
    ),
    (
        "tables/tth_14tev.csv",
        include_str!("../packs/lhc-higgs-wg/r5-2026/tables/tth_14tev.csv"),
    ),
    (
        "tables/th_tchan_13tev.csv",
        include_str!("../packs/lhc-higgs-wg/r5-2026/tables/th_tchan_13tev.csv"),
    ),
    (
        "tables/th_tchan_13p6tev.csv",
        include_str!("../packs/lhc-higgs-wg/r5-2026/tables/th_tchan_13p6tev.csv"),
    ),
    (
        "tables/th_tchan_14tev.csv",
        include_str!("../packs/lhc-higgs-wg/r5-2026/tables/th_tchan_14tev.csv"),
    ),
    (
        "tables/th_schan_13tev.csv",
        include_str!("../packs/lhc-higgs-wg/r5-2026/tables/th_schan_13tev.csv"),
    ),
    (
        "tables/th_schan_13p6tev.csv",
        include_str!("../packs/lhc-higgs-wg/r5-2026/tables/th_schan_13p6tev.csv"),
    ),
    (
        "tables/th_schan_14tev.csv",
        include_str!("../packs/lhc-higgs-wg/r5-2026/tables/th_schan_14tev.csv"),
    ),
    (
        "tables/twh_13tev.csv",
        include_str!("../packs/lhc-higgs-wg/r5-2026/tables/twh_13tev.csv"),
    ),
    (
        "tables/twh_13p6tev.csv",
        include_str!("../packs/lhc-higgs-wg/r5-2026/tables/twh_13p6tev.csv"),
    ),
    (
        "tables/twh_14tev.csv",
        include_str!("../packs/lhc-higgs-wg/r5-2026/tables/twh_14tev.csv"),
    ),
    (
        "tables/bbh_13tev.csv",
        include_str!("../packs/lhc-higgs-wg/r5-2026/tables/bbh_13tev.csv"),
    ),
    (
        "tables/bbh_13p6tev.csv",
        include_str!("../packs/lhc-higgs-wg/r5-2026/tables/bbh_13p6tev.csv"),
    ),
    (
        "tables/bbh_14tev.csv",
        include_str!("../packs/lhc-higgs-wg/r5-2026/tables/bbh_14tev.csv"),
    ),
];

/// All cumulative immutable pack editions embedded in this build.
pub const ALL_PACKS: &[BundledPack] = &[
    BundledPack {
        id: "pdg-br",
        edition: "2026",
        license: "CC-BY-4.0",
        superseded_by: None,
        supersession_scope: SupersessionScope::All,
        content: include_str!("../packs/pdg-br/2026/pack.toml"),
        tables: &[],
    },
    BundledPack {
        id: "lhc-top",
        edition: "2026.12",
        license: "LicenseRef-LHCTopWG-Mixed",
        superseded_by: None,
        supersession_scope: SupersessionScope::All,
        content: include_str!("../packs/lhc-top/2026.12/pack.toml"),
        tables: &[],
    },
    BundledPack {
        id: "lhc-top-rare",
        edition: "2025.05",
        license: "CC-BY-4.0",
        superseded_by: None,
        supersession_scope: SupersessionScope::All,
        content: include_str!("../packs/lhc-top-rare/2025.05/pack.toml"),
        tables: &[],
    },
    BundledPack {
        id: "lhc-higgs-wg",
        edition: "yr4",
        license: "LicenseRef-LHCHWG-Mixed",
        superseded_by: Some(
            "lhc-higgs-wg@r5-2026 (LHCHWG Report 5, arXiv:2611.26281, production cross sections only)",
        ),
        supersession_scope: SupersessionScope::ProcessesOnly,
        content: include_str!("../packs/lhc-higgs-wg/yr4/pack.toml"),
        tables: YR4_TABLES,
    },
    BundledPack {
        id: "lhc-higgs-wg",
        edition: "interim-2024",
        license: "LicenseRef-LHCHWG-Mixed",
        superseded_by: Some(
            "lhc-higgs-wg@r5-2026 (LHCHWG Report 5, arXiv:2611.26281, production cross sections only)",
        ),
        supersession_scope: SupersessionScope::ProcessesOnly,
        content: include_str!("../packs/lhc-higgs-wg/interim-2024/pack.toml"),
        tables: INTERIM_2024_TABLES,
    },
    BundledPack {
        id: "lhc-higgs-wg",
        edition: "r5-2026",
        license: "CC-BY-4.0",
        superseded_by: None,
        supersession_scope: SupersessionScope::All,
        content: include_str!("../packs/lhc-higgs-wg/r5-2026/pack.toml"),
        tables: R5_2026_TABLES,
    },
];

/// Value-as-printed process provenance ledger (`provenance/golden_values.toml`).
pub const GOLDEN_VALUES_TOML: &str = include_str!("../provenance/golden_values.toml");

/// Value-as-printed branching-ratio provenance ledger (`provenance/golden_br.toml`).
pub const GOLDEN_BR_TOML: &str = include_str!("../provenance/golden_br.toml");
