#![forbid(unsafe_code)]
//! Immutable, calendar-editioned physics reference packs compiled via `include_str!`.
//!
//! Zero runtime dependencies and `wasm32-unknown-unknown` compatible.
//! Every bundled number is licensed under `CC-BY-4.0` or `CC0-1.0` and paired with
//! a value-as-printed transcription under `provenance/` checked by golden tests.

/// A compiled reference pack shipped with `hep-xsec-data`.
#[derive(Debug, Clone, Copy)]
pub struct BundledPack {
    pub id: &'static str,
    pub edition: &'static str,
    pub license: &'static str,
    pub superseded_by: Option<&'static str>,
    pub content: &'static str,
    /// Relative CSV tables bundled alongside this pack (`(relative_path, csv_content)`).
    pub tables: &'static [(&'static str, &'static str)],
}

/// All cumulative immutable pack editions embedded in this build.
pub const ALL_PACKS: &[BundledPack] = &[
    BundledPack {
        id: "pdg-br",
        edition: "2026",
        license: "CC-BY-4.0",
        superseded_by: None,
        content: include_str!("../packs/pdg-br/2026/pack.toml"),
        tables: &[],
    },
    BundledPack {
        id: "lhc-top",
        edition: "2022.07",
        license: "CC-BY-4.0",
        superseded_by: None,
        content: include_str!("../packs/lhc-top/2022.07/pack.toml"),
        tables: &[],
    },
    BundledPack {
        id: "lhc-higgs-wg",
        edition: "yr4",
        license: "CC-BY-4.0",
        superseded_by: Some("lhc-higgs-wg@r5-2026"),
        content: include_str!("../packs/lhc-higgs-wg/yr4/pack.toml"),
        tables: &[],
    },
    BundledPack {
        id: "lhc-higgs-wg",
        edition: "interim-2024",
        license: "CC-BY-4.0",
        superseded_by: Some("lhc-higgs-wg@r5-2026"),
        content: include_str!("../packs/lhc-higgs-wg/interim-2024/pack.toml"),
        tables: &[],
    },
];
