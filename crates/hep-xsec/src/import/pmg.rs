use std::collections::btree_map::Entry;
use std::collections::BTreeMap;

use crate::error::{Result, XsecError};
use crate::import::pack_writer::{ImportSource, PackWriter};
use crate::import::{label_only_order, sanitize_slug, ImportMeta};
use crate::process::{validate_slug, IncludeKind};
use crate::provenance::SourceKind;
use crate::sample::{GeneratorWitness, MatchingScheme};
use crate::unc::{TotalRule, UncKind};
use crate::units::{CrossSection, XsecUnit};
use crate::util::{normalize_zero, sha256_hex};

/// Composite primary key for ATLAS `PMGxsecDB_mc{15,16,21,23}.txt` rows.
///
/// The same DSID can appear multiple times with different e-tags and different cross sections,
/// and 7-digit DSIDs already exist (RFC verification ledger & Decision 11.1).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PmgKey {
    pub dsid: u64,
    pub etag: String,
}

/// One parsed row from an ATLAS `PMGxsecDB` 9-column flat text file.
///
/// Note: `PMGxsecDB` files store `crossSection` in **pb** (whereas AMI itself reports `nb`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub struct PmgRow {
    pub key: PmgKey,
    pub physics_short: String,
    pub cross_section: CrossSection,
    pub gen_filt_eff: f64,
    pub k_factor: f64,
    pub rel_uncert_up: f64,
    pub rel_uncert_down: f64,
    /// `true` when at least one of `relUncertUP` / `relUncertDOWN` was filled with a non-zero value;
    /// `false` when both columns were unfilled (`0.0`, `nan`, `-`, or missing).
    pub unc_present: bool,
    pub generator_name: String,
    /// 1-indexed line number where this row first appeared in the source PMG file.
    pub line: usize,
}

impl PmgRow {
    /// Sample effective cross section `crossSection * kFactor * genFiltEff` (matching `PMGCrossSectionTool`).
    pub fn sample_xsec(&self) -> Result<CrossSection> {
        self.cross_section
            .checked_scale(self.k_factor * self.gen_filt_eff)
    }

    /// Relative `(down, up)` uncertainty magnitudes when explicitly populated in the PMG file;
    /// returns `None` when both uncertainty columns were unfilled (`0.0`, `nan`, `-`, or missing).
    pub fn rel_uncert(&self) -> Option<(f64, f64)> {
        self.unc_present
            .then_some((self.rel_uncert_down, self.rel_uncert_up))
    }

    /// Returns `true` if two rows have identical fields (ignoring source `line` number).
    fn same_data_as(&self, other: &Self) -> bool {
        let moved = Self {
            line: self.line,
            ..other.clone()
        };
        *self == moved
    }

    /// Convert this PMG row into a [`GeneratorWitness`] carrying the effective sample cross section
    /// (`crossSection * kFactor * genFiltEff`, matching `PMGCrossSectionTool::getSampleXsection`)
    /// with explicit `includes` tags for any non-unity `genFiltEff` / `kFactor` and post-matching
    /// status (`lhe_level = false`) so `XS003` prevents accidental double-counting.
    pub fn to_generator_witness(&self, source: &str) -> Result<GeneratorWitness> {
        if source.trim().is_empty() {
            return Err(XsecError::import(
                "pmg",
                "generator witness source cannot be empty",
            ));
        }
        let xsec_pb = self.sample_xsec()?.pb();
        let matching = infer_pmg_matching(&self.generator_name, &self.physics_short);
        let baked_in = [
            (IncludeKind::FilterEff, differs_from_one(self.gen_filt_eff)),
            (IncludeKind::KFactor, differs_from_one(self.k_factor)),
            (IncludeKind::Matching, matching.needs_matching()),
        ];
        let includes = baked_in.into_iter().filter(|(_, present)| *present);

        // Only strictly negative interference rows are marked signed; unfilled 0.0 pb
        // placeholders stay unsigned so XS001 catches them in build_lock.
        Ok(GeneratorWitness::from_pb(
            xsec_pb,
            source,
            matching,
            false,
            includes.map(|(kind, _)| kind),
        ))
    }

    /// Parse one whitespace-separated data line.
    fn parse(text: &str, line: usize) -> Result<Self> {
        let columns: Vec<&str> = text.split_whitespace().collect();
        let [dsid, physics_short, xsec, gen_filt_eff, k_factor, unc_up, unc_down, generator, etag, ..] =
            columns[..]
        else {
            return Err(invalid_line(
                line,
                format!(
                    "expected at least 9 whitespace columns, got {}",
                    columns.len()
                ),
            ));
        };

        let dsid = dsid
            .parse()
            .map_err(|_| invalid_line(line, format!("invalid DSID '{dsid}'")))?;
        let xsec_pb = normalize_zero(parse_finite(xsec, line, "crossSection", "float")?);
        let gen_filt_eff = parse_finite(gen_filt_eff, line, "genFiltEff", "float")?;
        let k_factor = parse_finite(k_factor, line, "kFactor", "float")?;
        for (column, factor) in [("genFiltEff", gen_filt_eff), ("kFactor", k_factor)] {
            // A zero factor is tolerated only on an unfilled 0 pb placeholder row.
            if factor < 0.0 || (factor == 0.0 && xsec_pb != 0.0) {
                return Err(invalid_line(
                    line,
                    format!("invalid non-positive {column} '{factor}' for crossSection={xsec_pb}"),
                ));
            }
        }
        let unc_up = parse_uncertainty(unc_up, line, "relUncertUP")?;
        let unc_down = parse_uncertainty(unc_down, line, "relUncertDOWN")?;

        Ok(Self {
            key: PmgKey {
                dsid,
                etag: etag.to_string(),
            },
            physics_short: physics_short.to_string(),
            // PMGxsecDB occasionally carries zero or negative (interference) cross sections.
            cross_section: CrossSection::from_unit_with_sign(
                xsec_pb,
                XsecUnit::Pb,
                xsec_pb <= 0.0,
            )?,
            gen_filt_eff,
            k_factor,
            rel_uncert_up: unc_up.unwrap_or(0.0),
            rel_uncert_down: unc_down.unwrap_or(0.0),
            unc_present: unc_up.is_some() || unc_down.is_some(),
            generator_name: generator.to_string(),
            line,
        })
    }
}

fn differs_from_one(factor: f64) -> bool {
    (factor - 1.0).abs() > 1e-12
}

/// Parsed ATLAS `PMGxsecDB` keyed strictly by `(dsid, etag)` without collapsing duplicate DSIDs.
#[derive(Debug, Clone, Default)]
pub struct PmgDatabase {
    rows: BTreeMap<PmgKey, PmgRow>,
    duplicate_identical_rows: usize,
    input_sha256: Option<String>,
}

impl PmgDatabase {
    /// Parse an ATLAS `PMGxsecDB_mc*.txt` flat text file from string content (zero filesystem I/O).
    ///
    /// Byte-identical / field-identical duplicate `(dsid, etag)` rows (as found in real ATLAS `mc15`
    /// releases) are cleanly deduplicated and counted via [`Self::duplicate_identical_rows`], while
    /// conflicting duplicate `(dsid, etag)` rows with differing physics values are rejected loudly.
    pub fn parse_str(input: &str) -> Result<Self> {
        let mut database = Self {
            input_sha256: Some(sha256_hex(input.as_bytes())),
            ..Self::default()
        };
        for (idx, raw_line) in input.lines().enumerate() {
            let line = idx + 1;
            let text = raw_line.trim();
            let is_header = text.starts_with("dataset_number");
            if text.is_empty() || text.starts_with('#') || is_header {
                continue;
            }
            let row = PmgRow::parse(text, line)?;
            match database.rows.entry(row.key.clone()) {
                Entry::Vacant(slot) => {
                    slot.insert(row);
                }
                Entry::Occupied(existing) if existing.get().same_data_as(&row) => {
                    database.duplicate_identical_rows += 1;
                }
                Entry::Occupied(_) => {
                    return Err(invalid_line(
                        line,
                        format!(
                            "conflicting duplicate (dsid, etag) key ({}, '{}')",
                            row.key.dsid, row.key.etag
                        ),
                    ))
                }
            }
        }
        Ok(database)
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Number of field-identical duplicate `(dsid, etag)` rows deduplicated during parsing.
    pub fn duplicate_identical_rows(&self) -> usize {
        self.duplicate_identical_rows
    }

    pub fn get(&self, dsid: u64, etag: &str) -> Option<&PmgRow> {
        self.rows.get(&PmgKey {
            dsid,
            etag: etag.to_string(),
        })
    }

    /// Return all `(dsid, etag)` entries matching a DSID (proving duplicate DSIDs are preserved).
    pub fn by_dsid(&self, dsid: u64) -> Vec<&PmgRow> {
        self.rows.values().filter(|r| r.key.dsid == dsid).collect()
    }

    pub fn rows(&self) -> impl Iterator<Item = &PmgRow> {
        self.rows.values()
    }

    /// Emit a strictly valid `xsec-pack/0` TOML pack using default in-memory provenance and
    /// `license = "LicenseRef-Unspecified"`.
    ///
    /// Emits the **effective** sample cross section `row.sample_xsec()`
    /// (`crossSection * kFactor * genFiltEff`, matching `PMGCrossSectionTool`) with
    /// `includes = ["filter_eff", "k_factor"]`, preserves raw inputs in `x-cross-section-pb`,
    /// `x-gen-filt-eff`, and `x-k-factor`, records `[process.origin]` (`EntryOrigin::Imported`),
    /// and omits `[process.unc]` whenever the PMG uncertainty columns are unfilled.
    pub fn to_pack_toml(
        &self,
        pack_id: &str,
        edition: &str,
        sqrt_s_tev: f64,
        source_key: &str,
    ) -> Result<String> {
        let meta = ImportMeta::in_memory_from_sha256(self.input_sha256.as_deref());
        self.to_pack_toml_with_meta(pack_id, edition, sqrt_s_tev, source_key, &meta)
    }

    /// Emit a strictly valid `xsec-pack/0` TOML pack with explicit provenance and license metadata.
    pub fn to_pack_toml_with_meta(
        &self,
        pack_id: &str,
        edition: &str,
        sqrt_s_tev: f64,
        source_key: &str,
        meta: &ImportMeta,
    ) -> Result<String> {
        let source = ImportSource {
            importer: "pmg",
            key: source_key,
            kind: SourceKind::Database,
            see_also: "https://atlas-groupdata.web.cern.ch/atlas-groupdata/dev/PMGTools/",
        };
        let mut pack = PackWriter::new(pack_id, edition, sqrt_s_tev, source, meta)?;
        let order = label_only_order("ATLAS PMG effective cross section");

        let mut seen_slugs: BTreeMap<String, String> = BTreeMap::new();
        for row in self.rows.values() {
            let PmgKey { dsid, etag } = &row.key;
            let slug = format!("dsid_{dsid}_{}", sanitize_slug(etag, "etag"));
            validate_slug(&slug)?;
            let label = format!("{dsid}:{etag}");
            if let Some(prev) = seen_slugs.insert(slug.clone(), label.clone()) {
                return Err(XsecError::AmbiguousMatch {
                    target: slug,
                    candidates: vec![prev, label],
                });
            }

            let effective = row.sample_xsec()?;
            let includes = ["filter_eff", "k_factor"];
            pack.process(&slug, sqrt_s_tev, &order, &includes, XsecUnit::Pb);
            if effective.is_signed() || effective.pb() <= 0.0 {
                pack.raw("signed", true);
            }
            pack.number("value", effective.pb());
            pack.raw("x-dsid", dsid);
            pack.string("x-etag", etag);
            pack.string("x-physics-short", &row.physics_short);
            pack.number("x-cross-section-pb", row.cross_section.pb());
            pack.number("x-gen-filt-eff", row.gen_filt_eff);
            pack.number("x-k-factor", row.k_factor);
            pack.string("x-generator", &row.generator_name);

            let mut location = format!("DSID {dsid}, etag {etag}");
            if row.line > 0 {
                location = format!("line {}, {location}", row.line);
            }
            pack.origin(&location, Some("sigma * kFactor * genFiltEff"));
            if let Some(rel_uncert) = row.rel_uncert() {
                pack.uncertainty(UncKind::Rel, TotalRule::Given, "total", rel_uncert);
            }
        }
        Ok(pack.finish())
    }
}

fn infer_pmg_matching(generator_name: &str, physics_short: &str) -> MatchingScheme {
    let combined = format!("{generator_name} {physics_short}").to_ascii_lowercase();
    let mentions = |names: &[&str]| names.iter().any(|name| combined.contains(name));
    if mentions(&["fxfx"]) {
        MatchingScheme::Fxfx
    } else if mentions(&["mlm"]) {
        MatchingScheme::Mlm
    } else if mentions(&["ckkw", "sherpa"]) {
        MatchingScheme::Ckkw
    } else if mentions(&["madgraph", "amcatnlo", "mg5"]) {
        // MadGraph+Pythia8 without explicit "mlm"/"fxfx" tag cannot be assumed unmatched!
        MatchingScheme::Unknown
    } else if mentions(&["powheg", "pythia", "herwig"]) {
        MatchingScheme::None
    } else {
        MatchingScheme::Unknown
    }
}

fn invalid_line(line: usize, reason: String) -> XsecError {
    XsecError::InvalidPmg { line, reason }
}

/// Parse a finite float; `what` names the quantity in the non-finite message.
fn parse_finite(token: &str, line: usize, column: &str, what: &str) -> Result<f64> {
    let value: f64 = token.parse().map_err(|_| {
        invalid_line(
            line,
            format!("invalid float '{token}' in column '{column}'"),
        )
    })?;
    if !value.is_finite() {
        return Err(invalid_line(
            line,
            format!("non-finite {what} '{token}' in column '{column}'"),
        ));
    }
    Ok(value)
}

/// Parse an uncertainty magnitude; `None` when the column is unfilled (zero or a placeholder).
fn parse_uncertainty(token: &str, line: usize, column: &str) -> Result<Option<f64>> {
    const UNFILLED: [&str; 5] = ["nan", "none", "na", "n/a", "-"];
    if UNFILLED.iter().any(|word| token.eq_ignore_ascii_case(word)) {
        return Ok(None);
    }
    let magnitude = parse_finite(token, line, column, "uncertainty")?.abs();
    Ok((magnitude != 0.0).then_some(magnitude))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lint::LintRule;
    use crate::lock::{build_lock, LockOptions, PackRegistry};
    use crate::pack::Pack;
    use crate::process::{IncludeTag, SqrtSGeV};
    use crate::provenance::{EntryOrigin, SourceKind};
    use crate::sample::{AnalysisDefaults, AnalysisManifest, SampleSpec};

    const SYNTHETIC_PMG: &str = include_str!("../../tests/fixtures/pmg_synthetic_campaigns.txt");

    #[test]
    fn parse_synthetic_four_campaigns_and_roundtrip_pack() {
        let db = PmgDatabase::parse_str(SYNTHETIC_PMG).expect("fixture parses cleanly");
        assert_eq!(db.len(), 9);
        assert!(!db.is_empty());

        // Duplicate DSID 410470 across e6337 and e8514 preserved.
        assert_eq!(db.by_dsid(410470).len(), 2);
        let r_mc16 = db.get(410470, "e6337").unwrap();
        let r_mc23 = db.get(410470, "e8514").unwrap();
        assert!((r_mc16.cross_section.pb() - 729.77).abs() < 1e-12);
        assert!((r_mc23.cross_section.pb() - 831.76).abs() < 1e-12);
        assert!(r_mc16.unc_present);
        assert!((r_mc16.rel_uncert_down - 0.056).abs() < 1e-12);
        assert!((r_mc16.rel_uncert_up - 0.048).abs() < 1e-12);

        // nan / '-' uncertainties are marked absent (not exact +/-0.0).
        let r_wmunu = db.get(364156, "e5340").unwrap();
        assert!(!r_wmunu.unc_present);
        assert_eq!(r_wmunu.rel_uncert(), None);
        assert_eq!(r_wmunu.rel_uncert_up, 0.0);
        assert_eq!(r_wmunu.rel_uncert_down, 0.0);

        // 7-digit DSID duplicates preserved.
        assert_eq!(db.by_dsid(9000123).len(), 2);
        assert!((db.get(9000123, "e9001").unwrap().cross_section.pb() - 12.345).abs() < 1e-12);
        assert!((db.get(9000123, "e9102").unwrap().cross_section.pb() - 12.890).abs() < 1e-12);

        // Negative & zero interference rows marked signed.
        let r_neg = db.get(7008801, "e8550").unwrap();
        assert!(r_neg.cross_section.is_signed());
        assert!((r_neg.cross_section.pb() + 0.0425).abs() < 1e-12);
        let r_zero = db.get(7008802, "e8551").unwrap();
        assert!(r_zero.cross_section.is_signed());
        assert_eq!(r_zero.cross_section.pb(), 0.0);

        // Emit xsec-pack/0 TOML and round-trip through Pack::from_toml_str!
        let toml_out = db
            .to_pack_toml("atlas-pmg-synth", "mc23.synth", 13.6, "ATLAS:PMG:synth")
            .expect("to_pack_toml succeeds");
        assert!(toml_out.contains("license = \"LicenseRef-Unspecified\""));
        assert!(!toml_out.contains("CC-BY-4.0"));
        assert!(toml_out.contains("x-dsid = 410470"));
        assert!(toml_out.contains("x-etag = \"e6337\""));
        assert!(toml_out.contains("x-etag = \"e8514\""));
        assert!(toml_out.contains("x-cross-section-pb = 729.77"));
        assert!(toml_out.contains("x-gen-filt-eff = 0.54382"));
        assert!(toml_out.contains("x-k-factor = 1.139756"));
        assert!(toml_out.contains("x-generator = \"PowhegPythia8EvtGen\""));
        assert!(toml_out.contains("includes = [\"filter_eff\", \"k_factor\"]"));
        assert!(toml_out.contains("signed = true"));

        let pack = Pack::from_toml_str(&toml_out, |_| None)
            .expect("emitted PMG pack TOML must parse cleanly");
        assert_eq!(pack.id, "atlas-pmg-synth");
        assert_eq!(pack.edition, "mc23.synth");
        assert_eq!(pack.license, "LicenseRef-Unspecified");
        assert_eq!(
            pack.sources["ATLAS:PMG:synth"].kind,
            Some(SourceKind::Database)
        );
        assert_eq!(
            pack.sources["ATLAS:PMG:synth"].license.as_deref(),
            Some("LicenseRef-Unspecified")
        );
        assert_eq!(pack.processes.len(), 9);
        for proc in &pack.processes {
            assert!(matches!(
                proc.origin,
                Some(EntryOrigin::Imported {
                    ref importer,
                    transform: Some(ref tr),
                    ..
                }) if importer == "pmg" && tr == "sigma * kFactor * genFiltEff"
            ));
        }

        // Mount pack in registry and verify composite-key EFFECTIVE cross-section lookups.
        let mut reg = PackRegistry::new();
        reg.mount(pack).unwrap();
        let e = SqrtSGeV::from_tev(13.6).unwrap();
        let out_old = reg
            .lookup("atlas-pmg-synth:dsid_410470_e6337", e, &BTreeMap::new())
            .unwrap();
        let out_new = reg
            .lookup("atlas-pmg-synth:dsid_410470_e8514", e, &BTreeMap::new())
            .unwrap();
        assert!((out_old.eval.xsec.pb() - (729.77 * 0.54382 * 1.139756)).abs() < 1e-9);
        assert!((out_new.eval.xsec.pb() - (831.76 * 0.54382 * 1.0)).abs() < 1e-9);
        let unc = out_old.eval.unc.total().unwrap();
        assert!((unc.down - 0.056).abs() < 1e-12);
        assert!((unc.up - 0.048).abs() < 1e-12);

        // Unfilled uncertainty row omits [process.unc] -> no given_total.
        let out_wmunu = reg
            .lookup("atlas-pmg-synth:dsid_364156_e5340", e, &BTreeMap::new())
            .unwrap();
        assert!(out_wmunu.eval.unc.given_total.is_none());
        assert!(out_wmunu.eval.unc.components.is_empty());

        // Signed interference round-trips cleanly.
        let out_neg = reg
            .lookup("atlas-pmg-synth:dsid_7008801_e8550", e, &BTreeMap::new())
            .unwrap();
        assert!(out_neg.eval.xsec.is_signed());
        assert!((out_neg.eval.xsec.pb() + 0.0425).abs() < 1e-12);
    }

    #[test]
    fn pmg_row_to_generator_witness_and_double_count_guard() {
        let db = PmgDatabase::parse_str(SYNTHETIC_PMG).unwrap();
        let row = db.get(410470, "e6337").unwrap();
        let gw = row.to_generator_witness("ATLAS:PMGxsecDB:mc16").unwrap();

        let expected = 729.77 * 0.54382 * 1.139756;
        assert!((gw.xsec_pb.unwrap() - expected).abs() < 1e-9);
        assert!(!gw.signed);
        assert!(!gw.lhe_level);
        assert_eq!(gw.matching, MatchingScheme::None);
        assert!(gw
            .includes
            .contains(&IncludeTag::new(IncludeKind::FilterEff, None)));
        assert!(gw
            .includes
            .contains(&IncludeTag::new(IncludeKind::KFactor, None)));

        // Re-applying k_factor or filter_eff on top of this witness triggers XS003!
        let manifest = AnalysisManifest {
            schema: "xsec-analysis/0".to_string(),
            packs: vec![],
            overlays: vec![],
            defaults: AnalysisDefaults {
                sqrt_s_tev: Some(13.0),
                params: BTreeMap::new(),
            },
            lint: BTreeMap::new(),
            routes: vec![],
            samples: vec![SampleSpec {
                name: "ttbar_pmg".to_string(),
                dataset: None,
                campaign: Some("mc16".to_string()),
                sqrt_s_tev: None,
                cc: None,
                process: None,
                params: BTreeMap::new(),
                declared_xsec_pb: None,
                br: vec![],
                filter_eff: Some(0.54382),
                multiplicity: None,
                k_factor: None,
                k_ew: None,
                partition: None,
                region: None,
                generator: Some(gw),
                allow_lints: vec![],
            }],
            families: vec![],
            overrides: vec![],
            extensions: BTreeMap::new(),
        };
        let reg = PackRegistry::new();
        let res = build_lock(&manifest, &reg, LockOptions::default()).unwrap();
        assert!(res.lint_report.has_rule(LintRule::DoubleCountedFactor));

        // FxFx witness infers MatchingScheme::Fxfx with post-matching flag.
        let fxfx = db.get(506193, "e8382").unwrap();
        let gw_fxfx = fxfx.to_generator_witness("ATLAS:PMGxsecDB:mc21").unwrap();
        assert_eq!(gw_fxfx.matching, MatchingScheme::Fxfx);
        assert!(!gw_fxfx.lhe_level);
        assert!(gw_fxfx
            .includes
            .contains(&IncludeTag::new(IncludeKind::Matching, None)));

        // Negative interference row preserves signed = true.
        let neg = db.get(7008801, "e8550").unwrap();
        let gw_neg = neg.to_generator_witness("ATLAS:PMGxsecDB:mc23").unwrap();
        assert!(gw_neg.signed);
        assert!((gw_neg.xsec_pb.unwrap() + 0.0425).abs() < 1e-12);
    }

    #[test]
    fn pmg_rejects_malformed_lines() {
        let bad = "410470 short_only 12.0\n";
        assert!(matches!(
            PmgDatabase::parse_str(bad),
            Err(XsecError::InvalidPmg { line: 1, .. })
        ));
        let bad_xsec = "410470 proc nan 1.0 1.0 0.01 0.01 Sherpa e1000\n";
        assert!(matches!(
            PmgDatabase::parse_str(bad_xsec),
            Err(XsecError::InvalidPmg { line: 1, .. })
        ));
    }

    #[test]
    fn pmg_edge_guards_duplicates_factors_zero_witness_and_madgraph_unknown() {
        // 1. Duplicate identical (dsid, etag) rejected instead of silently overwriting.
        let dup = "\
410470 ttbar_a 729.77 0.54382 1.1 0.04 -0.05 PowhegPythia8EvtGen e6337
410470 ttbar_b 800.00 0.54382 1.1 0.04 -0.05 PowhegPythia8EvtGen e6337
";
        assert!(matches!(
            PmgDatabase::parse_str(dup),
            Err(XsecError::InvalidPmg { line: 2, .. })
        ));

        // 2. Non-positive genFiltEff or kFactor rejected on non-zero cross-section rows.
        let bad_fe = "410470 ttbar 729.77 0.0 1.0 0.04 -0.05 PowhegPythia8EvtGen e6337\n";
        assert!(matches!(
            PmgDatabase::parse_str(bad_fe),
            Err(XsecError::InvalidPmg { line: 1, .. })
        ));
        let bad_kf = "410470 ttbar 729.77 1.0 -1.0 0.04 -0.05 PowhegPythia8EvtGen e6337\n";
        assert!(matches!(
            PmgDatabase::parse_str(bad_kf),
            Err(XsecError::InvalidPmg { line: 1, .. })
        ));

        // 3. Zero PMG placeholder row is NOT marked signed in GeneratorWitness -> triggers XS001!
        let db = PmgDatabase::parse_str(SYNTHETIC_PMG).unwrap();
        let zero_row = db.get(7008802, "e8551").unwrap();
        let gw_zero = zero_row
            .to_generator_witness("ATLAS:PMGxsecDB:mc23")
            .unwrap();
        assert!(!gw_zero.signed, "0.0 pb placeholder must not be signed");
        let manifest = AnalysisManifest {
            schema: "xsec-analysis/0".to_string(),
            packs: vec![],
            overlays: vec![],
            defaults: AnalysisDefaults {
                sqrt_s_tev: Some(13.6),
                params: BTreeMap::new(),
            },
            lint: BTreeMap::new(),
            routes: vec![],
            samples: vec![SampleSpec {
                name: "zero_pmg".to_string(),
                dataset: None,
                campaign: Some("mc23".to_string()),
                sqrt_s_tev: None,
                cc: None,
                process: None,
                params: BTreeMap::new(),
                declared_xsec_pb: None,
                br: vec![],
                filter_eff: None,
                multiplicity: None,
                k_factor: None,
                k_ew: None,
                partition: None,
                region: None,
                generator: Some(gw_zero),
                allow_lints: vec![],
            }],
            families: vec![],
            overrides: vec![],
            extensions: BTreeMap::new(),
        };
        let res = build_lock(&manifest, &PackRegistry::new(), LockOptions::default()).unwrap();
        assert!(res.lint_report.has_rule(LintRule::ZeroOrNonFiniteXsec));

        // 4. MadGraphPythia8EvtGen without explicit "mlm"/"fxfx" classifies as Unknown, not None!
        let mg_line =
            "500100 MGPy8EG_A14_Zjets 100.0 1.0 1.0 0.02 -0.02 MadGraphPythia8EvtGen e8000\n";
        let mg_db = PmgDatabase::parse_str(mg_line).unwrap();
        let mg_gw = mg_db
            .get(500100, "e8000")
            .unwrap()
            .to_generator_witness("ATLAS:PMGxsecDB:mc21")
            .unwrap();
        assert_eq!(mg_gw.matching, MatchingScheme::Unknown);
    }

    #[test]
    fn pmg_pack_lookup_matches_pmg_tool_effective_xsec() {
        let raw = "\
dataset_number physics_short crossSection genFiltEff kFactor relUncertUP relUncertDOWN generator_name etag
410470 PhPy8EG_A14_ttbar_hdamp258p75_nonallhad 729.77 0.544 1.1426887924 0.048 -0.056 PowhegPythia8EvtGen e6337
";
        let db = PmgDatabase::parse_str(raw).unwrap();
        let meta = ImportMeta::from_content("PMGxsecDB_mc16.txt", raw)
            .with_license("LicenseRef-ATLAS-Internal");
        let toml_out = db
            .to_pack_toml_with_meta(
                "atlas-pmg-mc16",
                "mc16",
                13.0,
                "ATLAS:PMGxsecDB:mc16",
                &meta,
            )
            .unwrap();

        assert!(toml_out.contains("license = \"LicenseRef-ATLAS-Internal\""));
        assert!(toml_out.contains("x-cross-section-pb = 729.77"));
        assert!(toml_out.contains("x-gen-filt-eff = 0.544"));
        assert!(toml_out.contains("x-k-factor = 1.1426887924"));
        assert!(toml_out.contains("transform = \"sigma * kFactor * genFiltEff\""));

        let pack = Pack::from_toml_str(&toml_out, |_| None).unwrap();
        let proc = &pack.processes[0];
        assert!(proc
            .includes
            .contains(&IncludeTag::new(IncludeKind::FilterEff, None)));
        assert!(proc
            .includes
            .contains(&IncludeTag::new(IncludeKind::KFactor, None)));
        assert_eq!(
            proc.origin,
            Some(EntryOrigin::Imported {
                file: "PMGxsecDB_mc16.txt".to_string(),
                sha256: meta.input_sha256.clone(),
                location: "line 2, DSID 410470, etag e6337".to_string(),
                importer: "pmg".to_string(),
                transform: Some("sigma * kFactor * genFiltEff".to_string()),
            })
        );

        let mut reg = PackRegistry::new();
        reg.mount(pack).unwrap();
        let res = reg
            .lookup(
                "atlas-pmg-mc16:dsid_410470_e6337",
                SqrtSGeV::from_tev(13.0).unwrap(),
                &BTreeMap::new(),
            )
            .unwrap();
        let expected_eff = 729.77 * 0.544 * 1.1426887924;
        assert!(
            (res.eval.xsec.pb() - expected_eff).abs() < 1e-9,
            "expected effective xsec {expected_eff} pb (~453.6 pb), got {} pb",
            res.eval.xsec.pb()
        );
        assert!((res.eval.xsec.pb() - 453.6).abs() < 0.05);

        // Applying filter_eff again on top of the imported PMG process triggers XS003!
        let manifest = AnalysisManifest::from_toml_str(
            r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.0
[[sample]]
name = "ttbar_double_filt"
process = "atlas-pmg-mc16:dsid_410470_e6337"
filter_eff = 0.544
generator = { xsec_pb = 453.6, source = "PMGCrossSectionTool", matching = "none" }
"#,
        )
        .unwrap();
        let lock_res = build_lock(&manifest, &reg, LockOptions::default()).unwrap();
        assert!(lock_res.lint_report.has_rule(LintRule::DoubleCountedFactor));
    }

    #[test]
    fn pmg_unfilled_uncertainty_is_absent_not_zero() {
        let raw = "\
dataset_number physics_short crossSection genFiltEff kFactor relUncertUP relUncertDOWN generator_name etag
364156 Sherpa_Wmunu_zero_unc 19143.0 0.8245 0.9702 0.0 0.0 Sherpa e5340
364157 Sherpa_Wmunu_nan_unc 19143.0 0.8245 0.9702 nan - Sherpa e5341
364158 Sherpa_Wmunu_dash_unc 19143.0 0.8245 0.9702 - - Sherpa e5342
410470 PhPy8EG_ttbar_filled 729.77 0.544 1.14 0.048 -0.056 PowhegPythia8EvtGen e6337
";
        let db = PmgDatabase::parse_str(raw).unwrap();
        for (dsid, etag) in [(364156, "e5340"), (364157, "e5341"), (364158, "e5342")] {
            let row = db.get(dsid, etag).unwrap();
            assert!(!row.unc_present, "row {dsid}/{etag} should have no unc");
            assert_eq!(row.rel_uncert(), None);
        }
        let filled = db.get(410470, "e6337").unwrap();
        assert!(filled.unc_present);
        assert_eq!(filled.rel_uncert(), Some((0.056, 0.048)));

        let toml_out = db
            .to_pack_toml("atlas-pmg-unc", "mc16", 13.0, "ATLAS:PMGxsecDB")
            .unwrap();
        // Exactly ONE [process.unc] section emitted (only for the filled row!).
        assert_eq!(toml_out.matches("[process.unc]").count(), 1);

        let pack = Pack::from_toml_str(&toml_out, |_| None).unwrap();
        let mut reg = PackRegistry::new();
        reg.mount(pack).unwrap();
        let e = SqrtSGeV::from_tev(13.0).unwrap();
        for slug in [
            "atlas-pmg-unc:dsid_364156_e5340",
            "atlas-pmg-unc:dsid_364157_e5341",
            "atlas-pmg-unc:dsid_364158_e5342",
        ] {
            let out = reg.lookup(slug, e, &BTreeMap::new()).unwrap();
            assert!(
                out.eval.unc.given_total.is_none() && out.eval.unc.components.is_empty(),
                "{slug} must omit uncertainty instead of emitting exact given +/-0.0"
            );
        }
    }

    #[test]
    fn pmg_mc15_byte_identical_duplicates_deduplicated_while_conflicts_rejected() {
        let mc15_dup = "\
dataset_number physics_short crossSection genFiltEff kFactor relUncertUP relUncertDOWN generator_name etag
361106 PowhegPythia8EvtGen_AZNLOCTEQ6L1_Zee 1901.1 1.0 1.026 0.05 -0.05 PowhegPythia8EvtGen e3601
361106 PowhegPythia8EvtGen_AZNLOCTEQ6L1_Zee 1901.1 1.0 1.026 0.05 -0.05 PowhegPythia8EvtGen e3601
410000 PowhegPythiaEvtGen_P2012_ttbar_hdamp172p5_nonallhad 696.11 0.543 1.1949 0.0 0.0 PowhegPythiaEvtGen e3698
";
        let db = PmgDatabase::parse_str(mc15_dup).expect("byte-identical mc15 duplicate accepted");
        assert_eq!(db.len(), 2);
        assert_eq!(db.duplicate_identical_rows(), 1);
        assert_eq!(db.get(361106, "e3601").unwrap().line, 2);

        // Conflicting duplicate on same (dsid, etag) MUST still error loudly!
        let conflict = "\
361106 PowhegPythia8EvtGen_AZNLOCTEQ6L1_Zee 1901.1 1.0 1.026 0.05 -0.05 PowhegPythia8EvtGen e3601
361106 PowhegPythia8EvtGen_AZNLOCTEQ6L1_Zee 1905.0 1.0 1.026 0.05 -0.05 PowhegPythia8EvtGen e3601
";
        assert!(matches!(
            PmgDatabase::parse_str(conflict),
            Err(XsecError::InvalidPmg { line: 2, .. })
        ));
    }

    #[test]
    fn pmg_real_format_mc15_fixture_end_to_end() {
        const MC15_FIXTURE: &str =
            include_str!("../../tests/fixtures/pmg_real_format_mc15_excerpt.txt");
        let db = PmgDatabase::parse_str(MC15_FIXTURE).expect("mc15 excerpt parses cleanly");
        assert_eq!(db.len(), 4);
        assert_eq!(db.duplicate_identical_rows(), 1);
        assert!(!db.get(410000, "e3698").unwrap().unc_present);
        assert!(!db.get(364156, "e5340").unwrap().unc_present);
        assert!(db.get(410470, "e6337").unwrap().unc_present);

        let meta = ImportMeta::from_content("pmg_real_format_mc15_excerpt.txt", MC15_FIXTURE);
        let toml_out = db
            .to_pack_toml_with_meta("atlas-pmg-mc15", "mc15", 13.0, "ATLAS:PMGxsecDB", &meta)
            .unwrap();
        assert_eq!(toml_out.matches("[process.unc]").count(), 2);
        let pack = Pack::from_toml_str(&toml_out, |_| None).unwrap();
        assert_eq!(pack.processes.len(), 4);
        let mut reg = PackRegistry::new();
        reg.mount(pack).unwrap();
        let res = reg
            .lookup(
                "atlas-pmg-mc15:dsid_410470_e6337",
                SqrtSGeV::from_tev(13.0).unwrap(),
                &BTreeMap::new(),
            )
            .unwrap();
        assert!((res.eval.xsec.pb() - (729.77 * 0.544 * 1.1426887924)).abs() < 1e-9);
    }
}
