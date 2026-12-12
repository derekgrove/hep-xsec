use std::collections::BTreeMap;

use crate::error::{Result, XsecError};
use crate::units::{CrossSection, XsecUnit};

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
#[derive(Debug, Clone, PartialEq)]
pub struct PmgRow {
    pub key: PmgKey,
    pub physics_short: String,
    pub cross_section: CrossSection,
    pub gen_filt_eff: f64,
    pub k_factor: f64,
    pub rel_uncert_up: f64,
    pub rel_uncert_down: f64,
    pub generator_name: String,
}

impl PmgRow {
    /// Sample effective cross section `crossSection * kFactor * genFiltEff` (matching `PMGCrossSectionTool`).
    pub fn sample_xsec(&self) -> Result<CrossSection> {
        self.cross_section
            .checked_scale(self.k_factor * self.gen_filt_eff)
    }
}

/// Parsed ATLAS `PMGxsecDB` keyed strictly by `(dsid, etag)` without collapsing duplicate DSIDs.
#[derive(Debug, Clone, Default)]
pub struct PmgDatabase {
    rows: BTreeMap<PmgKey, PmgRow>,
}

impl PmgDatabase {
    /// Parse an ATLAS `PMGxsecDB_mc*.txt` flat text file from string content (zero filesystem I/O).
    pub fn parse_str(input: &str) -> Result<Self> {
        let mut rows = BTreeMap::new();

        for (zero_idx, raw_line) in input.lines().enumerate() {
            let line_no = zero_idx + 1;
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            // Skip header row if present (`dataset_number physics_short ...`).
            if trimmed.starts_with("dataset_number") {
                continue;
            }

            let cols: Vec<&str> = trimmed.split_whitespace().collect();
            if cols.len() < 9 {
                return Err(XsecError::InvalidPmg {
                    line: line_no,
                    reason: format!("expected at least 9 whitespace columns, got {}", cols.len()),
                });
            }

            let dsid: u64 = cols[0].parse().map_err(|_| XsecError::InvalidPmg {
                line: line_no,
                reason: format!("invalid DSID '{}'", cols[0]),
            })?;
            let physics_short = cols[1].to_string();
            let xsec_pb_val: f64 = parse_pmg_f64(cols[2], line_no, "crossSection")?;
            let gen_filt_eff = parse_pmg_f64(cols[3], line_no, "genFiltEff")?;
            let k_factor = parse_pmg_f64(cols[4], line_no, "kFactor")?;
            let rel_uncert_up = parse_pmg_f64(cols[5], line_no, "relUncertUP")?.abs();
            let rel_uncert_down = parse_pmg_f64(cols[6], line_no, "relUncertDOWN")?.abs();
            let generator_name = cols[7].to_string();
            let etag = cols[8].to_string();

            // PMGxsecDB occasionally carries 0.0 or negative interference cross sections; preserve sign cleanly.
            let cross_section = if xsec_pb_val > 0.0 {
                CrossSection::from_unit(xsec_pb_val, XsecUnit::Pb)?
            } else {
                CrossSection::from_unit_signed(xsec_pb_val, XsecUnit::Pb)?
            };

            let key = PmgKey { dsid, etag };
            let row = PmgRow {
                key: key.clone(),
                physics_short,
                cross_section,
                gen_filt_eff,
                k_factor,
                rel_uncert_up,
                rel_uncert_down,
                generator_name,
            };
            rows.insert(key, row);
        }

        Ok(Self { rows })
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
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
}

fn parse_pmg_f64(tok: &str, line: usize, col: &str) -> Result<f64> {
    if tok.eq_ignore_ascii_case("nan") || tok == "-" {
        return Ok(0.0);
    }
    tok.parse::<f64>().map_err(|_| XsecError::InvalidPmg {
        line,
        reason: format!("invalid float '{tok}' in column '{col}'"),
    })
}
