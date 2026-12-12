//! Pure-Rust `correctionlib` schema v2 (`CorrectionSet`) JSON exporter.
//!
//! Zero C/C++ dependencies and `wasm32`-compatible. Stamps cryptographic lockfile/ledger
//! digests and pack provenance directly into `CorrectionSet.description` and `Correction.description`.

use crate::error::{Result, XsecError};
use crate::ledger::NormLedger;
use crate::lock::{LockFile, PackRegistry};
use crate::reweight::ReweightPlan;

/// Export a [`LockFile`] as a `correctionlib` `schema_version: 2` `CorrectionSet` JSON string
/// mapping `(sample, variation) -> xsec_pb`.
pub fn export_correctionlib_lock(
    _lock: &LockFile,
    _registry: Option<&PackRegistry>,
) -> Result<String> {
    Err(XsecError::ExportError(
        "export_correctionlib_lock not yet implemented".to_string(),
    ))
}

/// Export a [`NormLedger`] as a `correctionlib` `schema_version: 2` `CorrectionSet` JSON string
/// mapping `(sample, era, variation) -> lumi_weight`.
pub fn export_correctionlib_ledger(_ledger: &NormLedger) -> Result<String> {
    Err(XsecError::ExportError(
        "export_correctionlib_ledger not yet implemented".to_string(),
    ))
}

/// Export a [`ReweightPlan`] as a `correctionlib` `schema_version: 2` `CorrectionSet` JSON string
/// mapping `(sample) -> scale_factor`. Refuses with [`XsecError::ReweightBlocked`] when
/// `plan.any_must_reskim` is true unless `allow_partial` is set.
pub fn export_correctionlib_reweight(_plan: &ReweightPlan, _allow_partial: bool) -> Result<String> {
    Err(XsecError::ExportError(
        "export_correctionlib_reweight not yet implemented".to_string(),
    ))
}
