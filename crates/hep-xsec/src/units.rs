use serde::{Deserialize, Serialize};
use std::fmt;

use crate::error::{Result, XsecError};

/// Cross-section unit. Importers must tag units explicitly by source rather than inferring them.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum XsecUnit {
    /// Millibarns (Pythia8 native unit: 1 mb = 1e9 pb).
    Mb,
    /// Nanobarns (ATLAS AMI / Herwig native unit: 1 nb = 1e3 pb).
    Nb,
    /// Picobarns (canonical internal unit: 1 pb = 1.0 pb).
    Pb,
    /// Femtobarns (1 fb = 1e-3 pb).
    Fb,
}

impl XsecUnit {
    /// Multiplicative factor converting one unit into picobarns (`pb`).
    pub const fn to_pb_factor(self) -> f64 {
        match self {
            Self::Mb => 1.0e9,
            Self::Nb => 1.0e3,
            Self::Pb => 1.0,
            Self::Fb => 1.0e-3,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mb => "mb",
            Self::Nb => "nb",
            Self::Pb => "pb",
            Self::Fb => "fb",
        }
    }

    /// Look up a unit by its symbol (`"pb"`), ignoring ASCII case.
    pub(crate) fn from_symbol(symbol: &str) -> Option<Self> {
        [Self::Mb, Self::Nb, Self::Pb, Self::Fb]
            .into_iter()
            .find(|unit| unit.as_str().eq_ignore_ascii_case(symbol))
    }
}

/// Split `"12.3 fb"` into its number and unit. Text that does not end in a digit or decimal point
/// followed by a unit symbol is returned whole.
pub(crate) fn split_unit_suffix(text: &str) -> (&str, Option<XsecUnit>) {
    let trimmed = text.trim();
    let split = trimmed
        .len()
        .checked_sub(2)
        .and_then(|at| trimmed.split_at_checked(at));
    if let Some((number, symbol)) = split {
        let number = number.trim_end();
        if number.ends_with(|c: char| c.is_ascii_digit() || c == '.') {
            if let Some(unit) = XsecUnit::from_symbol(symbol) {
                return (number, Some(unit));
            }
        }
    }
    (trimmed, None)
}

impl fmt::Display for XsecUnit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Integrated luminosity unit.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum LumiUnit {
    #[serde(rename = "inv_mb")]
    InvMb,
    #[serde(rename = "inv_nb")]
    InvNb,
    #[serde(rename = "inv_pb")]
    InvPb,
    #[serde(rename = "inv_fb")]
    InvFb,
}

impl LumiUnit {
    /// Multiplicative factor converting one unit into inverse picobarns (`pb^-1`).
    pub const fn to_inv_pb_factor(self) -> f64 {
        match self {
            Self::InvMb => 1.0e-9,
            Self::InvNb => 1.0e-3,
            Self::InvPb => 1.0,
            Self::InvFb => 1.0e3,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvMb => "mb^-1",
            Self::InvNb => "nb^-1",
            Self::InvPb => "pb^-1",
            Self::InvFb => "fb^-1",
        }
    }
}

impl fmt::Display for LumiUnit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Sign policy for a cross section.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SignPolicy {
    /// Default for all normalizable samples: strictly finite and `> 0.0`.
    #[default]
    StrictlyPositive,
    /// Explicit opt-in only for negative-net-xsec off-shell interference samples (e.g. `gg -> H* + box`).
    SignedInterference,
}

/// Explicit normalization choice required for `SignPolicy::SignedInterference` samples.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignedNormPolicy {
    /// Use the algebraic signed cross section directly (`lumi * sigma_signed`).
    AlgebraicSigned,
    /// Use the absolute magnitude (`lumi * |sigma_signed|`) while preserving per-event weight signs.
    AbsoluteMagnitude,
}

impl SignedNormPolicy {
    /// Canonical snake_case string identifier used in serialized files, reports, and Python.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AlgebraicSigned => "algebraic_signed",
            Self::AbsoluteMagnitude => "absolute_magnitude",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCrossSection {
    pb: f64,
    #[serde(default)]
    sign_policy: SignPolicy,
}

impl TryFrom<RawCrossSection> for CrossSection {
    type Error = XsecError;

    fn try_from(raw: RawCrossSection) -> Result<Self> {
        let signed = raw.sign_policy == SignPolicy::SignedInterference;
        Self::from_unit_with_sign(raw.pb, XsecUnit::Pb, signed)
    }
}

/// Typed cross section with enforced units and sign policy.
///
/// Intentionally has no bare `.value()` accessor and no `From<f64>` / `Into<f64>` conversion:
/// callers always choose an explicit unit accessor (`.pb()`, `.fb()`, `.nb()`, `.mb()`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "RawCrossSection")]
pub struct CrossSection {
    pb: f64,
    #[serde(default)]
    sign_policy: SignPolicy,
}

impl CrossSection {
    /// Construct a strictly positive cross section from a value and unit.
    pub fn from_unit(value: f64, unit: XsecUnit) -> Result<Self> {
        if value.is_finite() && value <= 0.0 {
            return Err(XsecError::NonPositiveCrossSection {
                value,
                unit: unit.as_str(),
            });
        }
        let xsec = Self::convert(value, unit, SignPolicy::StrictlyPositive)?;
        if xsec.pb <= 0.0 {
            return Err(XsecError::value(
                "cross_section",
                value,
                "underflows strictly positive pb range after unit conversion",
            ));
        }
        Ok(xsec)
    }

    /// Construct an explicitly signed interference cross section (allows negative or zero finite values).
    pub fn from_unit_signed(value: f64, unit: XsecUnit) -> Result<Self> {
        Self::convert(value, unit, SignPolicy::SignedInterference)
    }

    /// Convert a finite value to pb; the sign is the caller's responsibility.
    fn convert(value: f64, unit: XsecUnit, sign_policy: SignPolicy) -> Result<Self> {
        if !value.is_finite() {
            return Err(XsecError::value("cross_section", value, "must be finite"));
        }
        let pb = value * unit.to_pb_factor();
        if !pb.is_finite() {
            return Err(XsecError::value(
                "cross_section",
                value,
                "overflows finite pb range after unit conversion",
            ));
        }
        Ok(Self { pb, sign_policy })
    }

    /// [`Self::from_unit_signed`] when `signed`, otherwise [`Self::from_unit`].
    pub(crate) fn from_unit_with_sign(value: f64, unit: XsecUnit, signed: bool) -> Result<Self> {
        if signed {
            Self::from_unit_signed(value, unit)
        } else {
            Self::from_unit(value, unit)
        }
    }

    pub fn from_mb(value: f64) -> Result<Self> {
        Self::from_unit(value, XsecUnit::Mb)
    }

    pub fn from_nb(value: f64) -> Result<Self> {
        Self::from_unit(value, XsecUnit::Nb)
    }

    pub fn from_pb(value: f64) -> Result<Self> {
        Self::from_unit(value, XsecUnit::Pb)
    }

    pub fn from_fb(value: f64) -> Result<Self> {
        Self::from_unit(value, XsecUnit::Fb)
    }

    pub fn mb(self) -> f64 {
        self.in_unit(XsecUnit::Mb)
    }

    pub fn nb(self) -> f64 {
        self.in_unit(XsecUnit::Nb)
    }

    pub fn pb(self) -> f64 {
        self.pb
    }

    pub fn fb(self) -> f64 {
        self.in_unit(XsecUnit::Fb)
    }

    pub fn in_unit(self, unit: XsecUnit) -> f64 {
        self.pb / unit.to_pb_factor()
    }

    pub const fn sign_policy(self) -> SignPolicy {
        self.sign_policy
    }

    pub const fn is_signed(self) -> bool {
        matches!(self.sign_policy, SignPolicy::SignedInterference)
    }

    /// Multiply by a dimensionless scale factor (e.g. BR, filter efficiency, k-factor, multiplicity).
    pub fn checked_scale(self, factor: f64) -> Result<Self> {
        if !factor.is_finite() {
            return Err(XsecError::value("scale_factor", factor, "must be finite"));
        }
        let pb = self.pb * factor;
        if !pb.is_finite() {
            return Err(XsecError::value(
                "cross_section",
                pb,
                "scaled cross section overflows finite pb range",
            ));
        }
        if !self.is_signed() && factor <= 0.0 {
            return Err(XsecError::value(
                "scale_factor",
                factor,
                "must be strictly positive for non-signed cross section",
            ));
        }
        Self::from_unit_with_sign(pb, XsecUnit::Pb, self.is_signed())
    }

    /// Add two cross sections with matching sign semantics.
    pub fn checked_add(self, other: Self) -> Result<Self> {
        let sum = self.pb + other.pb;
        if !sum.is_finite() {
            return Err(XsecError::value(
                "cross_section",
                sum,
                "summed cross section overflows finite pb range",
            ));
        }
        Self::from_unit_with_sign(sum, XsecUnit::Pb, self.is_signed() || other.is_signed())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLuminosity {
    inv_pb: f64,
}

impl TryFrom<RawLuminosity> for Luminosity {
    type Error = XsecError;

    fn try_from(raw: RawLuminosity) -> Result<Self> {
        Self::from_unit(raw.inv_pb, LumiUnit::InvPb)
    }
}

/// Typed integrated luminosity. Always finite and strictly positive.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "RawLuminosity")]
pub struct Luminosity {
    inv_pb: f64,
}

impl Luminosity {
    pub fn from_unit(value: f64, unit: LumiUnit) -> Result<Self> {
        if !value.is_finite() || value <= 0.0 {
            return Err(XsecError::value(
                "luminosity",
                value,
                "must be finite and strictly positive",
            ));
        }
        let inv_pb = value * unit.to_inv_pb_factor();
        if !inv_pb.is_finite() {
            return Err(XsecError::value(
                "luminosity",
                value,
                "overflows finite pb^-1 range after unit conversion",
            ));
        }
        if inv_pb <= 0.0 {
            return Err(XsecError::value(
                "luminosity",
                value,
                "underflows strictly positive pb^-1 range after unit conversion",
            ));
        }
        Ok(Self { inv_pb })
    }

    pub fn from_inv_mb(value: f64) -> Result<Self> {
        Self::from_unit(value, LumiUnit::InvMb)
    }

    pub fn from_inv_nb(value: f64) -> Result<Self> {
        Self::from_unit(value, LumiUnit::InvNb)
    }

    pub fn from_inv_pb(value: f64) -> Result<Self> {
        Self::from_unit(value, LumiUnit::InvPb)
    }

    pub fn from_inv_fb(value: f64) -> Result<Self> {
        Self::from_unit(value, LumiUnit::InvFb)
    }

    pub fn inv_mb(self) -> f64 {
        self.inv_pb / LumiUnit::InvMb.to_inv_pb_factor()
    }

    pub fn inv_nb(self) -> f64 {
        self.inv_pb / LumiUnit::InvNb.to_inv_pb_factor()
    }

    pub fn inv_pb(self) -> f64 {
        self.inv_pb
    }

    pub fn inv_fb(self) -> f64 {
        self.inv_pb / LumiUnit::InvFb.to_inv_pb_factor()
    }

    /// Dimensionally consistent expected event count `L * sigma` for strictly positive cross sections.
    ///
    /// Refuses `SignPolicy::SignedInterference` unless the caller uses `expected_yield_signed`.
    pub fn expected_yield(self, xsec: CrossSection) -> Result<f64> {
        if xsec.is_signed() {
            return Err(XsecError::SignedNormalizationRequired);
        }
        Ok(self.expected_yield_signed(xsec, SignedNormPolicy::AlgebraicSigned))
    }

    /// Expected event count with explicit handling for `SignPolicy::SignedInterference`.
    pub fn expected_yield_signed(self, xsec: CrossSection, policy: SignedNormPolicy) -> f64 {
        match policy {
            SignedNormPolicy::AlgebraicSigned => self.inv_pb * xsec.pb(),
            SignedNormPolicy::AbsoluteMagnitude => self.inv_pb * xsec.pb().abs(),
        }
    }
}
