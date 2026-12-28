//! Rounds table numbers and splits off powers of ten, independent of the output format.

use super::LatexRounding;
use crate::unc::AsymRel;
use crate::util::{normalize_zero, trim_decimal_zeros};

/// Magnitudes written without a power of ten.
const FIXED_POINT: std::ops::Range<f64> = 1.0e-3..1.0e6;

/// The digits of a table number.
pub(super) struct Number {
    pub(super) central: String,
    /// The up and down uncertainty, to the same decimal place as `central`.
    pub(super) unc: Option<(String, String)>,
    /// Power of ten that multiplies everything else.
    pub(super) exponent: Option<i32>,
    pub(super) unit: Option<&'static str>,
}

impl Number {
    fn new(central: String, exponent: Option<i32>) -> Self {
        Self {
            central,
            unc: None,
            exponent,
            unit: None,
        }
    }

    /// The shortest decimal that reads back as `value`.
    pub(super) fn exact(value: f64) -> Self {
        let value = normalize_zero(value);
        if value.is_finite() && value != 0.0 && !FIXED_POINT.contains(&value.abs()) {
            let text = format!("{value:e}");
            if let Some((mantissa, exponent)) = text.split_once('e') {
                return Self::new(mantissa.to_string(), exponent.parse().ok());
            }
        }
        Self::new(value.to_string(), None)
    }

    /// Formats `value` and its uncertainty rounded to the decimal place chosen by `rounding` on
    /// the smaller non-zero bound, falling back to [`Self::exact`] when the uncertainty is absent
    /// or negligible.
    pub(super) fn with_unc(value: f64, unc: Option<AsymRel>, rounding: LatexRounding) -> Self {
        unc.and_then(|unc| Self::rounded_to_unc(value, unc, rounding))
            .unwrap_or_else(|| Self::exact(value))
    }

    fn rounded_to_unc(value: f64, unc: AsymRel, rounding: LatexRounding) -> Option<Self> {
        const MIN_DISPLAY_REL_UNC: f64 = 5.0e-13;

        let size = value.abs();
        let [up, down] = [unc.up, unc.down].map(|rel| {
            if rel >= MIN_DISPLAY_REL_UNC {
                size * rel
            } else {
                0.0
            }
        });
        if !up.is_finite() || !down.is_finite() {
            return None;
        }
        let nonzero = [up, down].into_iter().filter(|bound| *bound > 0.0);
        let smaller = nonzero.reduce(f64::min)?;

        let is_fixed = FIXED_POINT.contains(&size) && smaller >= 1.0e-4;
        let mut exponent = (!is_fixed).then(|| decade(size.max(smaller)));
        let scale = exponent.map_or(1.0, |exponent| libm::pow(10.0, f64::from(-exponent)));
        let round_all = |values: [f64; 4]| {
            let step = uncertainty_step(values[3], rounding);
            (step, values.map(|value| round_to_step(value, step)))
        };
        let scaled = [value, up, down, smaller].map(|value| value * scale);
        let (mut step, mut rounded) = round_all(scaled);
        if let Some(exponent) = &mut exponent {
            if is_carried(rounded[0]) {
                *exponent += 1;
                (step, rounded) = round_all(scaled.map(|value| value * 0.1));
            }
        }
        let [value, up, down, _] = rounded;
        if up == 0.0 && down == 0.0 {
            return None;
        }
        let decimals = usize::try_from(-step).unwrap_or(0);
        Some(Self {
            unc: Some((format!("{up:.decimals$}"), format!("{down:.decimals$}"))),
            ..Self::new(format!("{value:.decimals$}"), exponent)
        })
    }

    /// A branching ratio or filter efficiency to 4 significant digits, so products do not print
    /// IEEE-754 noise and rare decays do not print as zero.
    pub(super) fn ratio(value: f64) -> Self {
        if !value.is_finite() || value == 0.0 {
            return Self::new(normalize_zero(value).to_string(), None);
        }
        let (mantissa, exponent) = rounded_mantissa(value, -3);
        let (text, exponent) = if (-3..6).contains(&exponent) {
            let decimals = usize::try_from(3 - exponent).unwrap_or(0);
            let ratio = normalize_zero(mantissa * libm::pow(10.0, f64::from(exponent)));
            (format!("{ratio:.decimals$}"), None)
        } else {
            (format!("{mantissa:.3}"), Some(exponent))
        };
        Self::new(trim_decimal_zeros(&text).to_string(), exponent)
    }

    /// A k-factor to 3 decimals, or with a power of ten when it is very large or small.
    pub(super) fn factor(value: f64) -> Self {
        if !value.is_finite() || value == 0.0 {
            return Self::new(normalize_zero(value).to_string(), None);
        }
        let size = value.abs();
        if FIXED_POINT.contains(&size) {
            return Self::new(format!("{value:.3}"), None);
        }
        let exact = value.to_string();
        if (1.0e-4..1.0e-3).contains(&size) && exact.len() <= 8 {
            return Self::new(exact, None);
        }
        let (mantissa, exponent) = rounded_mantissa(value, -2);
        Self::new(format!("{mantissa:.2}"), Some(exponent))
    }
}

/// Exponent of the power of ten at or below a positive number.
fn decade(value: f64) -> i32 {
    libm::floor(libm::log10(value)) as i32
}

/// Whether rounding carried a mantissa up to ten.
fn is_carried(mantissa: f64) -> bool {
    mantissa.abs() >= 10.0 - 1e-12
}

/// `value` as a mantissa rounded to a multiple of `10^step`, and its power of ten.
fn rounded_mantissa(value: f64, step: i32) -> (f64, i32) {
    let at = |exponent: i32| round_to_step(value * libm::pow(10.0, f64::from(-exponent)), step);
    let exponent = decade(value.abs());
    let mantissa = at(exponent);
    if is_carried(mantissa) {
        (at(exponent + 1), exponent + 1)
    } else {
        (mantissa, exponent)
    }
}

/// Power of ten of the last digit shown for an uncertainty, at least `10^-12`:
/// - [`LatexRounding::SigFig2`] keeps 2 significant digits.
/// - [`LatexRounding::Pdg354`] looks at the 3 leading digits: 100 to 354 keep 2 digits, 355 to 949
///   keep 1, and 950 to 999 round up to 1000 and keep 2.
fn uncertainty_step(unc: f64, rounding: LatexRounding) -> i32 {
    const MIN_STEP: i32 = -12;

    let exponent = decade(unc);
    let step = match rounding {
        LatexRounding::SigFig2 => {
            let step = (exponent - 1).max(MIN_STEP);
            let rounded = round_to_step(unc, step);
            // Rounding up into the next decade (0.996 to 1.0) would otherwise keep a third digit.
            if rounded > 0.0 {
                step.max(decade(rounded * (1.0 + 1e-12)) - 1)
            } else {
                step
            }
        }
        LatexRounding::Pdg354 => {
            let leading_digits = |exponent: i32| {
                libm::floor(unc * libm::pow(10.0, f64::from(2 - exponent)) + 1e-9) as i32
            };
            let exponent = if leading_digits(exponent) < 100 {
                exponent - 1
            } else {
                exponent
            };
            if leading_digits(exponent) <= 354 {
                exponent - 1
            } else {
                exponent
            }
        }
    };
    step.max(MIN_STEP)
}

/// Round to a multiple of `10^step`, taking values within rounding error of a tie away from zero.
fn round_to_step(value: f64, step: i32) -> f64 {
    if !value.is_finite() || value == 0.0 {
        return 0.0;
    }
    let round = |steps: f64| {
        let nudge = 1.0e-12 * steps.abs().max(1.0);
        libm::round(steps + steps.signum() * nudge)
    };
    let size = libm::pow(10.0, f64::from(step.abs()));
    normalize_zero(if step < 0 {
        round(value * size) / size
    } else {
        round(value / size) * size
    })
}
