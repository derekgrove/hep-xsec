pub mod pchip;
pub mod rectilinear;

pub use pchip::Grid1D;
pub use rectilinear::{DiscreteGrid, RectilinearGrid};

use crate::error::{Result, XsecError};
use crate::unc::{AsymRel, TheoryUnc, UncComponent};

/// Linearly interpolate two `TheoryUnc` records at weight `t in [0, 1]`.
///
/// Relative uncertainties are always interpolated linearly (never with PCHIP).
pub(crate) fn lerp_unc(a: &TheoryUnc, b: &TheoryUnc, t: f64) -> Result<TheoryUnc> {
    let given_total = match (a.given_total, b.given_total) {
        (Some(ga), Some(gb)) => Some(AsymRel::new(
            ga.down + t * (gb.down - ga.down),
            ga.up + t * (gb.up - ga.up),
        )?),
        (None, None) => None,
        _ => {
            return Err(XsecError::InvalidUncertainty(
                "inconsistent given_total across adjacent grid nodes".to_string(),
            ))
        }
    };

    let mut components = std::collections::BTreeMap::new();
    for (k, ca) in &a.components {
        let cb = b.components.get(k).ok_or_else(|| {
            XsecError::InvalidUncertainty(format!(
                "component '{k}' missing on adjacent grid node during interpolation"
            ))
        })?;
        let corr = if ca.correlation == cb.correlation {
            ca.correlation.clone()
        } else {
            None
        };
        components.insert(
            k.clone(),
            UncComponent::new(
                ca.down + t * (cb.down - ca.down),
                ca.up + t * (cb.up - ca.up),
                corr,
            )?,
        );
    }
    if components.len() != b.components.len() {
        return Err(XsecError::InvalidUncertainty(
            "mismatched uncertainty component keys across adjacent grid nodes".to_string(),
        ));
    }
    TheoryUnc::new(a.total_rule, given_total, components)
}
