//! Resolution of locked sample cross sections and uncertainties, evaluating deferred off-node
//! samples from pinned packs when a registry is provided.

use std::borrow::Cow;
use std::collections::BTreeMap;

use super::{
    check_br_literal, check_scalar_factor, resolve_pinned_process_strict, LockedFactors,
    LockedSample, PackRegistry,
};
use crate::error::{Result, XsecError};
use crate::sample::BrTerm;
use crate::unc::{combine_repeated_brs, TheoryUnc};

/// A sample's cross section, as recorded in the lock or evaluated from the pinned packs.
pub(crate) struct SampleNumbers<'a> {
    pub(crate) xsec_pb: f64,
    /// Absent for an overridden sample, whose value is not a product of factors.
    pub(crate) factors: Option<Cow<'a, LockedFactors>>,
    pub(crate) unc: Option<Cow<'a, TheoryUnc>>,
    pub(crate) implied_k: Option<f64>,
}

impl LockedSample {
    /// Resolves this sample's cross section and uncertainties, or returns `None` if deferred and
    /// no `registry` is provided.
    pub(crate) fn numbers(
        &self,
        registry: Option<&PackRegistry>,
    ) -> Result<Option<SampleNumbers<'_>>> {
        let recorded_unc = self.unc.as_ref().map(Cow::Borrowed);
        if let Some(xsec_pb) = self.xsec_pb {
            let factors = self.factors.as_ref().filter(|_| !self.overridden);
            return Ok(Some(SampleNumbers {
                xsec_pb,
                factors: factors.map(Cow::Borrowed),
                unc: recorded_unc,
                implied_k: self.implied_k,
            }));
        }
        let Some(registry) = registry.filter(|_| !self.overridden) else {
            return Ok(None);
        };
        let Some((xsec_pb, factors, unc)) = self.evaluate_deferred(registry)? else {
            return Ok(None);
        };
        let implied_k = self.implied_k.or_else(|| {
            let generator_pb = self.generator_xsec_pb?;
            if generator_pb.is_finite() && generator_pb != 0.0 {
                Some(xsec_pb / generator_pb)
            } else {
                None
            }
        });
        Ok(Some(SampleNumbers {
            xsec_pb,
            factors: Some(Cow::Owned(factors)),
            unc: recorded_unc.or(unc.map(Cow::Owned)),
            implied_k,
        }))
    }

    /// Evaluate the pinned recipe: anchor times branching ratios times scalar factors, with the
    /// uncertainty of a repeated branching ratio scaling linearly.
    fn evaluate_deferred(
        &self,
        registry: &PackRegistry,
    ) -> Result<Option<(f64, LockedFactors, Option<TheoryUnc>)>> {
        let (anchor_pb, anchor_unc) = if let Some(reference) = &self.process {
            let (_, process) = resolve_pinned_process_strict(reference, self.sqrt_s_gev, registry)?;
            let eval = process.evaluate(&process.select_params(&self.params))?;
            (eval.xsec.pb(), Some(eval.unc))
        } else if let Some(generator_pb) = self.generator_xsec_pb {
            (generator_pb, None)
        } else {
            return Ok(None);
        };

        let mut factors = LockedFactors {
            anchor_pb,
            br: 1.0,
            filter_eff: 1.0,
            multiplicity: 1.0,
            k_factor: 1.0,
            k_ew: 1.0,
        };
        let mut br_uncs: BTreeMap<String, (TheoryUnc, usize)> = BTreeMap::new();
        if let Some(recipe) = &self.deferred_recipe {
            for term in &recipe.br {
                match term {
                    BrTerm::Ref(reference) => {
                        let (pack, br) = registry.resolve_br(reference)?;
                        let (value, unc) = br.evaluate(&self.params)?;
                        factors.br *= value;
                        br_uncs
                            .entry(format!("{}@{}", br.id, pack.edition))
                            .and_modify(|(_, count)| *count += 1)
                            .or_insert((unc, 1));
                    }
                    BrTerm::Literal(literal) => factors.br *= check_br_literal(literal.value)?,
                }
            }
            for (field, value) in recipe.scalars() {
                check_scalar_factor(field, value)?;
            }
            factors.filter_eff = recipe.filter_eff;
            factors.multiplicity = recipe.multiplicity;
            factors.k_factor = recipe.k_factor;
            factors.k_ew = recipe.k_ew;
        }

        let xsec_pb = anchor_pb
            * factors.br
            * factors.filter_eff
            * factors.multiplicity
            * factors.k_factor
            * factors.k_ew;
        if !xsec_pb.is_finite() {
            return Err(XsecError::value(
                "xsec_pb",
                xsec_pb,
                "resolved effective cross section must be finite",
            ));
        }
        let unc = combine_repeated_brs(self.process.as_deref(), anchor_unc.as_ref(), br_uncs)?;
        Ok(Some((xsec_pb, factors, unc)))
    }
}
