//! Derivations written out as equations, in plain text or LaTeX.

use std::collections::{BTreeMap, BTreeSet};

use super::{
    axis_transform, format_entry_label, is_linear_in_value, Derivation, DerivedOp, ProductFactor,
};
use crate::export::latex::escape_latex;
use crate::interp::hermite_basis;
use crate::process::{AxisScale, InterpMethod};
use crate::units::XsecUnit;

/// Left- and right-hand side of an equation.
pub(super) type Equation = (String, String);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Notation {
    Plain,
    Latex,
}

impl Notation {
    fn text(self, text: &str) -> String {
        match self {
            Self::Plain => text.to_string(),
            Self::Latex => format!("\\text{{{}}}", escape_latex(text)),
        }
    }

    pub(super) fn quantity(self, value: f64, unit: Option<XsecUnit>) -> String {
        match (self, unit) {
            (_, None) => value.to_string(),
            (Self::Plain, Some(unit)) => format!("{value} {unit}"),
            (Self::Latex, Some(unit)) => format!("{value}\\,\\mathrm{{{unit}}}"),
        }
    }

    /// `sigma_gen(sample)` or `sigma_eff(sample)`.
    fn sigma(self, subscript: &str, sample: &str) -> String {
        let sample = self.text(sample);
        match self {
            Self::Plain => format!("sigma_{subscript}({sample})"),
            Self::Latex => format!("\\sigma_{{\\mathrm{{{subscript}}}}}({sample})"),
        }
    }

    /// Returns the pack entry's LaTeX/math symbol if set, otherwise formats its pack/edition/id label.
    fn entry(self, symbol: Option<&String>, (pack, edition, id): (&str, &str, &str)) -> String {
        match symbol {
            Some(symbol) => symbol.clone(),
            None => self.text(&format_entry_label(pack, edition, id)),
        }
    }

    /// Formats axis coordinates as `(m_h=125, tan_beta=2)`, or returns empty if `coords` is empty.
    pub(super) fn coordinates(self, coords: &BTreeMap<String, f64>) -> String {
        if coords.is_empty() {
            return String::new();
        }
        let (equals, separator) = match self {
            Self::Plain => ("=", ", "),
            Self::Latex => (" = ", ",\\,"),
        };
        let coords: Vec<String> = coords
            .iter()
            .map(|(axis, value)| format!("{}{equals}{value}", self.text(axis)))
            .collect();
        format!("({})", coords.join(separator))
    }

    fn times(self) -> &'static str {
        match self {
            Self::Plain => " * ",
            Self::Latex => " \\times ",
        }
    }

    fn power(self, base: &str, exponent: i32) -> String {
        match self {
            Self::Plain => format!("{base}^{exponent}"),
            Self::Latex => format!("{base}^{{{exponent}}}"),
        }
    }

    fn sqrt(self, argument: &str) -> String {
        match self {
            Self::Plain => format!("sqrt({argument})"),
            Self::Latex => format!("\\sqrt{{{argument}}}"),
        }
    }

    /// The operation of a derived entry applied to its inputs, given as symbols or as numbers.
    fn operation(
        self,
        op: DerivedOp,
        factor: Option<f64>,
        inputs: &[String],
        are_symbols: bool,
    ) -> String {
        let group = |input: &String| {
            if are_symbols {
                format!("({input})")
            } else {
                input.clone()
            }
        };
        match (op, inputs) {
            (DerivedOp::Sum, _) => inputs.join(" + "),
            (DerivedOp::Product, _) => inputs.join(self.times()),
            (DerivedOp::Scale, _) => {
                let factor = factor.unwrap_or(1.0);
                format!("{factor}{}{}", self.times(), inputs.join(self.times()))
            }
            (DerivedOp::OneMinus, _) => format!("1 - ({})", inputs.join(" + ")),
            (DerivedOp::Ratio, [numerator, denominator]) => match self {
                Self::Plain => format!("{} / {}", group(numerator), group(denominator)),
                Self::Latex => format!("\\frac{{{numerator}}}{{{denominator}}}"),
            },
            (DerivedOp::LinearPlusQuadrature, [linear, in_quadrature @ ..]) => {
                let squares: Vec<String> = in_quadrature
                    .iter()
                    .map(|input| match self {
                        Self::Plain => self.power(input, 2),
                        Self::Latex => self.power(&group(input), 2),
                    })
                    .collect();
                format!("{linear} + {}", self.sqrt(&squares.join(" + ")))
            }
            (DerivedOp::Sqrt, [input]) => self.sqrt(input),
            _ => inputs.join(", "),
        }
    }

    /// Symbols and numbers of a product, each factor raised to its power.
    fn product(self, factors: &[ProductFactor]) -> Equation {
        let raise = |base: String, needs_group: bool, exponent: i32| {
            if exponent == 1 {
                base
            } else if needs_group {
                self.power(&format!("({base})"), exponent)
            } else {
                self.power(&base, exponent)
            }
        };
        let symbols: Vec<String> = match self {
            Self::Plain => factors
                .iter()
                .map(|factor| raise(factor.label.clone(), true, factor.power))
                .collect(),
            Self::Latex => {
                // Avoid reusing an identical symbol across distinct factors.
                let mut labels_by_symbol: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
                for factor in factors {
                    if let Some(symbol) = factor.node.symbol() {
                        let labels = labels_by_symbol.entry(symbol).or_default();
                        labels.insert(&factor.label);
                    }
                }
                let is_unambiguous = |symbol: &&str| labels_by_symbol[symbol].len() == 1;
                factors
                    .iter()
                    .map(|factor| {
                        let base = match factor.node.symbol().filter(is_unambiguous) {
                            Some(symbol) => symbol.to_string(),
                            None => self.text(&factor.label),
                        };
                        raise(base, true, factor.power)
                    })
                    .collect()
            }
        };
        let numbers: Vec<String> = factors
            .iter()
            .map(|factor| {
                let value = factor.node.value();
                let needs_group = self == Self::Latex && value < 0.0;
                raise(value.to_string(), needs_group, factor.power)
            })
            .collect();
        (symbols.join(self.times()), numbers.join(self.times()))
    }
}

impl Derivation {
    fn symbol(&self) -> Option<&str> {
        match self {
            Self::Transcribed { symbol, .. }
            | Self::Derived { symbol, .. }
            | Self::Interpolated { symbol, .. } => symbol.as_deref(),
            _ => None,
        }
    }

    pub(super) fn equation(&self, notation: Notation) -> Equation {
        let quantity = notation.quantity(self.value(), self.unit());
        match self {
            Self::Transcribed {
                pack_id,
                edition,
                entry_id,
                coords,
                symbol,
                ..
            } => {
                let symbol = notation.entry(symbol.as_ref(), (pack_id, edition, entry_id));
                let coords = notation.coordinates(coords);
                (format!("{symbol}{coords}"), quantity)
            }
            Self::Derived {
                pack_id,
                edition,
                entry_id,
                op,
                factor,
                inputs,
                symbol,
                ..
            } => {
                let symbol = notation.entry(symbol.as_ref(), (pack_id, edition, entry_id));
                if inputs.is_empty() {
                    return (symbol, quantity);
                }
                let (symbols, numbers) = symbols_and_numbers(inputs, notation);
                let symbols = notation.operation(*op, *factor, &symbols, true);
                let numbers = notation.operation(*op, *factor, &numbers, false);
                match notation {
                    Notation::Plain => (
                        format!("{symbol} = {symbols}"),
                        format!("{numbers} = {quantity}"),
                    ),
                    Notation::Latex => (symbol, format!("{symbols} = {numbers} = {quantity}")),
                }
            }
            Self::Interpolated {
                pack_id,
                edition,
                entry_id,
                axis,
                query,
                symbol,
                ..
            } => {
                let symbol = notation.entry(symbol.as_ref(), (pack_id, edition, entry_id));
                let axis = notation.text(axis);
                let equals = match notation {
                    Notation::Plain => "=",
                    Notation::Latex => " = ",
                };
                let formula = self.interpolation_formula(notation);
                (
                    format!("{symbol}({axis}{equals}{query})"),
                    format!("{formula} = {quantity}"),
                )
            }
            Self::Product { factors, .. } => {
                let (symbols, numbers) = notation.product(factors);
                (symbols, format!("{numbers} = {quantity}"))
            }
            Self::Sum { terms, .. } => {
                let (symbols, numbers) = symbols_and_numbers(terms, notation);
                (
                    symbols.join(" + "),
                    format!("{} = {quantity}", numbers.join(" + ")),
                )
            }
            Self::UnitConversion {
                from,
                to,
                factor,
                inner,
                ..
            } => {
                let (symbols, formula) = inner.equation(notation);
                let is_interpolated = matches!(inner.as_ref(), Self::Interpolated { .. });
                let converted = notation.quantity(inner.value(), Some(*from));
                match notation {
                    Notation::Plain => (
                        format!("{symbols} * ({factor} {to}/{from})"),
                        if is_interpolated {
                            format!("{formula}; * {factor} {to}/{from} = {quantity}")
                        } else {
                            format!("{converted} * {factor} = {quantity}")
                        },
                    ),
                    Notation::Latex => {
                        let conversion = format!("{converted} \\times {factor} = {quantity}");
                        (
                            format!("{symbols} \\times {factor}\\,\\mathrm{{{to}/{from}}}"),
                            if is_interpolated {
                                format!("{formula} \\implies {conversion}")
                            } else {
                                conversion
                            },
                        )
                    }
                }
            }
            Self::GeneratorAnchor { sample, .. } => (notation.sigma("gen", sample), quantity),
            Self::Imported {
                pack_id,
                edition,
                entry_id,
                ..
            } => (notation.entry(None, (pack_id, edition, entry_id)), quantity),
            Self::Override { sample, reason, .. } => (
                notation.sigma("eff", sample),
                match notation {
                    Notation::Plain => format!("{quantity} [OVERRIDE: {reason}]"),
                    Notation::Latex => format!("{quantity}\\;\\text{{(override)}}"),
                },
            ),
            Self::Literal {
                label,
                unit_label,
                value,
                ..
            } => {
                let number = match (notation, unit_label) {
                    (_, None) => quantity,
                    (Notation::Plain, Some(unit)) => format!("{value} {unit}"),
                    (Notation::Latex, Some(unit)) => format!("{value}\\,{}", notation.text(unit)),
                };
                (notation.text(label), number)
            }
        }
    }

    fn interpolation_formula(&self, notation: Notation) -> String {
        let Self::Interpolated {
            method,
            axis,
            scale,
            t,
            lower,
            upper,
            pchip_slopes,
            value_space,
            ..
        } = self
        else {
            return String::new();
        };
        let (v0, v1) = (lower.value(), upper.value());
        let method_name = match (method, pchip_slopes) {
            (InterpMethod::Pchip, Some(_)) => "pchip",
            (InterpMethod::Pchip, None) => "linear (pchip <3-node fallback)",
            (InterpMethod::Linear, _) => "linear",
            (InterpMethod::None, _) => "none",
        };
        let scale_name = match scale {
            AxisScale::Log => "log",
            AxisScale::Linear => "linear",
        };
        let how = format!("{method_name}, {scale_name}");

        let is_linear = is_linear_in_value(*value_space, v0, v1);
        let slopes = pchip_slopes.filter(|_| *method == InterpMethod::Pchip && !is_linear);
        let Some((d0, d1)) = slopes else {
            return match (notation, is_linear) {
                (Notation::Plain, true) => {
                    format!("(1 - {t:.6}) * {v0} + {t:.6} * {v1} [{how}]")
                }
                (Notation::Plain, false) => {
                    format!("exp((1 - {t:.6}) * ln({v0}) + {t:.6} * ln({v1})) [{how}]")
                }
                (Notation::Latex, true) => format!(
                    "(1 - {t:.6})\\times {v0} + {t:.6}\\times {v1} \\;(\\text{{{how}}};\\;t={t:.6})"
                ),
                (Notation::Latex, false) => format!(
                    "\\exp\\!\\left((1 - {t:.6})\\ln {v0} + {t:.6}\\ln {v1}\\right) \\;(\\text{{{how}}};\\;t={t:.6})"
                ),
            };
        };

        let mut parameters = Vec::new();
        let mut width = None;
        let subscript = match notation {
            Notation::Plain => "",
            Notation::Latex => "_",
        };
        if let (Some(x0), Some(x1)) = (lower.coord(axis), upper.coord(axis)) {
            parameters.push(format!("x{subscript}0={x0}"));
            parameters.push(format!("x{subscript}1={x1}"));
            let ends = (axis_transform(*scale, x0), axis_transform(*scale, x1));
            if let (Ok(u0), Ok(u1)) = ends {
                width = Some(u1 - u0);
            }
        }
        parameters.push(format!("t={t:.6}"));
        parameters.extend(width.map(|h| format!("h={h:.6}")));
        parameters.push(format!("d{subscript}0={d0:.6}"));
        parameters.push(format!("d{subscript}1={d1:.6}"));
        match notation {
            Notation::Plain => {
                let (h00, h10, h01, h11) = hermite_basis(*t);
                format!(
                    "exp(h00(t)*ln({v0}) + h10(t)*h*d0 + h01(t)*ln({v1}) + h11(t)*h*d1) [{how}; {}; h00={h00:.6}, h10={h10:.6}, h01={h01:.6}, h11={h11:.6}]",
                    parameters.join(", ")
                )
            }
            Notation::Latex => format!(
                "\\exp\\!\\left(h_{{00}}(t)\\ln {v0} + h_{{10}}(t)\\,h\\,d_0 + h_{{01}}(t)\\ln {v1} + h_{{11}}(t)\\,h\\,d_1\\right) \\quad (\\text{{{how}}};\\;{})",
                parameters.join(",\\;")
            ),
        }
    }

    fn is_computed(&self) -> bool {
        match self {
            Self::Interpolated { .. }
            | Self::Sum { .. }
            | Self::Product { .. }
            | Self::Override { .. } => true,
            Self::Derived { inputs, .. } => !inputs.is_empty(),
            Self::UnitConversion { inner, .. } => inner.is_computed(),
            Self::Transcribed { .. }
            | Self::GeneratorAnchor { .. }
            | Self::Imported { .. }
            | Self::Literal { .. } => false,
        }
    }

    /// Collects deduplicated sub-equations for computed factors in bottom-up order.
    pub(super) fn sub_equations(&self, notation: Notation) -> Vec<Equation> {
        let mut equations = Vec::new();
        self.collect_sub_equations(notation, &mut equations);
        equations
    }

    fn collect_sub_equations(&self, notation: Notation, equations: &mut Vec<Equation>) {
        match self {
            Self::UnitConversion { inner, .. } => inner.collect_sub_equations(notation, equations),
            Self::Product { factors, .. } => {
                for factor in factors.iter().filter(|factor| factor.node.is_computed()) {
                    factor.node.collect_sub_equations(notation, equations);
                    let equation = factor.node.equation(notation);
                    if !equations.contains(&equation) {
                        equations.push(equation);
                    }
                }
            }
            _ => {}
        }
    }
}

fn symbols_and_numbers(nodes: &[Derivation], notation: Notation) -> (Vec<String>, Vec<String>) {
    nodes
        .iter()
        .map(|node| (node.equation(notation).0, node.value().to_string()))
        .unzip()
}
