//! Escapes plain text for LaTeX, BibTeX, and Markdown.

use std::fmt::Write as _;

/// Escape LaTeX special characters and common physics Unicode symbols in plain text
/// (sample names, process IDs, captions, footnotes, and provenance labels).
///
/// Uses `\ensuremath{...}` for Greek/math/superscript/subscript/accent symbols so the output
/// compiles cleanly in BOTH text mode and math mode under `pdflatex`, and guarantees pure-ASCII
/// output (any unmapped non-ASCII code point becomes `\texttt{U+XXXX}`) so `pdflatex` never
/// crashes on Unicode.
/// Never call this on `\cite{...}` keys or raw math-mode expressions.
pub fn escape_latex(s: &str) -> String {
    escape_with(s, |_| None)
}

/// Escape a BibTeX field value. BibTeX counts braces even when backslash-escaped, so literal braces
/// become balanced macros; `<`, `>`, and `|` remain unchanged.
pub(in crate::export) fn escape_bibtex_value(value: &str) -> String {
    escape_with(value, |ch| match ch {
        '{' => Some("\\textbraceleft{}"),
        '}' => Some("\\textbraceright{}"),
        '\n' | '\r' => Some(" "),
        '<' => Some("<"),
        '>' => Some(">"),
        '|' => Some("|"),
        _ => None,
    })
}

pub(super) fn escape_md(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('_', "\\_")
        .replace('\n', " ")
}

/// LaTeX escaping, except where `replacement` has its own text for a character.
fn escape_with(text: &str, replacement: impl Fn(char) -> Option<&'static str>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if let Some(accent) = combining_accent(ch) {
            let _ = write!(out, "\\ensuremath{{{accent}{{}}}}");
            continue;
        }
        let letter = math_letter(ch);
        if letter.is_some() || ch.is_ascii_alphanumeric() {
            if let Some(accent) = chars.peek().copied().and_then(combining_accent) {
                chars.next();
                let _ = match letter {
                    Some(letter) => write!(out, "\\ensuremath{{{accent}{{{letter}}}}}"),
                    None => write!(out, "\\ensuremath{{{accent}{{{ch}}}}}"),
                };
                continue;
            }
        }
        if let Some(text) = replacement(ch).or_else(|| text_macro(ch)) {
            out.push_str(text);
        } else if let Some(math) = letter.or_else(|| math_symbol(ch)) {
            let _ = write!(out, "\\ensuremath{{{math}}}");
        } else if ch.is_ascii() {
            out.push(ch);
        } else {
            let _ = write!(out, "\\texttt{{U+{:04X}}}", ch as u32);
        }
    }
    out
}

fn combining_accent(ch: char) -> Option<&'static str> {
    match ch {
        '\u{0302}' => Some("\\hat"),
        '\u{0303}' => Some("\\tilde"),
        '\u{0304}' => Some("\\bar"),
        _ => None,
    }
}

/// Non-ASCII letters that can carry an accent, in math mode.
fn math_letter(ch: char) -> Option<&'static str> {
    Some(match ch {
        // Lowercase Greek
        'α' => "\\alpha",
        'β' => "\\beta",
        'γ' => "\\gamma",
        'δ' => "\\delta",
        'ε' => "\\varepsilon",
        'ϵ' => "\\epsilon",
        'ζ' => "\\zeta",
        'η' => "\\eta",
        'θ' => "\\theta",
        'ϑ' => "\\vartheta",
        'ι' => "\\iota",
        'κ' => "\\kappa",
        'λ' => "\\lambda",
        'μ' => "\\mu",
        'ν' => "\\nu",
        'ξ' => "\\xi",
        'ο' => "o",
        'π' => "\\pi",
        'ϖ' => "\\varpi",
        'ρ' => "\\rho",
        'ϱ' => "\\varrho",
        'ς' => "\\varsigma",
        'σ' => "\\sigma",
        'τ' => "\\tau",
        'υ' => "\\upsilon",
        'φ' => "\\varphi",
        'ϕ' => "\\phi",
        'χ' => "\\chi",
        'ψ' => "\\psi",
        'ω' => "\\omega",
        // Uppercase Greek
        'Α' => "A",
        'Β' => "B",
        'Γ' => "\\Gamma",
        'Δ' => "\\Delta",
        'Ε' => "E",
        'Ζ' => "Z",
        'Η' => "H",
        'Θ' => "\\Theta",
        'Ι' => "I",
        'Κ' => "K",
        'Λ' => "\\Lambda",
        'Μ' => "M",
        'Ν' => "N",
        'Ξ' => "\\Xi",
        'Ο' => "O",
        'Π' => "\\Pi",
        'Ρ' => "P",
        'Σ' => "\\Sigma",
        'Τ' => "T",
        'Υ' => "\\Upsilon",
        'Φ' => "\\Phi",
        'Χ' => "X",
        'Ψ' => "\\Psi",
        'Ω' => "\\Omega",
        'ℓ' => "\\ell",
        _ => return None,
    })
}

/// Operators, relations, arrows, subscripts and superscripts, in math mode.
fn math_symbol(ch: char) -> Option<&'static str> {
    Some(match ch {
        '<' => "<",
        '>' => ">",
        '|' => "|",
        '⊗' => "\\otimes",
        '⊕' => "\\oplus",
        '±' => "\\pm",
        '∓' => "\\mp",
        '×' => "\\times",
        '·' => "\\cdot",
        '≤' => "\\leq",
        '≥' => "\\geq",
        '≠' => "\\neq",
        '≈' => "\\approx",
        '∼' => "\\sim",
        '≡' => "\\equiv",
        '∝' => "\\propto",
        '→' => "\\to",
        '←' => "\\leftarrow",
        '↔' => "\\leftrightarrow",
        '⇒' => "\\Rightarrow",
        '√' => "\\surd",
        '∞' => "\\infty",
        '∈' => "\\in",
        '∉' => "\\notin",
        '∂' => "\\partial",
        '∇' => "\\nabla",
        '−' => "-",
        '°' => "{}^{\\circ}",
        '′' => "{}^{\\prime}",
        '⁰' => "{}^{0}",
        '¹' => "{}^{1}",
        '²' => "{}^{2}",
        '³' => "{}^{3}",
        '⁴' => "{}^{4}",
        '⁵' => "{}^{5}",
        '⁶' => "{}^{6}",
        '⁷' => "{}^{7}",
        '⁸' => "{}^{8}",
        '⁹' => "{}^{9}",
        '⁻' => "{}^{-}",
        '⁺' => "{}^{+}",
        '₀' => "{}_{0}",
        '₁' => "{}_{1}",
        '₂' => "{}_{2}",
        '₃' => "{}_{3}",
        '₄' => "{}_{4}",
        '₅' => "{}_{5}",
        '₆' => "{}_{6}",
        '₇' => "{}_{7}",
        '₈' => "{}_{8}",
        '₉' => "{}_{9}",
        '₋' => "{}_{-}",
        '₊' => "{}_{+}",
        _ => return None,
    })
}

/// LaTeX specials and typographic punctuation, in text mode.
fn text_macro(ch: char) -> Option<&'static str> {
    Some(match ch {
        '\\' => "\\textbackslash{}",
        '{' => "\\{",
        '}' => "\\}",
        '_' => "\\_",
        '%' => "\\%",
        '&' => "\\&",
        '#' => "\\#",
        '$' => "\\$",
        '~' => "\\textasciitilde{}",
        '^' => "\\textasciicircum{}",
        '–' => "--",
        '—' => "---",
        '‘' => "`",
        '’' => "'",
        '“' => "``",
        '”' => "''",
        '…' => "\\ldots{}",
        '\u{00A0}' => "~",
        _ => return None,
    })
}
