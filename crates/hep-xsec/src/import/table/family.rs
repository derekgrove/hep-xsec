//! Recognizes kinematically binned sample names, such as `QCD_HT-1000to1500`.

use crate::util::strip_prefix_ignore_case;

/// Extract `(family_template, bin_lower_edge)` from common HEP binned sample names (HT, pT,
/// dilepton/invariant mass, or BSM single-mass scans). The template keeps the exact text around
/// the bin, so distinct eras or processes never share a family.
pub(super) fn binned_family(name: &str) -> Option<(String, f64)> {
    const RANGE_MARKERS: &[&str] = &[
        "PTZ", "PTV", "PTJ", "PTG", "P_T", "MLL", "MJJ", "MTT", "MASS", "HT", "PT", "MT", "M",
    ];
    const SINGLE_MARKERS: &[&str] = &[
        "MGLUINO", "MSTOP", "MSQUARK", "MSQ", "MSLEP", "MCHI", "MCH", "MASS", "MZP", "MWP", "MH",
        "M",
    ];
    // Ranges first (`HT-1000to1500`, `HT2000toInf`), then single masses (`Gluino_M-1000`).
    find_bin(
        name,
        RANGE_MARKERS,
        "BIN",
        starts_word_or_camel_case,
        match_range,
    )
    .or_else(|| find_bin(name, SINGLE_MARKERS, "MASS", starts_word, match_single))
}

/// Find the first place in `name` where `matches` reads a bin after one of `markers`, and replace
/// that text by a `<MARKER_KIND>` placeholder.
fn find_bin(
    name: &str,
    markers: &[&str],
    kind: &str,
    may_start_at: fn(&str, usize) -> bool,
    matches: fn(&str, &str) -> Option<(f64, usize)>,
) -> Option<(String, f64)> {
    let starts = name.char_indices().map(|(at, _)| at);
    starts.filter(|&at| may_start_at(name, at)).find_map(|at| {
        let (prefix, rest) = name.split_at(at);
        markers.iter().find_map(|marker| {
            let (edge, length) = matches(rest, marker)?;
            let suffix = &rest[length..];
            Some((format!("{prefix}<{marker}_{kind}>{suffix}"), edge))
        })
    })
}

fn starts_word(name: &str, at: usize) -> bool {
    at == 0 || matches!(name.as_bytes()[at - 1], b'_' | b'-' | b'/' | b'.' | b' ')
}

/// Also accepts a camel-case boundary, such as `LHEFilterPtZ-50To100`.
fn starts_word_or_camel_case(name: &str, at: usize) -> bool {
    let bytes = name.as_bytes();
    starts_word(name, at) || (bytes[at - 1].is_ascii_lowercase() && bytes[at].is_ascii_uppercase())
}

/// Match `<marker>[-_]<low>to<high>` at the start of `text`; `high` may be `Inf`. A dash may stand
/// for `to`, except after a bare `M`. Returns the low edge and the matched length.
fn match_range(text: &str, marker: &str) -> Option<(f64, usize)> {
    let rest = strip_prefix_ignore_case(text, marker)?;
    let rest = rest.strip_prefix(['-', '_']).unwrap_or(rest);
    let (low, rest) = take_number(rest)?;
    let rest = match strip_prefix_ignore_case(rest, "to") {
        Some(rest) => rest,
        None if marker == "M" => return None,
        None => rest.strip_prefix(['-', '_'])?,
    };
    let rest = match strip_prefix_ignore_case(rest, "inf") {
        Some(rest) => rest,
        None => {
            let (high, rest) = take_number(rest)?;
            (high > low).then_some(rest)?
        }
    };
    ends_word(rest).then_some((low, text.len() - rest.len()))
}

/// Match `<marker>[-_]<value>` at the start of `text`.
fn match_single(text: &str, marker: &str) -> Option<(f64, usize)> {
    let after_marker = strip_prefix_ignore_case(text, marker)?;
    let number = after_marker
        .strip_prefix(['-', '_'])
        .unwrap_or(after_marker);
    let (value, rest) = take_number(number)?;
    // `M1` is more likely a name than a mass, so a bare `M` needs a separator or two digits.
    let has_separator = number.len() < after_marker.len();
    let digits = number.bytes().take_while(u8::is_ascii_digit).count();
    if marker == "M" && !has_separator && digits < 2 {
        return None;
    }
    ends_word(rest).then_some((value, text.len() - rest.len()))
}

fn ends_word(rest: &str) -> bool {
    !rest.starts_with(|c: char| c.is_ascii_alphanumeric())
}

/// Read a number such as `125`, `12.5`, or `125p5` from the start of `text`.
fn take_number(text: &str) -> Option<(f64, &str)> {
    let digits = |text: &str| text.bytes().take_while(u8::is_ascii_digit).count();
    let mut length = digits(text);
    if length == 0 {
        return None;
    }
    if let Some(fraction) = text[length..].strip_prefix(['.', 'p']) {
        let fraction_digits = digits(fraction);
        if fraction_digits > 0 {
            length += 1 + fraction_digits;
        }
    }
    let (number, rest) = text.split_at(length);
    let value: f64 = number.replace('p', ".").parse().ok()?;
    value.is_finite().then_some((value, rest))
}
