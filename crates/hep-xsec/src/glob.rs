use std::collections::BTreeMap;

/// Restricted glob matcher supporting `*`, `?`, and brace alternation `{a,b}`.
///
/// Intentionally avoids `regex` / `globset` in core. Routing ambiguity is detected empirically
/// across actual samples at lock time rather than attempting regex automaton intersection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobPattern {
    raw: String,
    expanded: Vec<String>,
}

impl GlobPattern {
    pub fn parse(pattern: &str) -> Result<Self, String> {
        let expanded = expand_braces(pattern)?;
        Ok(Self {
            raw: pattern.to_string(),
            expanded,
        })
    }

    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// True if `text` matches this restricted glob pattern.
    pub fn matches(&self, text: &str) -> bool {
        self.expanded
            .iter()
            .any(|pat| wildcard_match(pat.as_bytes(), text.as_bytes()))
    }

    /// Specificity score for exact vs. wildcard match ordering:
    /// an exact literal pattern (no `*`, `?`, `{}`) is strictly more specific than any wildcard.
    pub fn is_exact(&self) -> bool {
        !self.raw.contains('*') && !self.raw.contains('?') && !self.raw.contains('{')
    }
}

/// Named capture pattern for opt-in `[[family]]` rules, e.g. `QCD_HT-{lo}to{hi}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturePattern {
    raw: String,
    segments: Vec<CaptureSegment>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CaptureSegment {
    Literal(String),
    Capture(String),
}

impl CapturePattern {
    pub fn parse(pattern: &str) -> Result<Self, String> {
        let mut segments = Vec::new();
        let mut lit = String::new();
        let mut chars = pattern.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '{' {
                if !lit.is_empty() {
                    segments.push(CaptureSegment::Literal(std::mem::take(&mut lit)));
                }
                let mut name = String::new();
                let mut closed = false;
                for nc in chars.by_ref() {
                    if nc == '}' {
                        closed = true;
                        break;
                    }
                    name.push(nc);
                }
                if !closed || name.is_empty() {
                    return Err(format!(
                        "invalid capture placeholder in pattern '{pattern}'"
                    ));
                }
                segments.push(CaptureSegment::Capture(name));
            } else {
                lit.push(c);
            }
        }
        if !lit.is_empty() {
            segments.push(CaptureSegment::Literal(lit));
        }
        Ok(Self {
            raw: pattern.to_string(),
            segments,
        })
    }

    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Match `text` and extract named placeholder values if matched.
    pub fn capture(&self, text: &str) -> Option<BTreeMap<String, String>> {
        let mut out = BTreeMap::new();
        if match_segments(&self.segments, text, &mut out) {
            Some(out)
        } else {
            None
        }
    }
}

fn match_segments(
    segments: &[CaptureSegment],
    text: &str,
    out: &mut BTreeMap<String, String>,
) -> bool {
    let Some((first, rest)) = segments.split_first() else {
        return text.is_empty();
    };
    match first {
        CaptureSegment::Literal(lit) => match text.strip_prefix(lit.as_str()) {
            Some(rem) => match_segments(rest, rem, out),
            None => false,
        },
        CaptureSegment::Capture(name) => {
            if rest.is_empty() {
                if text.is_empty() {
                    return false;
                }
                out.insert(name.clone(), text.to_string());
                return true;
            }
            // Try every valid UTF-8 boundary (non-empty capture)
            for (idx, _) in text.char_indices().skip(1) {
                let mut sub = out.clone();
                sub.insert(name.clone(), text[..idx].to_string());
                if match_segments(rest, &text[idx..], &mut sub) {
                    *out = sub;
                    return true;
                }
            }
            // Also try consuming all remaining characters if rest can match empty (unlikely)
            let mut sub = out.clone();
            sub.insert(name.clone(), text.to_string());
            if !text.is_empty() && match_segments(rest, "", &mut sub) {
                *out = sub;
                return true;
            }
            false
        }
    }
}

const MAX_BRACE_EXPANSIONS: usize = 4096;

fn expand_braces(pattern: &str) -> Result<Vec<String>, String> {
    let bytes = pattern.as_bytes();
    let Some(open) = bytes.iter().position(|&b| b == b'{') else {
        if bytes.contains(&b'}') {
            return Err(format!("unmatched '}}' in glob pattern '{pattern}'"));
        }
        return Ok(vec![pattern.to_string()]);
    };

    let mut depth = 0usize;
    let mut close = None;
    let mut splits = Vec::new();
    for (i, &b) in bytes.iter().enumerate().skip(open) {
        match b {
            b'{' => {
                if depth == 0 {
                    splits.push(i + 1);
                }
                depth += 1;
            }
            b',' if depth == 1 => {
                splits.push(i);
            }
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    splits.push(i);
                    close = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }

    let Some(close_idx) = close else {
        return Err(format!("unclosed '{{' in glob pattern '{pattern}'"));
    };

    let prefix = &pattern[..open];
    let suffix = &pattern[close_idx + 1..];
    let mut alternatives = Vec::new();
    let mut start = open + 1;
    for &pos in &splits[1..] {
        alternatives.push(&pattern[start..pos]);
        start = pos + 1;
    }
    if alternatives.is_empty() {
        return Err(format!("empty brace group in glob pattern '{pattern}'"));
    }

    let suffix_expanded = expand_braces(suffix)?;
    let mut results = Vec::new();
    for alt in alternatives {
        let alt_expanded = expand_braces(alt)?;
        let additional = alt_expanded.len().saturating_mul(suffix_expanded.len());
        if results.len().saturating_add(additional) > MAX_BRACE_EXPANSIONS {
            return Err(format!(
                "glob pattern '{pattern}' exceeds maximum brace expansion limit ({MAX_BRACE_EXPANSIONS})"
            ));
        }
        for a in &alt_expanded {
            for s in &suffix_expanded {
                let mut combined = String::with_capacity(prefix.len() + a.len() + s.len());
                combined.push_str(prefix);
                combined.push_str(a);
                combined.push_str(s);
                results.push(combined);
            }
        }
    }
    Ok(results)
}

fn wildcard_match(pat: &[u8], text: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < text.len() {
        if pi < pat.len() && (pat[pi] == b'?' || pat[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}
