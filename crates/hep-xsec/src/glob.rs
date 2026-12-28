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
        !self.raw.contains(['*', '?', '{'])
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
        let mut rest = pattern;
        while let Some((literal, placeholder)) = rest.split_once('{') {
            let (name, tail) = placeholder
                .split_once('}')
                .filter(|(name, _)| !name.is_empty())
                .ok_or_else(|| format!("invalid capture placeholder in pattern '{pattern}'"))?;
            if !literal.is_empty() {
                segments.push(CaptureSegment::Literal(literal.to_string()));
            }
            segments.push(CaptureSegment::Capture(name.to_string()));
            rest = tail;
        }
        if !rest.is_empty() {
            segments.push(CaptureSegment::Literal(rest.to_string()));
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
        match_segments(&self.segments, text)
    }
}

fn match_segments(segments: &[CaptureSegment], text: &str) -> Option<BTreeMap<String, String>> {
    match segments {
        [] => text.is_empty().then(BTreeMap::new),
        [CaptureSegment::Literal(literal), rest @ ..] => {
            match_segments(rest, text.strip_prefix(literal.as_str())?)
        }
        // Try the shortest non-empty capture first.
        [CaptureSegment::Capture(name), rest @ ..] => text
            .char_indices()
            .map(|(start, ch)| start + ch.len_utf8())
            .find_map(|end| {
                let mut captures = match_segments(rest, &text[end..])?;
                // A repeated placeholder keeps its last occurrence.
                captures
                    .entry(name.clone())
                    .or_insert_with(|| text[..end].to_string());
                Some(captures)
            }),
    }
}

const MAX_BRACE_EXPANSIONS: usize = 4096;

fn expand_braces(pattern: &str) -> Result<Vec<String>, String> {
    let Some((prefix, body)) = pattern.split_once('{') else {
        if pattern.contains('}') {
            return Err(format!("unmatched '}}' in glob pattern '{pattern}'"));
        }
        return Ok(vec![pattern.to_string()]);
    };

    let mut depth = 1usize;
    let mut start = 0;
    let mut alternatives = Vec::new();
    for (idx, byte) in body.bytes().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => depth -= 1,
            _ => {}
        }
        if depth == 0 || (depth == 1 && byte == b',') {
            alternatives.push(&body[start..idx]);
            start = idx + 1;
        }
        if depth == 0 {
            break;
        }
    }
    if depth != 0 {
        return Err(format!("unclosed '{{' in glob pattern '{pattern}'"));
    }

    let suffixes = expand_braces(&body[start..])?;
    let mut results = Vec::new();
    for alternative in alternatives {
        let middles = expand_braces(alternative)?;
        let additional = middles.len().saturating_mul(suffixes.len());
        if results.len().saturating_add(additional) > MAX_BRACE_EXPANSIONS {
            return Err(format!(
                "glob pattern '{pattern}' exceeds maximum brace expansion limit ({MAX_BRACE_EXPANSIONS})"
            ));
        }
        for middle in &middles {
            results.extend(
                suffixes
                    .iter()
                    .map(|suffix| format!("{prefix}{middle}{suffix}")),
            );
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

    pat[pi..].iter().all(|&b| b == b'*')
}
