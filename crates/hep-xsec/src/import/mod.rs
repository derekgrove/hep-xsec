use std::fmt::Write as _;

use crate::process::{EwOrder, Order, QcdOrder, ResumOrder};

pub mod genxsec;
pub mod pmg;
pub mod susy_wg;
pub mod table;
pub mod xsdb;

pub use genxsec::GenXSecReport;
pub use pmg::{PmgDatabase, PmgKey, PmgRow};
pub use susy_wg::{import_susy_wg_json, SusyPackOutput, SusyWgFormat};
pub use table::{
    audit_table_against_lock, check_table_str, TableAuditReport, TableAuditRow, TableAuditStatus,
    TableCheckReport, TableFinding, TableFormat, TableRow,
};
pub use xsdb::{campaign_matches, parse_xsdb_json, XsdbIssue, XsdbRecord, XsdbSanitizeReport};

/// Format a string as a TOML basic string literal with complete escaping.
pub(crate) fn toml_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                let _ = write!(&mut out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Format a finite `f64` as a valid TOML floating-point literal with full round-trip precision.
pub(crate) fn format_toml_f64(v: f64) -> String {
    debug_assert!(v.is_finite(), "format_toml_f64 requires finite input");
    if v == 0.0 {
        return "0.0".to_string();
    }
    let abs = v.abs();
    if !(1.0e-4..1.0e12).contains(&abs) {
        format!("{v:e}")
    } else {
        let s = format!("{v}");
        if s.contains('.') || s.contains('e') || s.contains('E') {
            s
        } else {
            format!("{s}.0")
        }
    }
}

/// Convert an arbitrary token into a valid lowercase `xsec-pack/0` slug (`[a-z0-9][a-z0-9_.-]*`).
pub(crate) fn sanitize_slug(raw: &str, fallback_prefix: &str) -> String {
    let mut slug = String::with_capacity(raw.len());
    let mut prev_underscore = false;
    for ch in raw.chars() {
        let lc = ch.to_ascii_lowercase();
        if lc.is_ascii_lowercase() || lc.is_ascii_digit() || matches!(lc, '_' | '-' | '.') {
            if lc == '_' {
                if !prev_underscore {
                    slug.push('_');
                    prev_underscore = true;
                }
            } else {
                slug.push(lc);
                prev_underscore = false;
            }
        } else if !prev_underscore && !slug.is_empty() {
            slug.push('_');
            prev_underscore = true;
        }
    }
    let trimmed = slug.trim_matches('_');
    if trimmed.is_empty() {
        return fallback_prefix.to_string();
    }
    if !trimmed.as_bytes()[0].is_ascii_alphanumeric() {
        format!("{fallback_prefix}_{trimmed}")
    } else {
        trimmed.to_string()
    }
}

/// Parse a human perturbative order label (e.g. `"NNLO+NNLL"`, `"aNNLO+NNLL"`, `"NLO+NLL"`) into `Order`.
pub(crate) fn parse_order_label(label: &str) -> Order {
    let trimmed = label.trim();
    let lower = trimmed.to_ascii_lowercase();

    let approx = lower.starts_with('a')
        && !lower.starts_with("all")
        && (lower.contains("lo") || lower.contains("approx"))
        || lower.contains("approx");

    let qcd = if lower.contains("n3lo") || lower.contains("nnnlo") {
        Some(QcdOrder::N3lo)
    } else if lower.contains("nnlo") {
        Some(QcdOrder::Nnlo)
    } else if lower.contains("nlo") {
        Some(QcdOrder::Nlo)
    } else if lower.contains("lo") {
        Some(QcdOrder::Lo)
    } else {
        None
    };

    let resum = if lower.contains("n3ll") || lower.contains("nnnll") {
        Some(ResumOrder::N3ll)
    } else if lower.contains("nnll") {
        Some(ResumOrder::Nnll)
    } else if lower.contains("nll") {
        Some(ResumOrder::Nll)
    } else if lower.contains("+ll") || lower.ends_with(" ll") || lower == "ll" {
        Some(ResumOrder::Ll)
    } else {
        None
    };

    let ew = if lower.contains("nlo ew") || lower.contains("nlo_ew") || lower.contains("nloew") {
        Some(EwOrder::Nlo)
    } else if lower.contains("lo ew") || lower.contains("lo_ew") || lower.contains("loew") {
        Some(EwOrder::Lo)
    } else {
        None
    };

    Order {
        qcd,
        resum,
        ew,
        approx,
        label: if trimmed.is_empty() {
            "unknown".to_string()
        } else {
            trimmed.to_string()
        },
    }
}

/// Format an `Order` struct as a TOML inline table.
pub(crate) fn format_order_inline_toml(order: &Order) -> String {
    let mut parts = Vec::new();
    if let Some(qcd) = order.qcd {
        let s = match qcd {
            QcdOrder::Lo => "lo",
            QcdOrder::Nlo => "nlo",
            QcdOrder::Nnlo => "nnlo",
            QcdOrder::N3lo => "n3lo",
        };
        parts.push(format!("qcd = \"{s}\""));
    }
    if let Some(resum) = order.resum {
        let s = match resum {
            ResumOrder::Ll => "ll",
            ResumOrder::Nll => "nll",
            ResumOrder::Nnll => "nnll",
            ResumOrder::N3ll => "n3ll",
        };
        parts.push(format!("resum = \"{s}\""));
    }
    if let Some(ew) = order.ew {
        let s = match ew {
            EwOrder::Lo => "lo",
            EwOrder::Nlo => "nlo",
        };
        parts.push(format!("ew = \"{s}\""));
    }
    if order.approx {
        parts.push("approx = true".to_string());
    }
    parts.push(format!("label = {}", toml_quote(&order.label)));
    format!("{{ {} }}", parts.join(", "))
}
