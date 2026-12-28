//! The `xsec-pack/0` TOML writer shared by every importer.

use std::fmt::{Display, Write as _};

use super::{validate_import_meta, ImportMeta};
use crate::error::{Result, XsecError};
use crate::process::{validate_slug, Order, SqrtSGeV};
use crate::provenance::SourceKind;
use crate::unc::{TotalRule, UncKind};
use crate::units::XsecUnit;

/// The one `[[source]]` that every process of an imported pack cites.
pub(super) struct ImportSource<'a> {
    /// Importer name used in `[process.origin]` and in error messages.
    pub(super) importer: &'static str,
    pub(super) key: &'a str,
    pub(super) kind: SourceKind,
    pub(super) see_also: &'static str,
}

/// Builds one `xsec-pack/0` document, section by section.
pub(super) struct PackWriter<'a> {
    out: String,
    source: ImportSource<'a>,
    meta: &'a ImportMeta,
}

impl<'a> PackWriter<'a> {
    /// Validate the pack-level request, then write the header and the `[[source]]` entry.
    pub(super) fn new(
        pack_id: &str,
        edition: &str,
        sqrt_s_tev: f64,
        source: ImportSource<'a>,
        meta: &'a ImportMeta,
    ) -> Result<Self> {
        validate_slug(pack_id)?;
        SqrtSGeV::from_tev(sqrt_s_tev)?;
        validate_import_meta(meta, source.importer)?;
        for (field, text) in [("edition", edition), ("source_key", source.key)] {
            if text.trim().is_empty() {
                return Err(XsecError::import(
                    source.importer,
                    format!("{field} cannot be empty"),
                ));
            }
        }

        let mut writer = Self {
            out: String::new(),
            source,
            meta,
        };
        writer.string("schema", "xsec-pack/0");
        writer.string("id", pack_id);
        writer.string("edition", edition);
        writer.string("license", &meta.license);
        writer.section("\n[[source]]");
        writer.string("key", writer.source.key);
        writer.string("kind", writer.source.kind.as_str());
        writer.string("license", &meta.license);
        writer.string("see_also", writer.source.see_also);
        Ok(writer)
    }

    pub(super) fn finish(self) -> String {
        self.out
    }

    /// Start a `[[process]]` and write the fields every imported process carries.
    pub(super) fn process(
        &mut self,
        slug: &str,
        sqrt_s_tev: f64,
        order: &Order,
        includes: &[&str],
        unit: XsecUnit,
    ) {
        self.section("\n[[process]]");
        self.string("id", slug);
        self.number("sqrt_s_tev", sqrt_s_tev);
        self.string("cc", "self");
        self.raw("order", order_inline_toml(order));
        self.string("ew", "none");
        self.strings("includes", includes);
        self.string("source", self.source.key);
        self.string("unit", unit.as_str());
    }

    /// Write `[process.origin]`, tying the process to its place in the imported file.
    pub(super) fn origin(&mut self, location: &str, transform: Option<&str>) {
        self.section("[process.origin]");
        self.string("kind", "imported");
        self.string("file", &self.meta.input_file);
        self.string("sha256", &self.meta.input_sha256);
        self.string("location", location);
        self.string("importer", self.source.importer);
        if let Some(transform) = transform {
            self.string("transform", transform);
        }
    }

    /// Write `[process.unc]` with one `(down, up)` component.
    pub(super) fn uncertainty(
        &mut self,
        kind: UncKind,
        total_rule: TotalRule,
        component: &str,
        (down, up): (f64, f64),
    ) {
        self.section("[process.unc]");
        self.string("kind", kind.as_str());
        self.string("total_rule", total_rule.as_str());
        let (down, up) = (toml_f64(down), toml_f64(up));
        self.raw(component, format_args!("{{ down = {down}, up = {up} }}"));
    }

    pub(super) fn string(&mut self, key: &str, value: &str) {
        self.raw(key, toml_quote(value));
    }

    pub(super) fn optional_string(&mut self, key: &str, value: Option<&str>) {
        if let Some(value) = value {
            self.string(key, value);
        }
    }

    pub(super) fn strings(&mut self, key: &str, values: &[impl AsRef<str>]) {
        self.raw(key, format_args!("[{}]", quoted_list(values)));
    }

    pub(super) fn number(&mut self, key: &str, value: f64) {
        self.raw(key, toml_f64(value));
    }

    pub(super) fn optional_number(&mut self, key: &str, value: Option<f64>) {
        if let Some(value) = value {
            self.number(key, value);
        }
    }

    /// Write `key = value` where `value` is already TOML.
    pub(super) fn raw(&mut self, key: &str, value: impl Display) {
        let _ = writeln!(self.out, "{key} = {value}");
    }

    fn section(&mut self, header: &str) {
        self.out.push_str(header);
        self.out.push('\n');
    }
}

fn quoted_list(values: &[impl AsRef<str>]) -> String {
    let quoted: Vec<String> = values.iter().map(|v| toml_quote(v.as_ref())).collect();
    quoted.join(", ")
}

/// Format a string as a TOML basic string literal with complete escaping.
pub(super) fn toml_quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_ascii_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Format a finite `f64` as a TOML float that reads back to the same value.
pub(super) fn toml_f64(value: f64) -> String {
    debug_assert!(value.is_finite(), "toml_f64 requires finite input");
    if value == 0.0 {
        "0.0".to_string()
    } else if !(1.0e-4..1.0e12).contains(&value.abs()) {
        format!("{value:e}")
    } else {
        // `Debug` keeps the shortest round-trip digits and always prints a decimal point here.
        format!("{value:?}")
    }
}

fn order_inline_toml(order: &Order) -> String {
    let mut fields = Vec::new();
    if let Some(qcd) = order.qcd {
        fields.push(format!("qcd = \"{}\"", qcd.as_str()));
    }
    if let Some(resum) = order.resum {
        fields.push(format!("resum = \"{}\"", resum.as_str()));
    }
    if let Some(ew) = order.ew {
        fields.push(format!("ew = \"{}\"", ew.as_str()));
    }
    if order.approx {
        fields.push("approx = true".to_string());
    }
    fields.push(format!("label = {}", toml_quote(&order.label)));
    format!("{{ {} }}", fields.join(", "))
}
