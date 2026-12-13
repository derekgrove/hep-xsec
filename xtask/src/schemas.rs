use std::collections::BTreeMap;
use std::error::Error;
use std::fs;

use serde_json::{json, Map, Value};

use crate::verify::repo_root;

const DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";
const SLUG_PATTERN: &str = "^[a-z0-9][a-z0-9_.-]*$";
const INCLUDE_TAG_PATTERN: &str =
    "^(br|filter_eff|matching|k_factor|ew|multiplicity)(:.+)?$|^subprocess:.+$";
const SHA256_HEX_PATTERN: &str = "^[0-9a-f]{64}$";

pub fn generate_schemas(check_only: bool) -> Result<usize, Box<dyn Error>> {
    let root = repo_root()?;
    let schemas_dir = root.join("schemas");
    let specs: [(&str, Value); 6] = [
        ("xsec-pack-0.schema.json", build_pack_schema()),
        ("xsec-analysis-0.schema.json", build_analysis_schema()),
        ("xsec-lock-0.schema.json", build_lock_schema()),
        ("xsec-export-0.schema.json", build_export_schema()),
        ("xsec-ledger-0.schema.json", build_ledger_schema()),
        ("xsec-reweight-0.schema.json", build_reweight_schema()),
    ];

    if !check_only {
        fs::create_dir_all(&schemas_dir)?;
    }

    for (filename, schema_val) in &specs {
        let canonical = canonicalize_json(schema_val);
        let mut rendered = serde_json::to_string_pretty(&canonical)?;
        rendered.push('\n');

        let target = schemas_dir.join(filename);
        if check_only {
            let on_disk = fs::read_to_string(&target).map_err(|e| {
                format!(
                    "schema check failed: cannot read {}: {e} (run `cargo run -p xtask -- generate-schemas`)",
                    target.display()
                )
            })?;
            if on_disk != rendered {
                return Err(format!(
                    "schema drift detected in {} (run `cargo run -p xtask -- generate-schemas`)",
                    target.display()
                )
                .into());
            }
        } else {
            fs::write(&target, rendered)?;
        }
    }

    Ok(specs.len())
}

/// Recursively sort all JSON object keys so schema bytes are invariant even if
/// `serde_json/preserve_order` is enabled elsewhere in the Cargo workspace.
fn canonicalize_json(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let sorted: BTreeMap<&String, Value> =
                map.iter().map(|(k, v)| (k, canonicalize_json(v))).collect();
            let mut out = Map::new();
            for (k, v) in sorted {
                out.insert(k.clone(), v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

fn def_order() -> Value {
    json!({
        "type": "object",
        "description": "Structured perturbative order descriptor (never treated as a scalar total order).",
        "required": ["label"],
        "additionalProperties": false,
        "properties": {
            "qcd": {
                "type": "string",
                "enum": ["lo", "nlo", "nnlo", "n3lo"]
            },
            "resum": {
                "type": "string",
                "enum": ["ll", "nll", "nnll", "n3ll"]
            },
            "ew": {
                "type": "string",
                "enum": ["lo", "nlo"]
            },
            "approx": {
                "type": "boolean",
                "default": false
            },
            "label": {
                "type": "string",
                "minLength": 1
            }
        }
    })
}

fn def_source_kind() -> Value {
    json!({
        "type": "string",
        "enum": ["paper", "report", "twiki", "database", "generator_log", "private"],
        "description": "High-level bibliographic or technical source category."
    })
}

fn def_source_entry() -> Value {
    json!({
        "type": "object",
        "description": "Primary publication or working-group bibliographic source record.",
        "required": ["key"],
        "additionalProperties": false,
        "properties": {
            "key": { "type": "string", "minLength": 1 },
            "doi": { "type": "string", "minLength": 1 },
            "arxiv": { "type": "string", "minLength": 1 },
            "url": { "type": "string", "format": "uri" },
            "see_also": { "type": "string", "minLength": 1 },
            "bibtex": { "type": "string", "minLength": 1 },
            "kind": { "$ref": "#/$defs/SourceKind" },
            "revision": { "type": "string", "minLength": 1 },
            "accessed": { "type": "string", "minLength": 1 },
            "license": { "type": "string", "minLength": 1 }
        }
    })
}

fn def_derived_op() -> Value {
    json!({
        "type": "string",
        "enum": ["sum", "product", "scale", "one_minus", "ratio", "linear_plus_quadrature", "sqrt"],
        "description": "Mathematical operation relating a derived pack entry to its declared inputs."
    })
}

fn def_entry_origin() -> Value {
    json!({
        "description": "Machine-readable provenance declaration attached to a process or branching-ratio entry.",
        "oneOf": [
            {
                "type": "object",
                "required": ["kind", "locator", "printed"],
                "additionalProperties": false,
                "properties": {
                    "kind": { "const": "transcribed" },
                    "locator": { "type": "string", "minLength": 1 },
                    "printed": { "type": "string", "minLength": 1 },
                    "printed_unit": { "type": "string", "minLength": 1 }
                }
            },
            {
                "type": "object",
                "required": ["kind", "op"],
                "additionalProperties": false,
                "properties": {
                    "kind": { "const": "derived" },
                    "op": { "$ref": "#/$defs/DerivedOp" },
                    "factor": { "type": "number" },
                    "inputs": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 }
                    },
                    "note": { "type": "string", "minLength": 1 }
                }
            },
            {
                "type": "object",
                "required": ["kind", "file", "sha256", "location", "importer"],
                "additionalProperties": false,
                "properties": {
                    "kind": { "const": "imported" },
                    "file": { "type": "string", "minLength": 1 },
                    "sha256": { "type": "string", "pattern": SHA256_HEX_PATTERN },
                    "location": { "type": "string", "minLength": 1 },
                    "importer": { "type": "string", "minLength": 1 },
                    "transform": { "type": "string", "minLength": 1 }
                }
            }
        ]
    })
}

fn def_charge_conjugate() -> Value {
    json!({
        "type": "string",
        "enum": ["self", "included", "excluded"],
        "description": "Charge-conjugate disposition: 'self' (self-conjugate), 'included' (t+tbar / W+W-), or 'excluded' (single charge)."
    })
}

fn def_include_tag() -> Value {
    json!({
        "type": "string",
        "pattern": INCLUDE_TAG_PATTERN,
        "description": "Factor or inclusive subprocess already baked into a cross section (br, filter_eff, matching, k_factor, ew, multiplicity with optional ':detail', or subprocess:<pack:slug>)."
    })
}

fn def_total_rule() -> Value {
    json!({
        "type": "string",
        "enum": ["quadrature", "linear", "envelope", "given"]
    })
}

fn def_unc_kind() -> Value {
    json!({
        "type": "string",
        "enum": ["rel", "rel_percent", "abs"]
    })
}

fn def_xsec_unit() -> Value {
    json!({
        "type": "string",
        "enum": ["mb", "nb", "pb", "fb"]
    })
}

fn def_axis_scale() -> Value {
    json!({
        "type": "string",
        "enum": ["log", "linear"]
    })
}

fn def_interp_method() -> Value {
    json!({
        "type": "string",
        "enum": ["pchip", "linear", "none"],
        "default": "pchip"
    })
}

fn def_pack_defs() -> Value {
    json!({
        "SourceKind": def_source_kind(),
        "SourceEntry": def_source_entry(),
        "DerivedOp": def_derived_op(),
        "EntryOrigin": def_entry_origin(),
        "Order": def_order(),
        "ChargeConjugate": def_charge_conjugate(),
        "IncludeTag": def_include_tag(),
        "TotalRule": def_total_rule(),
        "UncKind": def_unc_kind(),
        "XsecUnit": def_xsec_unit(),
        "EwTreatment": {
            "type": "string",
            "enum": ["none", "included:multiplicative", "included:additive"],
            "default": "none"
        },
        "Inputs": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "pdf": { "type": "string", "minLength": 1 },
                "m_top": { "type": "number", "exclusiveMinimum": 0 },
                "alphas": { "type": "number", "exclusiveMinimum": 0 },
                "scale": { "type": "string", "minLength": 1 }
            }
        },
        "AxisScale": def_axis_scale(),
        "AxisSpec": {
            "type": "object",
            "required": ["name", "scale"],
            "additionalProperties": false,
            "properties": {
                "name": { "type": "string", "minLength": 1 },
                "unit": { "type": "string", "minLength": 1 },
                "scale": { "$ref": "#/$defs/AxisScale" }
            }
        },
        "InterpMethod": def_interp_method(),
        "UncPair": {
            "type": "object",
            "required": ["down", "up"],
            "additionalProperties": false,
            "properties": {
                "down": { "type": "number", "minimum": 0 },
                "up": { "type": "number", "minimum": 0 },
                "correlation": { "type": "string", "minLength": 1 }
            }
        },
        "ScalarUnc": def_scalar_unc(),
        "GridUncSpec": def_grid_unc_spec(),
        "Process": def_pack_process(),
        "BranchingRatio": def_pack_br()
    })
}

fn def_scalar_unc() -> Value {
    json!({
        "type": "object",
        "required": ["kind", "total_rule"],
        "additionalProperties": false,
        "properties": {
            "kind": { "$ref": "#/$defs/UncKind" },
            "total_rule": { "$ref": "#/$defs/TotalRule" },
            "total": { "$ref": "#/$defs/UncPair" },
            "scale": { "$ref": "#/$defs/UncPair" },
            "pdf": { "$ref": "#/$defs/UncPair" },
            "alphas": { "$ref": "#/$defs/UncPair" },
            "pdf_alphas": { "$ref": "#/$defs/UncPair" },
            "m_top": { "$ref": "#/$defs/UncPair" },
            "ew": { "$ref": "#/$defs/UncPair" },
            "mc_stat": { "$ref": "#/$defs/UncPair" },
            "extra": {
                "type": "object",
                "additionalProperties": { "$ref": "#/$defs/UncPair" }
            }
        }
    })
}

fn def_grid_unc_spec() -> Value {
    json!({
        "type": "object",
        "required": ["kind", "total_rule"],
        "additionalProperties": false,
        "properties": {
            "kind": { "$ref": "#/$defs/UncKind" },
            "total_rule": { "$ref": "#/$defs/TotalRule" },
            "correlations": {
                "type": "object",
                "additionalProperties": { "type": "string", "minLength": 1 }
            }
        }
    })
}

fn def_pack_process() -> Value {
    json!({
        "type": "object",
        "required": ["id", "sqrt_s_tev", "cc", "order", "source", "unit"],
        "additionalProperties": false,
        "patternProperties": { "^x-": {} },
        "properties": {
            "id": { "type": "string", "pattern": SLUG_PATTERN },
            "aliases": {
                "type": "array",
                "items": { "type": "string", "minLength": 1 }
            },
            "sqrt_s_tev": { "type": "number", "minimum": 0.05, "maximum": 200.0 },
            "initial": { "type": "string", "default": "pp" },
            "cc": { "$ref": "#/$defs/ChargeConjugate" },
            "order": { "$ref": "#/$defs/Order" },
            "inputs": { "$ref": "#/$defs/Inputs" },
            "ew": { "$ref": "#/$defs/EwTreatment" },
            "includes": {
                "type": "array",
                "items": { "$ref": "#/$defs/IncludeTag" }
            },
            "source": { "type": "string", "minLength": 1 },
            "method_refs": {
                "type": "array",
                "items": { "type": "string", "minLength": 1 }
            },
            "symbol": { "type": "string", "minLength": 1 },
            "origin": { "$ref": "#/$defs/EntryOrigin" },
            "unit": { "$ref": "#/$defs/XsecUnit" },
            "signed": { "type": "boolean", "default": false },
            "value": { "type": "number" },
            "unc": {
                "anyOf": [
                    { "$ref": "#/$defs/ScalarUnc" },
                    { "$ref": "#/$defs/GridUncSpec" }
                ]
            },
            "axes": {
                "type": "array",
                "items": { "$ref": "#/$defs/AxisSpec" }
            },
            "interp": { "$ref": "#/$defs/InterpMethod" },
            "columns": {
                "type": "array",
                "items": { "type": "string", "minLength": 1 }
            },
            "points": {
                "type": "array",
                "items": {
                    "type": "array",
                    "items": { "type": "number" }
                }
            },
            "table": { "type": "string", "minLength": 1 }
        },
        "if": {
            "required": ["axes"],
            "properties": {
                "axes": { "type": "array", "minItems": 1 }
            }
        },
        "then": {
            "properties": {
                "unc": { "$ref": "#/$defs/GridUncSpec" }
            }
        },
        "else": {
            "properties": {
                "unc": { "$ref": "#/$defs/ScalarUnc" }
            }
        }
    })
}

fn def_pack_br() -> Value {
    json!({
        "type": "object",
        "required": ["id", "source"],
        "additionalProperties": false,
        "patternProperties": { "^x-": {} },
        "properties": {
            "id": { "type": "string", "pattern": SLUG_PATTERN },
            "source": { "type": "string", "minLength": 1 },
            "br_source": { "type": "string", "default": "pdg" },
            "method_refs": {
                "type": "array",
                "items": { "type": "string", "minLength": 1 }
            },
            "symbol": { "type": "string", "minLength": 1 },
            "origin": { "$ref": "#/$defs/EntryOrigin" },
            "value": { "type": "number", "exclusiveMinimum": 0, "maximum": 1 },
            "unc": {
                "anyOf": [
                    { "$ref": "#/$defs/ScalarUnc" },
                    { "$ref": "#/$defs/GridUncSpec" }
                ]
            },
            "axes": {
                "type": "array",
                "maxItems": 1,
                "items": { "$ref": "#/$defs/AxisSpec" }
            },
            "interp": { "$ref": "#/$defs/InterpMethod" },
            "columns": {
                "type": "array",
                "items": { "type": "string", "minLength": 1 }
            },
            "points": {
                "type": "array",
                "items": {
                    "type": "array",
                    "items": { "type": "number" }
                }
            },
            "table": { "type": "string", "minLength": 1 }
        },
        "if": {
            "required": ["axes"],
            "properties": {
                "axes": { "type": "array", "minItems": 1 }
            }
        },
        "then": {
            "properties": {
                "unc": { "$ref": "#/$defs/GridUncSpec" }
            }
        },
        "else": {
            "properties": {
                "unc": { "$ref": "#/$defs/ScalarUnc" }
            }
        }
    })
}

fn build_pack_schema() -> Value {
    json!({
        "$schema": DRAFT_2020_12,
        "$id": "https://hep-xsec.org/schemas/xsec-pack-0.schema.json",
        "title": "hep-xsec Pack Manifest (xsec-pack/0)",
        "description": "Strict schema for physics cross-section and branching-ratio reference packs in hep-xsec. Unknown fields are rejected except `x-*` extension namespaces.",
        "type": "object",
        "required": ["schema", "id", "edition", "license"],
        "additionalProperties": false,
        "patternProperties": {
            "^x-": {}
        },
        "properties": {
            "schema": { "const": "xsec-pack/0" },
            "id": { "type": "string", "pattern": SLUG_PATTERN },
            "edition": { "type": "string", "minLength": 1 },
            "license": {
                "type": "string",
                "minLength": 1,
                "description": "SPDX license identifier (e.g. CC-BY-4.0, CC0-1.0, or LicenseRef-*-Mixed when combining CC-BY-4.0 reports with CERN TWiki tables)."
            },
            "superseded_by": {
                "type": "string",
                "minLength": 1,
                "description": "Optional newer pack/report reference (triggers XS017 STALE_PACK_EDITION info lint according to SupersessionScope)."
            },
            "source": {
                "type": "array",
                "items": { "$ref": "#/$defs/SourceEntry" }
            },
            "process": {
                "type": "array",
                "items": { "$ref": "#/$defs/Process" }
            },
            "br": {
                "type": "array",
                "items": { "$ref": "#/$defs/BranchingRatio" }
            }
        },
        "$defs": def_pack_defs()
    })
}

fn def_sample_spec() -> Value {
    json!({
        "type": "object",
        "required": ["name"],
        "additionalProperties": false,
        "patternProperties": { "^x-": {} },
        "properties": {
            "name": { "type": "string", "minLength": 1 },
            "dataset": { "type": "string", "minLength": 1 },
            "campaign": { "type": "string", "minLength": 1 },
            "sqrt_s_tev": { "type": "number", "minimum": 0.05, "maximum": 200.0 },
            "cc": { "$ref": "#/$defs/ChargeConjugate" },
            "process": { "type": "string", "minLength": 1 },
            "params": {
                "type": "object",
                "additionalProperties": { "type": "number" }
            },
            "declared_xsec_pb": { "type": "number" },
            "br": {
                "type": "array",
                "items": { "$ref": "#/$defs/BrTerm" }
            },
            "filter_eff": { "type": "number", "exclusiveMinimum": 0 },
            "multiplicity": { "type": "number", "exclusiveMinimum": 0 },
            "k_factor": { "type": "number", "exclusiveMinimum": 0 },
            "k_ew": { "type": "number", "exclusiveMinimum": 0 },
            "partition": { "type": "string", "minLength": 1 },
            "region": { "type": "string", "minLength": 1 },
            "generator": { "$ref": "#/$defs/GeneratorWitness" },
            "allow_lints": {
                "type": "array",
                "items": { "$ref": "#/$defs/LintSuppression" }
            }
        }
    })
}

fn def_br_term() -> Value {
    json!({
        "oneOf": [
            {
                "type": "string",
                "minLength": 1,
                "description": "Pack branching-ratio identifier (e.g. `pdg-br:w_to_lnu`, `pdg-br@2026:w_to_lnu`, `lhc-higgs-wg:br_h_to_4e`)."
            },
            {
                "type": "object",
                "required": ["value", "source"],
                "additionalProperties": false,
                "properties": {
                    "value": { "type": "number", "exclusiveMinimum": 0, "maximum": 1 },
                    "source": { "type": "string", "minLength": 1 }
                }
            }
        ]
    })
}

fn def_lint_level() -> Value {
    json!({
        "type": "string",
        "enum": ["allow", "info", "warn", "deny"]
    })
}

fn def_matching_scheme() -> Value {
    json!({
        "type": "string",
        "enum": ["none", "mlm", "fxfx", "ckkw", "unknown"],
        "default": "unknown"
    })
}

fn def_lint_suppression() -> Value {
    json!({
        "type": "object",
        "required": ["rule", "reason"],
        "additionalProperties": false,
        "properties": {
            "rule": { "type": "string", "minLength": 1 },
            "reason": { "type": "string", "minLength": 1 },
            "sample": {
                "type": "string",
                "minLength": 1,
                "description": "Optional sample scope (when omitted, applies to the enclosing sample or globally in a ledger)."
            }
        }
    })
}

fn def_locked_pack_ref() -> Value {
    json!({
        "type": "object",
        "description": "Pinned pack license and deterministic content SHA-256 digest.",
        "required": ["license", "sha256"],
        "additionalProperties": false,
        "properties": {
            "license": { "type": "string", "minLength": 1 },
            "sha256": { "type": "string", "pattern": SHA256_HEX_PATTERN }
        }
    })
}

fn def_asym_rel() -> Value {
    json!({
        "type": "object",
        "required": ["down", "up"],
        "additionalProperties": false,
        "properties": {
            "down": { "type": "number", "minimum": 0 },
            "up": { "type": "number", "minimum": 0 }
        }
    })
}

fn def_unc_component() -> Value {
    json!({
        "type": "object",
        "required": ["down", "up"],
        "additionalProperties": false,
        "properties": {
            "down": { "type": "number", "minimum": 0 },
            "up": { "type": "number", "minimum": 0 },
            "correlation": { "type": "string", "minLength": 1 }
        }
    })
}

fn def_theory_unc() -> Value {
    json!({
        "type": "object",
        "required": ["total_rule", "components"],
        "additionalProperties": false,
        "properties": {
            "total_rule": { "$ref": "#/$defs/TotalRule" },
            "given_total": { "$ref": "#/$defs/AsymRel" },
            "components": {
                "type": "object",
                "additionalProperties": { "$ref": "#/$defs/UncComponent" }
            }
        }
    })
}

fn def_suppressed_lint() -> Value {
    json!({
        "type": "object",
        "required": ["code", "rule", "sample", "reason"],
        "additionalProperties": false,
        "properties": {
            "code": { "type": "string", "pattern": "^XS[0-9]{3}$" },
            "rule": { "type": "string", "minLength": 1 },
            "sample": { "type": "string", "minLength": 1 },
            "reason": { "type": "string", "minLength": 1 }
        }
    })
}

fn def_analysis_defs() -> Value {
    json!({
        "ChargeConjugate": def_charge_conjugate(),
        "IncludeTag": def_include_tag(),
        "LintLevel": def_lint_level(),
        "MatchingScheme": def_matching_scheme(),
        "MonotonicityExpect": {
            "type": "string",
            "enum": ["decreasing", "increasing"]
        },
        "AnalysisDefaults": {
            "type": "object",
            "additionalProperties": false,
            "patternProperties": { "^x-": {} },
            "properties": {
                "sqrt_s_tev": { "type": "number", "minimum": 0.05, "maximum": 200.0 },
                "params": {
                    "type": "object",
                    "additionalProperties": { "type": "number" }
                }
            }
        },
        "GeneratorWitness": {
            "type": "object",
            "required": ["source"],
            "additionalProperties": false,
            "patternProperties": { "^x-": {} },
            "oneOf": [
                { "required": ["xsec_pb"] },
                { "required": ["xsec_fb"] },
                { "required": ["xsec_nb"] },
                { "required": ["xsec_mb"] }
            ],
            "properties": {
                "xsec_pb": { "type": "number" },
                "xsec_fb": { "type": "number" },
                "xsec_nb": { "type": "number" },
                "xsec_mb": { "type": "number" },
                "signed": { "type": "boolean", "default": false },
                "source": { "type": "string", "minLength": 1 },
                "matching": { "$ref": "#/$defs/MatchingScheme" },
                "lhe_level": { "type": "boolean", "default": false },
                "includes": {
                    "type": "array",
                    "uniqueItems": true,
                    "items": { "$ref": "#/$defs/IncludeTag" }
                }
            }
        },
        "BrTerm": def_br_term(),
        "LintSuppression": def_lint_suppression(),
        "SampleSpec": def_sample_spec(),
        "RouteRule": {
            "type": "object",
            "required": ["pattern", "process"],
            "additionalProperties": false,
            "patternProperties": { "^x-": {} },
            "properties": {
                "pattern": { "type": "string", "minLength": 1 },
                "process": { "type": "string", "minLength": 1 },
                "params": {
                    "type": "object",
                    "additionalProperties": { "type": "number" }
                }
            }
        },
        "FamilySpec": {
            "type": "object",
            "required": ["name", "pattern", "ordered_by", "expect"],
            "additionalProperties": false,
            "patternProperties": { "^x-": {} },
            "properties": {
                "name": { "type": "string", "minLength": 1 },
                "pattern": { "type": "string", "minLength": 1 },
                "ordered_by": { "type": "string", "minLength": 1 },
                "expect": { "$ref": "#/$defs/MonotonicityExpect" }
            }
        },
        "OverrideValue": {
            "type": "object",
            "additionalProperties": false,
            "oneOf": [
                { "required": ["xsec_pb"] },
                { "required": ["xsec_fb"] },
                { "required": ["xsec_nb"] },
                { "required": ["xsec_mb"] }
            ],
            "properties": {
                "xsec_pb": { "type": "number", "exclusiveMinimum": 0 },
                "xsec_fb": { "type": "number", "exclusiveMinimum": 0 },
                "xsec_nb": { "type": "number", "exclusiveMinimum": 0 },
                "xsec_mb": { "type": "number", "exclusiveMinimum": 0 }
            }
        },
        "OverrideSpec": {
            "type": "object",
            "required": ["sample", "set", "reason", "source"],
            "additionalProperties": false,
            "patternProperties": { "^x-": {} },
            "properties": {
                "sample": { "type": "string", "minLength": 1 },
                "set": { "$ref": "#/$defs/OverrideValue" },
                "expect": { "$ref": "#/$defs/OverrideValue" },
                "expect_rel_tol": { "type": "number", "minimum": 0, "default": 1e-6 },
                "reason": { "type": "string", "minLength": 1 },
                "source": { "type": "string", "minLength": 1 }
            }
        }
    })
}

fn build_analysis_schema() -> Value {
    json!({
        "$schema": DRAFT_2020_12,
        "$id": "https://hep-xsec.org/schemas/xsec-analysis-0.schema.json",
        "title": "hep-xsec Analysis Manifest (xsec-analysis/0)",
        "description": "Strict schema for declarative analysis cross-section manifests (`xsec.toml`). Unknown fields are rejected except `x-*` extension namespaces.",
        "type": "object",
        "required": ["schema"],
        "additionalProperties": false,
        "patternProperties": {
            "^x-": {}
        },
        "properties": {
            "schema": { "const": "xsec-analysis/0" },
            "packs": {
                "type": "array",
                "items": { "type": "string", "minLength": 1 }
            },
            "overlays": {
                "type": "array",
                "items": { "type": "string", "minLength": 1 }
            },
            "defaults": { "$ref": "#/$defs/AnalysisDefaults" },
            "lint": {
                "type": "object",
                "description": "Per-rule lint severity overrides keyed by rule code (`XS001`..`XS025`, including `XS025` / `EDITION_AUTO_RESOLVED`) or rule name.",
                "additionalProperties": { "$ref": "#/$defs/LintLevel" }
            },
            "route": {
                "type": "array",
                "items": { "$ref": "#/$defs/RouteRule" }
            },
            "sample": {
                "type": "array",
                "items": { "$ref": "#/$defs/SampleSpec" }
            },
            "family": {
                "type": "array",
                "items": { "$ref": "#/$defs/FamilySpec" }
            },
            "override": {
                "type": "array",
                "items": { "$ref": "#/$defs/OverrideSpec" }
            }
        },
        "$defs": def_analysis_defs()
    })
}

fn def_locked_sample() -> Value {
    json!({
        "type": "object",
        "required": ["name", "sqrt_s_gev", "exact_node", "params", "overridden", "refs"],
        "additionalProperties": false,
        "properties": {
            "name": { "type": "string", "minLength": 1 },
            "dataset": { "type": "string" },
            "campaign": { "type": "string" },
            "sqrt_s_gev": { "type": "integer", "minimum": 50, "maximum": 200000 },
            "process": { "type": "string" },
            "order": { "$ref": "#/$defs/Order" },
            "exact_node": { "type": "boolean" },
            "signed": { "type": "boolean", "default": false },
            "params": {
                "type": "object",
                "additionalProperties": { "type": "number" }
            },
            "xsec_pb": { "type": "number" },
            "generator_xsec_pb": { "type": "number" },
            "factors": { "$ref": "#/$defs/LockedFactors" },
            "deferred_recipe": { "$ref": "#/$defs/DeferredRecipe" },
            "deferred_brackets": { "$ref": "#/$defs/DeferredBrackets" },
            "terms": {
                "type": "array",
                "items": { "$ref": "#/$defs/LockedTerm" }
            },
            "implied_k": { "type": "number" },
            "unc": { "$ref": "#/$defs/TheoryUnc" },
            "overridden": { "type": "boolean" },
            "override_reason": { "type": "string" },
            "refs": {
                "type": "array",
                "items": { "type": "string", "minLength": 1 }
            }
        }
    })
}

fn def_lock_defs() -> Value {
    json!({
        "Order": def_order(),
        "SourceKind": def_source_kind(),
        "SourceEntry": def_source_entry(),
        "TotalRule": def_total_rule(),
        "BrTerm": def_br_term(),
        "XsecUnit": def_xsec_unit(),
        "AxisScale": def_axis_scale(),
        "InterpMethod": def_interp_method(),
        "MatchingScheme": def_matching_scheme(),
        "LockedPackRef": def_locked_pack_ref(),
        "LockedTerm": {
            "type": "object",
            "description": "Self-explaining exact multiplicative factor term persisted on a locked sample.",
            "required": ["role", "value"],
            "additionalProperties": false,
            "properties": {
                "role": { "type": "string", "minLength": 1 },
                "reference": { "type": "string", "minLength": 1 },
                "value": { "type": "number" },
                "unit": { "$ref": "#/$defs/XsecUnit" },
                "power": { "type": "integer", "default": 1 },
                "locator": { "type": "string", "minLength": 1 },
                "printed": { "type": "string", "minLength": 1 },
                "matching": { "$ref": "#/$defs/MatchingScheme" }
            }
        },
        "DeferredBracket1D": {
            "type": "object",
            "description": "Exact tabulated bracketing interval for one off-node 1D grid (zero transcendentals).",
            "required": ["reference", "axis", "scale", "method", "query", "lo_x", "lo_val", "hi_x", "hi_val"],
            "additionalProperties": false,
            "properties": {
                "reference": { "type": "string", "minLength": 1 },
                "axis": { "type": "string", "minLength": 1 },
                "scale": { "$ref": "#/$defs/AxisScale" },
                "method": { "$ref": "#/$defs/InterpMethod" },
                "query": { "type": "number" },
                "lo_x": { "type": "number" },
                "lo_val": { "type": "number" },
                "hi_x": { "type": "number" },
                "hi_val": { "type": "number" },
                "unit": { "$ref": "#/$defs/XsecUnit" },
                "power": { "type": "integer", "default": 1 },
                "locator": { "type": "string", "minLength": 1 },
                "source_key": { "type": "string", "minLength": 1 }
            }
        },
        "DeferredBrackets": {
            "type": "object",
            "description": "Exact tabulated bracketing intervals for deferred off-node 1D grids.",
            "additionalProperties": false,
            "properties": {
                "process": { "$ref": "#/$defs/DeferredBracket1D" },
                "brs": {
                    "type": "array",
                    "items": { "$ref": "#/$defs/DeferredBracket1D" }
                }
            }
        },
        "DeferredRecipe": {
            "type": "object",
            "description": "Exact deferred multiplication recipe persisted for off-node samples so resolved export applies BRs, filter efficiency, multiplicity, and k-factors without storing interpolated floats in xsec-lock/0.",
            "required": ["filter_eff", "multiplicity", "k_factor", "k_ew"],
            "additionalProperties": false,
            "properties": {
                "br": {
                    "type": "array",
                    "items": { "$ref": "#/$defs/BrTerm" }
                },
                "filter_eff": { "type": "number", "exclusiveMinimum": 0, "maximum": 1 },
                "multiplicity": { "type": "number", "exclusiveMinimum": 0 },
                "k_factor": { "type": "number", "exclusiveMinimum": 0 },
                "k_ew": { "type": "number", "exclusiveMinimum": 0 }
            }
        },
        "AsymRel": def_asym_rel(),
        "UncComponent": def_unc_component(),
        "TheoryUnc": def_theory_unc(),
        "LockedFactors": {
            "type": "object",
            "required": ["anchor_pb", "br", "filter_eff", "multiplicity", "k_factor", "k_ew"],
            "additionalProperties": false,
            "properties": {
                "anchor_pb": { "type": "number" },
                "br": { "type": "number", "exclusiveMinimum": 0 },
                "filter_eff": { "type": "number", "exclusiveMinimum": 0 },
                "multiplicity": { "type": "number", "exclusiveMinimum": 0 },
                "k_factor": { "type": "number", "exclusiveMinimum": 0 },
                "k_ew": { "type": "number", "exclusiveMinimum": 0 }
            }
        },
        "LockedSample": def_locked_sample(),
        "SuppressedLint": def_suppressed_lint(),
        "LockPayload": {
            "type": "object",
            "required": ["schema", "packs", "samples", "sources", "suppressed_lints"],
            "additionalProperties": false,
            "properties": {
                "schema": { "const": "xsec-lock/0" },
                "packs": {
                    "type": "object",
                    "additionalProperties": { "$ref": "#/$defs/LockedPackRef" }
                },
                "samples": {
                    "type": "object",
                    "additionalProperties": { "$ref": "#/$defs/LockedSample" }
                },
                "sources": {
                    "type": "object",
                    "additionalProperties": { "$ref": "#/$defs/SourceEntry" }
                },
                "suppressed_lints": {
                    "type": "array",
                    "items": { "$ref": "#/$defs/SuppressedLint" }
                }
            }
        }
    })
}

fn build_lock_schema() -> Value {
    json!({
        "$schema": DRAFT_2020_12,
        "$id": "https://hep-xsec.org/schemas/xsec-lock-0.schema.json",
        "title": "hep-xsec Deterministic Lockfile (xsec-lock/0)",
        "description": "Canonical lockfile schema with SHA-256 integrity hash over canonical UTF-8 payload bytes and optional non-hashed `meta` object.",
        "type": "object",
        "required": ["schema", "lock_sha256", "payload"],
        "additionalProperties": false,
        "properties": {
            "schema": { "const": "xsec-lock/0" },
            "lock_sha256": {
                "type": "string",
                "pattern": SHA256_HEX_PATTERN,
                "description": "Lowercase hex SHA-256 of compact canonical JSON serialization of `payload`."
            },
            "payload": { "$ref": "#/$defs/LockPayload" },
            "meta": {
                "type": "object",
                "description": "Optional non-hashed extension metadata outside `payload` (does not affect `lock_sha256`)."
            }
        },
        "$defs": def_lock_defs()
    })
}

fn build_export_schema() -> Value {
    json!({
        "$schema": DRAFT_2020_12,
        "$id": "https://hep-xsec.org/schemas/xsec-export-0.schema.json",
        "title": "hep-xsec Resolved Export Payload (xsec-export/0)",
        "description": "Flat, fully resolved cross-section table exported from an `xsec-lock/0` lockfile for downstream analysis frameworks.",
        "type": "object",
        "required": ["schema", "lock_sha256", "samples"],
        "additionalProperties": false,
        "properties": {
            "schema": { "const": "xsec-export/0" },
            "lock_sha256": {
                "type": "string",
                "pattern": SHA256_HEX_PATTERN
            },
            "samples": {
                "type": "array",
                "items": { "$ref": "#/$defs/ExportRow" }
            }
        },
        "$defs": {
            "ExportFactors": {
                "type": "object",
                "required": ["sigma_pb", "br", "filter_eff", "multiplicity", "k_factor", "k_ew"],
                "additionalProperties": false,
                "properties": {
                    "sigma_pb": { "type": "number" },
                    "br": { "type": "number", "exclusiveMinimum": 0, "maximum": 1 },
                    "filter_eff": { "type": "number", "exclusiveMinimum": 0 },
                    "multiplicity": { "type": "number", "exclusiveMinimum": 0 },
                    "k_factor": { "type": "number", "exclusiveMinimum": 0 },
                    "k_ew": { "type": "number", "exclusiveMinimum": 0 }
                }
            },
            "ExportRow": {
                "type": "object",
                "required": ["name", "sqrt_s_tev", "xsec_pb", "refs"],
                "additionalProperties": false,
                "properties": {
                    "name": { "type": "string", "minLength": 1 },
                    "dataset": { "type": "string" },
                    "campaign": { "type": "string" },
                    "sqrt_s_tev": { "type": "number", "minimum": 0.05, "maximum": 200.0 },
                    "xsec_pb": { "type": "number" },
                    "factors": { "$ref": "#/$defs/ExportFactors" },
                    "unc_down_rel": { "type": "number", "minimum": 0 },
                    "unc_up_rel": { "type": "number", "minimum": 0 },
                    "process": { "type": "string" },
                    "order": { "type": "string" },
                    "implied_k": { "type": "number" },
                    "overridden": { "type": "boolean", "default": false },
                    "override_reason": { "type": "string" },
                    "refs": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 }
                    }
                }
            }
        }
    })
}

fn def_lumi_unit() -> Value {
    json!({
        "type": "string",
        "enum": ["inv_mb", "inv_nb", "inv_pb", "inv_fb"],
        "default": "inv_fb",
        "description": "Integrated luminosity unit (`inv_mb`, `inv_nb`, `inv_pb`, `inv_fb`)."
    })
}

fn def_signed_norm_policy() -> Value {
    json!({
        "type": "string",
        "enum": ["algebraic_signed", "absolute_magnitude"],
        "description": "Explicit normalization choice required for `SignPolicy::SignedInterference` samples."
    })
}

fn def_era_lumi_spec() -> Value {
    json!({
        "type": "object",
        "description": "Per-era integrated luminosity declaration inside a `LedgerManifest`.",
        "required": ["lumi"],
        "additionalProperties": false,
        "properties": {
            "lumi": { "type": "number", "exclusiveMinimum": 0 },
            "unit": { "$ref": "#/$defs/LumiUnit" },
            "sqrt_s_tev": {
                "type": "number",
                "minimum": 0.05,
                "maximum": 200.0,
                "description": "Optional center-of-mass energy in TeV cross-checked against samples assigned to this era."
            }
        }
    })
}

fn def_ledger_sample_input() -> Value {
    json!({
        "type": "object",
        "description": "Per-sample Monte Carlo bookkeeping entry inside a `LedgerManifest`.",
        "required": ["name", "sum_gen_weights", "n_events_raw"],
        "additionalProperties": false,
        "properties": {
            "name": { "type": "string", "minLength": 1 },
            "era": { "type": "string", "minLength": 1 },
            "sum_gen_weights": {
                "type": "number",
                "description": "Sum of generator event weights (`sum(w_i)`), strictly separated from raw event count."
            },
            "n_events_raw": {
                "type": "integer",
                "minimum": 1,
                "description": "Raw unweighted Monte Carlo event count (`N_raw >= 1`)."
            },
            "f_neg": {
                "type": "number",
                "minimum": 0,
                "maximum": 1,
                "description": "Optional fraction of negative-weight events in `[0.0, 1.0]`."
            },
            "n_eff": {
                "type": "number",
                "exclusiveMinimum": 0,
                "description": "Optional effective statistics `(sum w_i)^2 / (sum w_i^2)` satisfying `0 < n_eff <= n_events_raw`."
            },
            "sum_gen_weights_sq": {
                "type": "number",
                "exclusiveMinimum": 0,
                "description": "Optional sum of squared generator event weights (`sum w_i^2`, strictly positive finite when present); used to derive `n_eff` and exact MC-statistical uncertainties."
            },
            "input_digest": {
                "type": "string",
                "pattern": SHA256_HEX_PATTERN,
                "description": "Optional 64-character lowercase hex SHA-256 digest of the sorted input file or lumi-section list (`compute_input_digest`)."
            },
            "signed_norm_policy": { "$ref": "#/$defs/SignedNormPolicy" }
        }
    })
}

fn def_ledger_manifest() -> Value {
    json!({
        "type": "object",
        "description": "Declarative `xsec-ledger/0` input manifest combining integrated luminosities and per-sample MC bookkeeping.",
        "required": ["schema", "sample"],
        "additionalProperties": false,
        "properties": {
            "schema": { "const": "xsec-ledger/0" },
            "lock_sha256": {
                "type": "string",
                "pattern": SHA256_HEX_PATTERN,
                "description": "Optional `xsec-lock/0` SHA-256 digest pin verified against the target lockfile."
            },
            "lumi": {
                "type": "number",
                "exclusiveMinimum": 0,
                "description": "Optional global integrated luminosity value interpreted in `lumi_unit` (default `inv_fb`)."
            },
            "lumi_unit": { "$ref": "#/$defs/LumiUnit" },
            "eras": {
                "type": "object",
                "description": "Optional per-era integrated luminosities keyed by era or campaign name.",
                "additionalProperties": { "$ref": "#/$defs/EraLumiSpec" }
            },
            "lints": {
                "type": "object",
                "description": "Per-rule lint severity overrides keyed by rule code (`XS001`..`XS025`) or rule name (e.g. `XS020`..`XS024`).",
                "additionalProperties": { "$ref": "#/$defs/LintLevel" }
            },
            "suppress": {
                "type": "array",
                "description": "Explicit lint suppressions with mandatory physics reasons.",
                "items": { "$ref": "#/$defs/LintSuppression" }
            },
            "sample": {
                "type": "array",
                "description": "Per-sample Monte Carlo bookkeeping entries.",
                "items": { "$ref": "#/$defs/LedgerSampleInput" }
            }
        }
    })
}

fn def_lumi_weight() -> Value {
    json!({
        "type": "object",
        "description": "Typed per-event luminosity weight (`w_lumi = sigma_eff * L / sum_gen_weights`).",
        "required": ["value"],
        "additionalProperties": false,
        "properties": {
            "value": { "type": "number" },
            "signed": { "type": "boolean", "default": false }
        }
    })
}

fn def_yield_shift() -> Value {
    json!({
        "type": "object",
        "description": "Asymmetric expected-yield variation pair (`down` and `up`).",
        "required": ["down_yield", "up_yield", "down_rel", "up_rel"],
        "additionalProperties": false,
        "properties": {
            "down_yield": { "type": "number" },
            "up_yield": { "type": "number" },
            "down_rel": { "type": "number", "minimum": 0 },
            "up_rel": { "type": "number", "minimum": 0 }
        }
    })
}

fn def_correlated_yield_shift() -> Value {
    json!({
        "type": "object",
        "description": "Aggregated cross-sample correlated systematic yield shift for one correlation tag.",
        "required": [
            "tag",
            "samples",
            "nominal_yield",
            "down_yield",
            "up_yield",
            "down_abs",
            "up_abs",
            "down_rel",
            "up_rel"
        ],
        "additionalProperties": false,
        "properties": {
            "tag": { "type": "string", "minLength": 1 },
            "samples": {
                "type": "array",
                "items": { "type": "string", "minLength": 1 }
            },
            "nominal_yield": { "type": "number" },
            "down_yield": { "type": "number" },
            "up_yield": { "type": "number" },
            "down_abs": { "type": "number", "minimum": 0 },
            "up_abs": { "type": "number", "minimum": 0 },
            "down_rel": { "type": "number", "minimum": 0 },
            "up_rel": { "type": "number", "minimum": 0 }
        }
    })
}

fn def_ledger_sample() -> Value {
    json!({
        "type": "object",
        "description": "One compiled, audited sample record inside a compiled `NormLedger`.",
        "required": [
            "name",
            "sqrt_s_gev",
            "xsec_pb",
            "lumi_inv_pb",
            "sum_gen_weights",
            "n_events_raw",
            "lumi_weight",
            "expected_yield",
            "signed",
            "refs"
        ],
        "additionalProperties": false,
        "properties": {
            "name": { "type": "string", "minLength": 1 },
            "dataset": { "type": "string" },
            "era": { "type": "string", "minLength": 1 },
            "campaign": { "type": "string" },
            "sqrt_s_gev": { "type": "integer", "minimum": 50, "maximum": 200000 },
            "process": { "type": "string" },
            "params": {
                "type": "object",
                "additionalProperties": { "type": "number" }
            },
            "xsec_pb": { "type": "number" },
            "lumi_inv_pb": { "type": "number", "exclusiveMinimum": 0 },
            "sum_gen_weights": { "type": "number" },
            "n_events_raw": { "type": "integer", "minimum": 1 },
            "f_neg": { "type": "number", "minimum": 0, "maximum": 1 },
            "n_eff": { "type": "number", "exclusiveMinimum": 0 },
            "sum_gen_weights_sq": { "type": "number", "exclusiveMinimum": 0 },
            "mc_stat_yield": { "type": "number", "exclusiveMinimum": 0 },
            "mc_stat_rel": { "type": "number", "exclusiveMinimum": 0 },
            "input_digest": { "type": "string", "pattern": SHA256_HEX_PATTERN },
            "lumi_weight": { "$ref": "#/$defs/LumiWeight" },
            "expected_yield": { "type": "number" },
            "signed": { "type": "boolean" },
            "signed_norm_policy": { "$ref": "#/$defs/SignedNormPolicy" },
            "unc": { "$ref": "#/$defs/TheoryUnc" },
            "total_yield_shift": { "$ref": "#/$defs/YieldShift" },
            "component_yield_shifts": {
                "type": "object",
                "additionalProperties": { "$ref": "#/$defs/YieldShift" }
            },
            "refs": {
                "type": "array",
                "items": { "type": "string", "minLength": 1 }
            }
        }
    })
}

fn def_norm_ledger_payload() -> Value {
    json!({
        "type": "object",
        "description": "Canonical hashed payload of a compiled `xsec-ledger/0` document.",
        "required": ["schema", "lock_sha256", "packs", "samples", "total_expected_yield"],
        "additionalProperties": false,
        "properties": {
            "schema": { "const": "xsec-ledger/0" },
            "lock_sha256": {
                "type": "string",
                "pattern": SHA256_HEX_PATTERN,
                "description": "Pinned `xsec-lock/0` SHA-256 digest verified when compiling this ledger."
            },
            "packs": {
                "type": "object",
                "additionalProperties": { "$ref": "#/$defs/LockedPackRef" }
            },
            "eras_inv_pb": {
                "type": "object",
                "description": "Resolved per-era integrated luminosities in inverse picobarns (`pb^-1`).",
                "additionalProperties": { "type": "number", "exclusiveMinimum": 0 }
            },
            "samples": {
                "type": "object",
                "additionalProperties": { "$ref": "#/$defs/LedgerSample" }
            },
            "total_expected_yield": { "type": "number" },
            "total_mc_stat_yield": {
                "type": "number",
                "exclusiveMinimum": 0,
                "description": "Optional quadrature-combined MC-statistical uncertainty on `total_expected_yield` (present when every sample provides `sum_gen_weights_sq`)."
            },
            "correlated_yield_shifts": {
                "type": "object",
                "additionalProperties": { "$ref": "#/$defs/CorrelatedYieldShift" }
            },
            "total_correlated_yield_shift": { "$ref": "#/$defs/YieldShift" },
            "suppressed_lints": {
                "type": "array",
                "items": { "$ref": "#/$defs/SuppressedLint" }
            }
        }
    })
}

fn def_norm_ledger() -> Value {
    json!({
        "type": "object",
        "description": "Compiled, cryptographically pinned `xsec-ledger/0` normalization ledger with SHA-256 integrity hash over canonical UTF-8 payload bytes.",
        "required": ["schema", "ledger_sha256", "payload"],
        "additionalProperties": false,
        "properties": {
            "schema": { "const": "xsec-ledger/0" },
            "ledger_sha256": {
                "type": "string",
                "pattern": SHA256_HEX_PATTERN,
                "description": "Lowercase hex SHA-256 of compact canonical JSON serialization of `payload`."
            },
            "payload": { "$ref": "#/$defs/NormLedgerPayload" },
            "meta": {
                "type": "object",
                "description": "Optional non-hashed extension metadata outside `payload` (does not affect `ledger_sha256`)."
            }
        }
    })
}

fn def_ledger_defs() -> Value {
    json!({
        "AsymRel": def_asym_rel(),
        "CorrelatedYieldShift": def_correlated_yield_shift(),
        "EraLumiSpec": def_era_lumi_spec(),
        "LedgerManifest": def_ledger_manifest(),
        "LedgerSample": def_ledger_sample(),
        "LedgerSampleInput": def_ledger_sample_input(),
        "LintLevel": def_lint_level(),
        "LintSuppression": def_lint_suppression(),
        "LockedPackRef": def_locked_pack_ref(),
        "LumiUnit": def_lumi_unit(),
        "LumiWeight": def_lumi_weight(),
        "NormLedger": def_norm_ledger(),
        "NormLedgerPayload": def_norm_ledger_payload(),
        "SignedNormPolicy": def_signed_norm_policy(),
        "SuppressedLint": def_suppressed_lint(),
        "TheoryUnc": def_theory_unc(),
        "TotalRule": def_total_rule(),
        "UncComponent": def_unc_component(),
        "YieldShift": def_yield_shift()
    })
}

fn build_ledger_schema() -> Value {
    json!({
        "$schema": DRAFT_2020_12,
        "$id": "https://hep-xsec.org/schemas/xsec-ledger-0.schema.json",
        "title": "hep-xsec Normalization Ledger (xsec-ledger/0)",
        "description": "Strict Draft 2020-12 schema for both declarative normalization ledger input manifests (`LedgerManifest`) and compiled, SHA-256-pinned normalization ledgers (`NormLedger`).",
        "oneOf": [
            { "$ref": "#/$defs/LedgerManifest" },
            { "$ref": "#/$defs/NormLedger" }
        ],
        "$defs": def_ledger_defs()
    })
}

fn def_value_space() -> Value {
    json!({
        "type": "string",
        "enum": ["log", "linear"],
        "default": "log",
        "description": "Value-space domain in which grid interpolation is performed (`log` for positive cross sections, `linear` for signed interference tables)."
    })
}

fn def_product_factor() -> Value {
    json!({
        "type": "object",
        "required": ["role", "label", "power", "node"],
        "additionalProperties": false,
        "properties": {
            "role": { "type": "string", "minLength": 1 },
            "label": { "type": "string", "minLength": 1 },
            "power": { "type": "integer" },
            "node": { "$ref": "#/$defs/Derivation" }
        }
    })
}

fn def_derivation() -> Value {
    json!({
        "description": "Self-verifying mathematical derivation tree (`Derivation`).",
        "oneOf": [
            {
                "type": "object",
                "required": ["kind", "pack_id", "edition", "entry_id", "coords", "source_key", "value"],
                "additionalProperties": false,
                "properties": {
                    "kind": { "const": "transcribed" },
                    "pack_id": { "type": "string" },
                    "edition": { "type": "string" },
                    "entry_id": { "type": "string" },
                    "coords": { "type": "object", "additionalProperties": { "type": "number" } },
                    "source_key": { "type": "string" },
                    "locator": { "type": "string" },
                    "printed": { "type": "string" },
                    "unit": { "$ref": "#/$defs/XsecUnit" },
                    "value": { "type": "number" },
                    "symbol": { "type": "string" }
                }
            },
            {
                "type": "object",
                "required": ["kind", "pack_id", "edition", "entry_id", "op", "inputs", "value"],
                "additionalProperties": false,
                "properties": {
                    "kind": { "const": "derived" },
                    "pack_id": { "type": "string" },
                    "edition": { "type": "string" },
                    "entry_id": { "type": "string" },
                    "op": { "$ref": "#/$defs/DerivedOp" },
                    "factor": { "type": "number" },
                    "inputs": { "type": "array", "items": { "$ref": "#/$defs/Derivation" } },
                    "note": { "type": "string" },
                    "unit": { "$ref": "#/$defs/XsecUnit" },
                    "value": { "type": "number" },
                    "symbol": { "type": "string" }
                }
            },
            {
                "type": "object",
                "required": ["kind", "pack_id", "edition", "entry_id", "method", "axis", "query", "scale", "t", "lower", "upper", "value"],
                "additionalProperties": false,
                "properties": {
                    "kind": { "const": "interpolated" },
                    "pack_id": { "type": "string" },
                    "edition": { "type": "string" },
                    "entry_id": { "type": "string" },
                    "method": { "$ref": "#/$defs/InterpMethod" },
                    "axis": { "type": "string" },
                    "query": { "type": "number" },
                    "scale": { "$ref": "#/$defs/AxisScale" },
                    "t": { "type": "number" },
                    "lower": { "$ref": "#/$defs/Derivation" },
                    "upper": { "$ref": "#/$defs/Derivation" },
                    "pchip_slopes": {
                        "type": "array",
                        "items": { "type": "number" },
                        "minItems": 2,
                        "maxItems": 2
                    },
                    "value_space": { "$ref": "#/$defs/ValueSpace" },
                    "unit": { "$ref": "#/$defs/XsecUnit" },
                    "value": { "type": "number" },
                    "symbol": { "type": "string" }
                }
            },
            {
                "type": "object",
                "required": ["kind", "factors", "value"],
                "additionalProperties": false,
                "properties": {
                    "kind": { "const": "product" },
                    "factors": { "type": "array", "items": { "$ref": "#/$defs/ProductFactor" } },
                    "unit": { "$ref": "#/$defs/XsecUnit" },
                    "value": { "type": "number" }
                }
            },
            {
                "type": "object",
                "required": ["kind", "terms", "value"],
                "additionalProperties": false,
                "properties": {
                    "kind": { "const": "sum" },
                    "terms": { "type": "array", "items": { "$ref": "#/$defs/Derivation" } },
                    "unit": { "$ref": "#/$defs/XsecUnit" },
                    "value": { "type": "number" }
                }
            },
            {
                "type": "object",
                "required": ["kind", "from", "to", "factor", "inner", "value"],
                "additionalProperties": false,
                "properties": {
                    "kind": { "const": "unit_conversion" },
                    "from": { "$ref": "#/$defs/XsecUnit" },
                    "to": { "$ref": "#/$defs/XsecUnit" },
                    "factor": { "type": "number" },
                    "inner": { "$ref": "#/$defs/Derivation" },
                    "value": { "type": "number" }
                }
            },
            {
                "type": "object",
                "required": ["kind", "sample", "source", "matching", "includes", "unit", "value"],
                "additionalProperties": false,
                "properties": {
                    "kind": { "const": "generator_anchor" },
                    "sample": { "type": "string" },
                    "source": { "type": "string" },
                    "matching": { "$ref": "#/$defs/MatchingScheme" },
                    "includes": { "type": "array", "items": { "$ref": "#/$defs/IncludeTag" } },
                    "unit": { "$ref": "#/$defs/XsecUnit" },
                    "value": { "type": "number" }
                }
            },
            {
                "type": "object",
                "required": ["kind", "pack_id", "edition", "entry_id", "file", "sha256", "location", "importer", "value"],
                "additionalProperties": false,
                "properties": {
                    "kind": { "const": "imported" },
                    "pack_id": { "type": "string" },
                    "edition": { "type": "string" },
                    "entry_id": { "type": "string" },
                    "file": { "type": "string" },
                    "sha256": { "type": "string", "pattern": SHA256_HEX_PATTERN },
                    "location": { "type": "string" },
                    "importer": { "type": "string" },
                    "transform": { "type": "string" },
                    "unit": { "$ref": "#/$defs/XsecUnit" },
                    "value": { "type": "number" }
                }
            },
            {
                "type": "object",
                "required": ["kind", "sample", "reason", "source", "unit", "value"],
                "additionalProperties": false,
                "properties": {
                    "kind": { "const": "override" },
                    "sample": { "type": "string" },
                    "reason": { "type": "string" },
                    "source": { "type": "string" },
                    "base": { "$ref": "#/$defs/Derivation" },
                    "unit": { "$ref": "#/$defs/XsecUnit" },
                    "value": { "type": "number" }
                }
            },
            {
                "type": "object",
                "required": ["kind", "label", "value"],
                "additionalProperties": false,
                "properties": {
                    "kind": { "const": "literal" },
                    "label": { "type": "string" },
                    "unit_label": { "type": "string" },
                    "value": { "type": "number" },
                    "note": { "type": "string" }
                }
            }
        ]
    })
}

fn def_reskim_reason() -> Value {
    json!({
        "description": "Explicit reason why a sample transition cannot be safely reweighted and requires a reskim.",
        "oneOf": [
            {
                "type": "object",
                "required": ["kind", "old_sqrt_s_gev", "new_sqrt_s_gev"],
                "additionalProperties": false,
                "properties": {
                    "kind": { "const": "energy_changed" },
                    "old_sqrt_s_gev": { "type": "integer", "minimum": 50, "maximum": 200000 },
                    "new_sqrt_s_gev": { "type": "integer", "minimum": 50, "maximum": 200000 }
                }
            },
            {
                "type": "object",
                "required": ["kind", "old", "new"],
                "additionalProperties": false,
                "properties": {
                    "kind": { "const": "dataset_changed" },
                    "old": { "type": ["string", "null"] },
                    "new": { "type": ["string", "null"] }
                }
            },
            {
                "type": "object",
                "required": ["kind", "old", "new"],
                "additionalProperties": false,
                "properties": {
                    "kind": { "const": "campaign_changed" },
                    "old": { "type": ["string", "null"] },
                    "new": { "type": ["string", "null"] }
                }
            },
            {
                "type": "object",
                "required": ["kind", "old", "new"],
                "additionalProperties": false,
                "properties": {
                    "kind": { "const": "era_changed" },
                    "old": { "type": ["string", "null"] },
                    "new": { "type": ["string", "null"] }
                }
            },
            {
                "type": "object",
                "required": ["kind", "old_signed", "new_signed"],
                "additionalProperties": false,
                "properties": {
                    "kind": { "const": "sign_policy_changed" },
                    "old_signed": { "type": "boolean" },
                    "new_signed": { "type": "boolean" }
                }
            },
            {
                "type": "object",
                "required": ["kind", "old_value", "new_value"],
                "additionalProperties": false,
                "properties": {
                    "kind": { "const": "sign_flip_or_non_positive" },
                    "old_value": { "type": "number" },
                    "new_value": { "type": "number" }
                }
            },
            {
                "type": "object",
                "required": ["kind"],
                "additionalProperties": false,
                "properties": {
                    "kind": { "const": "sample_removed" }
                }
            },
            {
                "type": "object",
                "required": ["kind"],
                "additionalProperties": false,
                "properties": {
                    "kind": { "const": "sample_added" }
                }
            },
            {
                "type": "object",
                "required": ["kind", "reason"],
                "additionalProperties": false,
                "properties": {
                    "kind": { "const": "support_changed" },
                    "reason": { "type": "string", "minLength": 1 }
                }
            },
            {
                "type": "object",
                "required": ["kind", "old_n_events_raw", "new_n_events_raw"],
                "additionalProperties": false,
                "properties": {
                    "kind": { "const": "mc_events_changed" },
                    "old_n_events_raw": { "type": "integer", "minimum": 1 },
                    "new_n_events_raw": { "type": "integer", "minimum": 1 }
                }
            },
            {
                "type": "object",
                "required": ["kind", "reason"],
                "additionalProperties": false,
                "properties": {
                    "kind": { "const": "identity_unverifiable" },
                    "reason": { "type": "string", "minLength": 1 }
                }
            },
            {
                "type": "object",
                "required": ["kind", "old_sum_gen_weights", "new_sum_gen_weights"],
                "additionalProperties": false,
                "properties": {
                    "kind": { "const": "sum_gen_weights_changed" },
                    "old_sum_gen_weights": { "type": "number" },
                    "new_sum_gen_weights": { "type": "number" }
                }
            },
            {
                "type": "object",
                "required": ["kind", "old", "new"],
                "additionalProperties": false,
                "properties": {
                    "kind": { "const": "input_digest_changed" },
                    "old": { "type": "string", "pattern": SHA256_HEX_PATTERN },
                    "new": { "type": "string", "pattern": SHA256_HEX_PATTERN }
                }
            }
        ]
    })
}

fn def_reweight_entry() -> Value {
    json!({
        "type": "object",
        "description": "Per-sample reweighting scale factor and safety verdict.",
        "required": ["name", "status", "must_reskim"],
        "additionalProperties": false,
        "properties": {
            "name": { "type": "string", "minLength": 1 },
            "old_name": {
                "type": "string",
                "minLength": 1,
                "description": "Original sample name in the old snapshot when paired by `MatchMode::Dataset` across a local sample alias rename."
            },
            "status": { "$ref": "#/$defs/ReweightStatus" },
            "old_value": { "type": "number" },
            "new_value": { "type": "number" },
            "scale_factor": { "type": "number", "exclusiveMinimum": 0 },
            "must_reskim": { "type": "boolean" },
            "reasons": {
                "type": "array",
                "items": { "$ref": "#/$defs/ReskimReason" }
            },
            "old_refs": {
                "type": "array",
                "items": { "type": "string", "minLength": 1 }
            },
            "new_refs": {
                "type": "array",
                "items": { "type": "string", "minLength": 1 }
            },
            "notes": {
                "type": "array",
                "items": { "type": "string", "minLength": 1 }
            },
            "acknowledged": {
                "type": "array",
                "items": { "type": "string", "minLength": 1 }
            },
            "derivation": { "$ref": "#/$defs/Derivation" }
        }
    })
}

fn def_reweight_payload() -> Value {
    json!({
        "type": "object",
        "description": "Canonical hashed payload of an `xsec-reweight/0` plan.",
        "required": ["schema", "kind", "old_sha256", "new_sha256", "entries", "any_must_reskim"],
        "additionalProperties": false,
        "properties": {
            "schema": { "const": "xsec-reweight/0" },
            "kind": { "$ref": "#/$defs/ReweightKind" },
            "old_sha256": {
                "type": "string",
                "pattern": SHA256_HEX_PATTERN,
                "description": "SHA-256 digest of the source lockfile or normalization ledger."
            },
            "new_sha256": {
                "type": "string",
                "pattern": SHA256_HEX_PATTERN,
                "description": "SHA-256 digest of the target lockfile or normalization ledger."
            },
            "entries": {
                "type": "object",
                "additionalProperties": { "$ref": "#/$defs/ReweightEntry" }
            },
            "any_must_reskim": { "type": "boolean" },
            "blocked_samples": {
                "type": "array",
                "items": { "type": "string", "minLength": 1 }
            },
            "acknowledged": {
                "type": "array",
                "items": { "type": "string", "minLength": 1 }
            }
        }
    })
}

fn build_reweight_schema() -> Value {
    json!({
        "$schema": DRAFT_2020_12,
        "$id": "https://hep-xsec.org/schemas/xsec-reweight-0.schema.json",
        "title": "hep-xsec Cryptographically Pinned Reweight Plan (xsec-reweight/0)",
        "description": "Strict Draft 2020-12 schema for `xsec-reweight/0` lock-to-lock and ledger-to-ledger reweight plans sealed with canonical payload SHA-256 (`plan_sha256`).",
        "type": "object",
        "required": ["schema", "plan_sha256", "payload"],
        "additionalProperties": false,
        "properties": {
            "schema": { "const": "xsec-reweight/0" },
            "plan_sha256": {
                "type": "string",
                "pattern": SHA256_HEX_PATTERN,
                "description": "Lowercase hex SHA-256 of compact canonical JSON serialization of `payload`."
            },
            "payload": { "$ref": "#/$defs/ReweightPayload" },
            "meta": {
                "type": "object",
                "description": "Optional non-hashed extension metadata outside `payload` (does not affect `plan_sha256`)."
            }
        },
        "$defs": {
            "AxisScale": def_axis_scale(),
            "Derivation": def_derivation(),
            "DerivedOp": def_derived_op(),
            "IncludeTag": def_include_tag(),
            "InterpMethod": def_interp_method(),
            "MatchingScheme": def_matching_scheme(),
            "ProductFactor": def_product_factor(),
            "ReskimReason": def_reskim_reason(),
            "ReweightEntry": def_reweight_entry(),
            "ReweightKind": {
                "type": "string",
                "enum": ["lock_xsec", "ledger_weight"],
                "description": "Whether this plan reweights lockfile cross sections (`lock_xsec`) or normalization-ledger event weights (`ledger_weight`)."
            },
            "ReweightPayload": def_reweight_payload(),
            "ReweightStatus": {
                "type": "string",
                "enum": ["unchanged", "safe", "must_reskim"]
            },
            "ValueSpace": def_value_space(),
            "XsecUnit": def_xsec_unit()
        }
    })
}
