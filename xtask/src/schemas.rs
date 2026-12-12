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
    let specs: [(&str, Value); 4] = [
        ("xsec-pack-0.schema.json", build_pack_schema()),
        ("xsec-analysis-0.schema.json", build_analysis_schema()),
        ("xsec-lock-0.schema.json", build_lock_schema()),
        ("xsec-export-0.schema.json", build_export_schema()),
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
        "enum": ["sum", "product", "scale", "one_minus", "ratio", "linear_plus_quadrature"],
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
                "description": "Optional newer pack/report reference (triggers XS017 STALE_PACK_EDITION info lint for production cross-section use)."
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

fn def_analysis_defs() -> Value {
    json!({
        "ChargeConjugate": def_charge_conjugate(),
        "IncludeTag": def_include_tag(),
        "LintLevel": {
            "type": "string",
            "enum": ["allow", "info", "warn", "deny"]
        },
        "MatchingScheme": {
            "type": "string",
            "enum": ["none", "mlm", "fxfx", "ckkw", "unknown"],
            "default": "unknown"
        },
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
        "LintSuppression": {
            "type": "object",
            "required": ["rule", "reason"],
            "additionalProperties": false,
            "properties": {
                "rule": { "type": "string", "minLength": 1 },
                "reason": { "type": "string", "minLength": 1 }
            }
        },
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
                "description": "Per-rule lint severity overrides keyed by rule code (`XS001`..`XS019`) or rule name.",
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
        "LockedPackRef": {
            "type": "object",
            "description": "Pinned pack license and deterministic content SHA-256 digest.",
            "required": ["license", "sha256"],
            "additionalProperties": false,
            "properties": {
                "license": { "type": "string", "minLength": 1 },
                "sha256": { "type": "string", "pattern": SHA256_HEX_PATTERN }
            }
        },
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
                "printed": { "type": "string", "minLength": 1 }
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
        "AsymRel": {
            "type": "object",
            "required": ["down", "up"],
            "additionalProperties": false,
            "properties": {
                "down": { "type": "number", "minimum": 0 },
                "up": { "type": "number", "minimum": 0 }
            }
        },
        "UncComponent": {
            "type": "object",
            "required": ["down", "up"],
            "additionalProperties": false,
            "properties": {
                "down": { "type": "number", "minimum": 0 },
                "up": { "type": "number", "minimum": 0 },
                "correlation": { "type": "string", "minLength": 1 }
            }
        },
        "TheoryUnc": {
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
        },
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
        "SuppressedLint": {
            "type": "object",
            "required": ["code", "rule", "sample", "reason"],
            "additionalProperties": false,
            "properties": {
                "code": { "type": "string", "pattern": "^XS[0-9]{3}$" },
                "rule": { "type": "string", "minLength": 1 },
                "sample": { "type": "string", "minLength": 1 },
                "reason": { "type": "string", "minLength": 1 }
            }
        },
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
