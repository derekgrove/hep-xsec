# hep-xsec

Offline-first, typed particle physics cross-section lookup, validation, interpolation, and deterministic lockfile engine in pure Rust — with zero-dependency `abi3-py39` Python bindings, CLI, and `wasm32-unknown-unknown` library compatibility.

Every bundled physics number is open-licensed (`CC-BY-4.0`), transcribed from primary working-group publications (PDG, LHCHWG, LHCTopWG), and verified 1-to-1 down to exact printed digits.

---

## 30-Second Physicist Quickstart

### CLI (Zero Migration -> Locked Analysis Note)

```bash
# 1. Inspect bundled CC-BY-4.0 reference packs
hep-xsec packs list
hep-xsec packs show lhc-top@2022.07

# 2. Look up NNLO+NNLL ttbar and Run-3 Higgs ggF (m_H is strictly required — never silently defaulted)
hep-xsec lookup lhc-top:ttbar --sqrt-s 13.6
hep-xsec lookup lhc-higgs-wg:ggf --sqrt-s 13.6 --param m_h=125.09

# 3. Zero-migration sanity check on ANY existing CSV/JSON cross-section table (no xsec.toml needed!)
#    Catches 0.0/negative/NaN, duplicate keys, unit slips, and 1000x HT/pT monotonicity spikes:
hep-xsec check samples.csv

# 4. Compile a manifest into a canonical SHA-256 lockfile, diff editions, and export Analysis Note LaTeX + BibTeX
hep-xsec lock xsec.toml -o xsec.lock.json --strict --explain
hep-xsec diff old.lock.json xsec.lock.json --format markdown
hep-xsec export xsec.lock.json --format csv -o xsec.csv
hep-xsec table xsec.lock.json --format latex --group-by era --siunitx --bib refs.bib -o xsec_table.tex
```

### Python (`pip install hep-xsec` — zero runtime dependencies, `abi3-py39`)

```python
import hep_xsec

# Typed lookup with asymmetric Combine lnN and pyhf normsys conversion (never symmetrized)
tt = hep_xsec.lookup("lhc-top:ttbar", sqrt_s=13.6)
print(f"ttbar (13.6 TeV): {tt.pb:.1f} pb (+{tt.unc_up_rel:.2%} / -{tt.unc_down_rel:.2%})")
print("Combine lnN:", tt.to_combine_lnn(), "pyhf:", tt.to_pyhf_normsys())

ggf = hep_xsec.lookup("lhc-higgs-wg:ggf", sqrt_s=13.6, m_h=125.09)
print(f"ggF (125.09 GeV): {ggf.pb:.2f} pb ({ggf.fb:.0f} fb)")

# Lock an analysis manifest, audit existing tables, and export AN LaTeX + BibTeX
cat, report = hep_xsec.lock("xsec.toml", strict=True)
print("Lock SHA-256:", cat.lock_sha256)
print(hep_xsec.check_table("samples.csv", against=cat))
tex = cat.to_latex(group_by="era", siunitx=True)
bib = cat.to_bibtex()
```

### Rust

```rust
use std::collections::BTreeMap;
use hep_xsec::{bundled_registry, SqrtSGeV};

let reg = bundled_registry()?;
let e13p6 = SqrtSGeV::from_tev(13.6)?;

let tt = reg.lookup("lhc-top:ttbar", e13p6, &BTreeMap::new())?;
let ggf = reg.lookup(
    "lhc-higgs-wg:ggf",
    e13p6,
    &BTreeMap::from([("m_h".to_string(), 125.09)]),
)?;
println!("ttbar = {} pb, ggF = {} pb", tt.eval.xsec.pb(), ggf.eval.xsec.pb());
```

---

## Trust & Independent Verification

Any physicist or Analysis Review Committee (ARC) referee can audit every bundled number, citation, physics identity, and bug guardrail offline in under 30 seconds — see **[`docs/VERIFICATION.md`](docs/VERIFICATION.md)** for the full auto-generated provenance ledger and per-process table.

```bash
# Run all 4 flagship public verification & credibility suites
cargo test --offline -p hep-xsec --test 'public_*'

# Verify 100% 1-to-1 printed-digit provenance, SPDX licenses, BibTeX, and < 1.5 MB data cap
cargo run --offline -p xtask -- verify-packs

# Verify canonical lock SHA-256 invariance even under serde_json/preserve_order
cargo test --offline -p hep-xsec --features test-preserve-order

# Run all workspace unit tests, Phase-0 invariants, and runnable doctests
cargo test --offline --workspace --all-targets
cargo test --offline --doc --workspace
```

| Public Verification Suite | What It Independently Proves |
| :--- | :--- |
| [`public_provenance_audit.rs`](crates/hep-xsec/tests/public_provenance_audit.rs) | 100% `CC-BY-4.0`/`CC0-1.0` licenses, parseable primary BibTeX + DOI/arXiv, explicit `pdf`/`m_top` inputs, bit-exact (`to_bits()`) 1-to-1 match against `provenance/golden_*.toml`, `\caption` SHA-256 stamping, override & suppressed-lint footnotes, and 1-to-1 zero-dangling `\cite{...}` <-> `.bib` resolution. |
| [`public_physics_verification.rs`](crates/hep-xsec/tests/public_physics_verification.rs) | PDG W/Z/tau/`ttbar` BR closure & `+4.7%` LO `1/9` vs. `0.1086` trap, LHCHWG `W+H + W-H = WH` correlated linear scale sums, `~+10%` Pauli interference in `H -> 4e` vs `H -> 2e2mu`, YR4 smoothness/monotonicity & strict `m_h` enforcement, colored + EWKino PCHIP leave-one-out accuracy (`< 1%`), N-D `OutOfSupport` guards, and full importer round-trips (`pmg`, `genxsec`, `xsdb`, `susy-wg`). |
| [`public_bug_regressions.rs`](crates/hep-xsec/tests/public_bug_regressions.rs) | Hall-of-Fame LHC bug regression gallery: `1000×` HT-binned typos, `1,647×` missing Higgs BRs, `2×–10×` unmatched MLM/FxFx/CKKW LHE `XSECUP`, double-counted factors (`XS003`), stale/unused overrides (`XS006`/`XS007`), campaign prefix collisions (`Summer22` != `Summer22EE`), mixed PDF/`m_top` (`XS016`), asymmetric HH `lnN` non-symmetrization, tamper detection & `must_reskim`, plus `XS012`/`XS014`/`XS017`/`XS018`. |
| [`public_repo_hygiene.rs`](crates/hep-xsec/tests/public_repo_hygiene.rs) | `LICENSES/` + `NOTICE` attributions (PDG, LHCHWG, LHCTopWG), `< 1.5 MB` uncompressed data cap, zero internal paths or private emails in public assets, `#![forbid(unsafe_code)]` with zero `unsafe` blocks across all crates, and zero `std::fs`/`SystemTime`/`std::net` in `hep-xsec` library modules. |

---

## Bundled Reference Packs (`CC-BY-4.0`)

All bundled packs live in [`crates/hep-xsec-data/packs/`](crates/hep-xsec-data/packs/) and are paired 1-to-1 with value-as-printed provenance ledgers in [`crates/hep-xsec-data/provenance/`](crates/hep-xsec-data/provenance/). Total uncompressed footprint is **147.4 KB** (well under the 1.5 MB budget).

| Pack | Edition | License | Processes | BRs | CSV Tables | Primary Sources |
| :--- | :--- | :--- | ---: | ---: | ---: | :--- |
| `pdg-br` | `2026` | `CC-BY-4.0` | 0 | 25 | 0 | PDG 2024 (`PRD 110, 030001`) & PDG 2026 (`IJMPA 41, 2630011`) — W, Z, top, tau BRs |
| `lhc-top` | `2022.07` | `CC-BY-4.0` | 17 (9 slugs) | 0 | 0 | LHCTopWG (`ttbar` + `m_top` scan, single-top `t/s/tW`, `ttZ` + `m_top` scan, `ttW`, `tttt`) |
| `lhc-higgs-wg` | `yr4` | `CC-BY-4.0` | 12 | 13 | 24 | CERN Yellow Report 4 (`arXiv:1610.07922`, 13 TeV `m_H ∈ [120, 130] GeV` + explicit 4-fermion BRs) |
| `lhc-higgs-wg` | `interim-2024` | `CC-BY-4.0` | 12 | 0 | 1 | LHCHWG-2024-001 (`arXiv:2402.09955`, 13.6 TeV Tables 1–9) |

---

## Offline Importers & Zero-Migration Checks

`hep-xsec` never phones home or requires grid proxies at runtime. Convert local experiment exports into versioned `xsec-pack/0` packs or validate existing tables directly offline:

| Command | Input Format | Built-In Safety Guards |
| :--- | :--- | :--- |
| `hep-xsec check <table.csv\|json>` | Existing flat CSV/TSV/JSON table | Zero-migration lint for `0.0`/negative/NaN (`XS001`), duplicate keys, unit outliers (`XS011`), and automatic HT/`pT`/mass monotonicity spikes (`XS013`). |
| `hep-xsec audit <table> --against <lock>` | Existing flat table + `xsec.lock.json` | Reports `MATCH`, `DRIFT` (with `table / lock` ratio), `MISSING_IN_LOCK`, `MISSING_IN_TABLE`, and `INVALID_TABLE_VALUE`. |
| `hep-xsec import pmg <file> -o pack.toml` | ATLAS `PMGxsecDB_mc{15,16,21,23}.txt` | Composite `(DSID, e-tag)` keys (never collapses duplicate DSIDs), 7-digit DSIDs, signed interference rows, `pb` units, `genFiltEff`/`kFactor` `includes` tagging. |
| `hep-xsec import genxsec <log> -o pack.toml` | CMS `GenXSecAnalyzer` stdout log | Strictly uses **weighted** filter efficiency (never unweighted event-level ratio); tags `Before matching` with `lhe_level = true` so `XS009` blocks raw MLM/FxFx/CKKW LHE. |
| `hep-xsec import xsdb <dump.json> -o pack.toml` | Offline CMS XSDB JSON dump | Quarantines `"0.0"`/negative/NaN rows, normalizes mixed `"2%"` vs absolute `pb` uncertainties, suffix-guarded campaign matching (`Summer22` != `Summer22EE`), fails loudly on unresolved ties. |
| `hep-xsec import susy-wg <grid.json> -o pack.toml` | `fuenfundachtzig/xsec` & `HEPi` JSON | Handles `'110p0'` mass keys, all 3 uncertainty schemas (symmetric, asymmetric negative-down, split scale+PDF), missing `parameters` depth inference, and `interp = "none"` for triangular 2D grids. |

---

## Architecture & Design Guarantees

`hep-xsec` enforces a clean three-format pipeline backed by Draft 2020-12 JSON Schemas in [`schemas/`](schemas/):

1. **Pack (`xsec-pack/0`):** Versioned, immutable, process-keyed physics cross sections and branching ratios (TOML/JSON + optional CSV tables). Strict `deny_unknown_fields` with explicit `x-*` extension preservation.
2. **Analysis (`xsec-analysis/0`):** Explicit `Process` / `Sample` / `Binding` declarations, opt-in `[[family]]` checks, compare-and-swap `[[override]]` rules, and inline `allow_lints` suppressions with mandatory reasons.
3. **Lock (`xsec-lock/0`) & Export (`xsec-export/0`):** Canonical `BTreeMap`-serialized, SHA-256-verified lockfiles containing only exact grid nodes and algebraic products (zero transcendentals in lock hashes), plus clean JSON, comment-free CSV (`RDataFrame::FromCSV` / `pandas` ready), and publication-ready LaTeX + BibTeX.

Key engineering invariants:

- `#![forbid(unsafe_code)]`, zero C/C++ build dependencies, zero runtime network calls, `wasm32-unknown-unknown` library target verified in CI.
- Typed units (`Mb`, `Nb`, `Pb`, `Fb`) and luminosities (`InvMb`, `InvNb`, `InvPb`, `InvFb`) — no bare unitless floats cross public API boundaries.
- Explicit `includes` (`BakedFactors`) + `matching` (`none | mlm | fxfx | ckkw | unknown`) instead of ambiguous stage enums.
- Structured per-record uncertainty rules (`quadrature | linear | envelope | given`) with component correlation tags and exact asymmetric `lnN` / `pyhf` export.
- Independent-witness linting (`XS008 IMPLIED_K_IMPLAUSIBLE`) catching missing branching ratios, unit mistakes, and `1000×` typos without fragile sample-name heuristics.

## License

- Source code: dual-licensed under `MIT OR Apache-2.0` (see [`LICENSES/`](LICENSES/)).
- Bundled physics reference packs in `crates/hep-xsec-data`: `CC-BY-4.0` (see [`NOTICE`](NOTICE) and per-pack `license` fields).
