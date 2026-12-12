# hep-xsec

Offline-first, typed particle physics cross-section lookup, validation, interpolation, and deterministic lockfile engine in pure Rust (with zero-dependency `abi3-py39` Python wheels and CLI).

## Architecture

`hep-xsec` enforces a clean three-format pipeline:

1. **Pack (`xsec-pack/0`):** Versioned, immutable, process-keyed physics cross sections and branching ratios (TOML/JSON + optional CSV tables).
2. **Analysis (`xsec-analysis/0`):** Explicit `Process` / `Sample` / `Binding` declarations, opt-in `[[family]]` checks, compare-and-swap `[[override]]` rules, and lint configuration.
3. **Lock (`xsec-lock/0`) & Export (`xsec-export/0`):** Canonical `BTreeMap`-serialized, SHA-256-verified lockfiles containing only exact grid nodes and products, plus clean fully-resolved JSON/CSV/LaTeX outputs.

## Design Guarantees

- `#![forbid(unsafe_code)]`, zero C/C++ build dependencies, zero runtime network calls, `wasm32-unknown-unknown` compatible.
- Typed units (`Mb`, `Nb`, `Pb`, `Fb`) and luminosities (`InvMb`, `InvNb`, `InvPb`, `InvFb`) — no bare unitless floats cross public API boundaries.
- Explicit `includes` (`BakedFactors`) + `matching` (`none | mlm | fxfx | ckkw | unknown`) instead of linear stage enums.
- Structured per-record uncertainty rules (`quadrature | linear | envelope | given`) with component correlation tags.
- Independent-witness linting (`XS008 IMPLIED_K_IMPLAUSIBLE`) catching missing branching ratios, unit mistakes, and `1000×` typos without fragile name heuristics.

## License

- Code: dual-licensed under `MIT OR Apache-2.0` (see `LICENSES/`).
- Bundled physics reference packs in `hep-xsec-data`: `CC-BY-4.0` (see `NOTICE` and per-pack `license` fields).
