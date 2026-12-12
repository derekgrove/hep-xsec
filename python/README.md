# `hep-xsec` (Python)

Zero-dependency `abi3-py39` Python bindings and CLI for the pure-Rust `hep-xsec` particle physics cross-section lookup, validation, interpolation, and deterministic lockfile engine.

- **Zero mandatory Python dependencies** (`dependencies = []`, `requires-python >= 3.9`).
- **Offline-first & typed:** explicit unit accessors (`.pb`, `.fb`, `.nb`, `.mb`) — no bare `.value` attribute and no implicit `float(result)` coercion.
- **Structured asymmetric uncertainties:** `.unc.total`, `.unc.components`, `.unc.to_combine_lnn()`, and `.unc.to_pyhf_normsys()`.
- **Deterministic SHA-256 lockfiles:** compile `xsec-analysis/0` manifests into `xsec-lock/0` catalogs verified by SHA-256 and export directly to JSON or comment-free CSV.

## Quick Start

### Process Lookup

```python
import hep_xsec as hx

# Scalar process (e.g. LHCTopWG ttbar at 13.6 TeV)
tt = hx.lookup("lhc-top:ttbar", sqrt_s=13.6)
print(tt.pb, tt.fb, tt.nb, tt.mb)
print(tt.unc.total_rule, tt.unc.total.down, tt.unc.total.up)
print(tt.unc.components["scale"].correlation)
print(tt.unc.to_combine_lnn())    # (kappa_down, kappa_up)
print(tt.unc.to_pyhf_normsys())   # {"hi": ..., "lo": ...}

# 1D grid process (Higgs lookups require explicit m_h — no silent default!)
ggf = hx.lookup("lhc-higgs-wg:ggf", sqrt_s=13.6, m_h=125.09)
print(ggf.pb, ggf.exact_node, ggf.order_label, ggf.refs)
```

### Custom Packs & Registries

```python
import hep_xsec as hx

# Load a TOML or JSON xsec-pack/0 file (automatically resolves sibling CSV tables)
pack = hx.load_pack("my_pack/pack.toml")

reg = hx.PackRegistry.bundled()
reg.mount(pack)
res = reg.lookup("my-pack:signal", sqrt_s=13.6, m_x=500.0)
```

### Deterministic Lockfiles & ARC-Frozen Catalogs

```python
import hep_xsec as hx

cat, report = hx.lock("xsec.toml", strict=True)
assert report.denied_count == 0

sample = cat["TTto2L2Nu_22EE"]
print(sample.pb, sample.fb, sample.implied_k, sample.refs)
print(cat.lock_sha256)

# Save & reload with automatic SHA-256 verification
with open("xsec.lock.json", "w", encoding="utf-8") as fh:
    fh.write(cat.to_pretty_json() + "\n")

reloaded = hx.Catalog.from_lock("xsec.lock.json")
csv_text = reloaded.export_csv()
json_text = reloaded.export_json()
```

### CLI

Both `hep-xsec` and `python -m hep_xsec` expose the same command-line interface:

```bash
hep-xsec -V
python -m hep_xsec packs
python -m hep_xsec packs show lhc-top@2022.07
python -m hep_xsec lookup lhc-top:ttbar --sqrt-s 13.6
python -m hep_xsec lookup lhc-higgs-wg:ggf --sqrt-s 13.6 --param m_h=125.09
python -m hep_xsec lock xsec.toml -o xsec.lock.json --strict --explain
python -m hep_xsec export xsec.lock.json -f csv
python -m hep_xsec table xsec.lock.json -f latex --bib refs.bib
python -m hep_xsec check my_table.csv
python -m hep_xsec audit my_table.csv --against xsec.lock.json
```

## License

- Code: dual-licensed under `MIT OR Apache-2.0`.
- Bundled physics reference packs: `CC-BY-4.0` (see `NOTICE` and per-pack `license` fields).
