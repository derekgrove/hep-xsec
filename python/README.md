# `hep-xsec` (Python)

Zero-dependency `abi3-py39` Python bindings for the pure-Rust `hep-xsec` cross-section engine.

```python
import hep_xsec as hx

r = hx.lookup("lhc-top:ttbar", sqrt_s=13.6)
print(r.pb, r.fb, r.unc_total_down, r.unc_total_up)
```
