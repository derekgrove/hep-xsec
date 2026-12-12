"""Offline-first, typed particle physics cross-section lookup and validation library."""

from __future__ import annotations

from pathlib import Path

from ._hep_xsec import Catalog as _RustCatalog
from ._hep_xsec import LookupResult, __version__, lookup


class Catalog(_RustCatalog):
    """ARC-frozen `xsec-lock/0` catalog."""

    @classmethod
    def from_lock(cls, path: str | Path) -> Catalog:
        text = Path(path).read_text(encoding="utf-8")
        return cls.from_lock_json(text)


__all__ = ["Catalog", "LookupResult", "__version__", "lookup"]
