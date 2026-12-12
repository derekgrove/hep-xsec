"""Offline-first, typed particle physics cross-section lookup and validation library."""

from __future__ import annotations

import os
from collections.abc import Iterable
from pathlib import Path
from typing import Union

from ._hep_xsec import (
    AsymRel,
    Catalog,
    LintDiagnostic,
    LintReport,
    LockedSample,
    LookupResult,
    Pack,
    PackRegistry,
    SuppressedLint,
    TheoryUnc,
    UncComponent,
    __version__,
    check_table as _rust_check_table,
    diff as _rust_diff,
    lock_manifest as _lock_manifest,
    lookup,
)

PathOrStr = Union[str, os.PathLike]
PacksArg = Union[PackRegistry, Pack, PathOrStr, Iterable[Union[Pack, PathOrStr]], None]


def _read_path_or_text(path_or_str: PathOrStr, *, param_name: str) -> str:
    """Read UTF-8 text if `path_or_str` is a PathLike or an existing file path, else return raw text."""
    if isinstance(path_or_str, os.PathLike):
        return Path(path_or_str).read_text(encoding="utf-8")
    if isinstance(path_or_str, str):
        is_existing_file = False
        if "\n" not in path_or_str and "\r" not in path_or_str:
            try:
                is_existing_file = Path(path_or_str).is_file()
            except OSError:
                is_existing_file = False
        if is_existing_file:
            return Path(path_or_str).read_text(encoding="utf-8")
        return path_or_str
    raise TypeError(
        f"{param_name} must be a str or os.PathLike, got {type(path_or_str).__name__}"
    )


def load_pack(path: PathOrStr) -> Pack:
    """Load an `xsec-pack/0` TOML or JSON file, automatically resolving sibling CSV tables."""
    return Pack.from_file(Path(path))


def lock(
    manifest_path_or_str: PathOrStr,
    *,
    packs: PacksArg = None,
    strict: bool = False,
) -> tuple[Catalog, LintReport]:
    """Compile an `xsec-analysis/0` manifest (file path or TOML string) into `(Catalog, LintReport)`.

    Args:
        manifest_path_or_str: Path to an `xsec.toml` manifest, or raw TOML string.
        packs: Optional `PackRegistry` to use directly, or one or more `Pack` objects / pack file
            paths to mount on top of the bundled reference packs.
        strict: If `True`, promote all `warn` lint diagnostics to `deny`.

    Returns:
        A `(Catalog, LintReport)` tuple.
    """
    manifest_toml = _read_path_or_text(
        manifest_path_or_str, param_name="manifest_path_or_str"
    )

    registry: PackRegistry | None
    if packs is None:
        registry = None
    elif isinstance(packs, PackRegistry):
        registry = packs
    elif isinstance(packs, (Pack, str, os.PathLike)):
        registry = PackRegistry.bundled()
        registry.mount(packs if isinstance(packs, Pack) else load_pack(packs))
    else:
        registry = PackRegistry.bundled()
        for item in packs:
            if isinstance(item, Pack):
                registry.mount(item)
            elif isinstance(item, (str, os.PathLike)):
                registry.mount(load_pack(item))
            else:
                raise TypeError(
                    f"packs entries must be Pack, str, or os.PathLike, got {type(item).__name__}"
                )

    return _lock_manifest(manifest_toml, registry=registry, strict=strict)


def diff(
    old: Catalog | PathOrStr,
    new: Catalog | PathOrStr,
    *,
    format: str = "text",
) -> str:
    """Diff two `xsec-lock/0` catalogs or lockfile paths (`text`, `markdown`, or `json`).

    Note: wired during the Wave-1 merge once `hep_xsec::diff` lands.
    """
    old_cat = old if isinstance(old, Catalog) else Catalog.from_lock(Path(old))
    new_cat = new if isinstance(new, Catalog) else Catalog.from_lock(Path(new))
    return _rust_diff(old_cat, new_cat, format=format)


def check_table(
    table_path_or_str: PathOrStr,
    *,
    format: str = "auto",
    against: Catalog | PathOrStr | None = None,
    rel_tol: float = 1e-3,
) -> str:
    """Validate an existing CSV/JSON cross-section table (and optionally audit against a lock).

    Note: wired during the Wave-1 merge once `hep_xsec::import::table` lands.
    """
    table_text = _read_path_or_text(table_path_or_str, param_name="table_path_or_str")
    against_cat: Catalog | None
    if against is None:
        against_cat = None
    elif isinstance(against, Catalog):
        against_cat = against
    else:
        against_cat = Catalog.from_lock(Path(against))
    return _rust_check_table(
        table_text, format=format, against=against_cat, rel_tol=rel_tol
    )


__all__ = [
    "AsymRel",
    "Catalog",
    "LintDiagnostic",
    "LintReport",
    "LockedSample",
    "LookupResult",
    "Pack",
    "PackRegistry",
    "SuppressedLint",
    "TheoryUnc",
    "UncComponent",
    "__version__",
    "check_table",
    "diff",
    "load_pack",
    "lock",
    "lookup",
]
