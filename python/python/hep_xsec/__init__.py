"""Offline-first, typed particle physics cross-section lookup and validation library."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, Iterable, Optional, Tuple, Union

from ._hep_xsec import (
    AsymRel,
    Catalog,
    LintDiagnostic,
    LintReport,
    LockedSample,
    LookupResult,
    Pack,
    PackRegistry,
    Provenance,
    SuppressedLint,
    TheoryUnc,
    UncComponent,
    __version__,
    about as _rust_about,
    check_table_with_status as _rust_check_table_with_status,
    diff as _rust_diff,
    explain_br as _rust_explain_br,
    explain_process as _rust_explain_process,
    lock_manifest as _lock_manifest,
    lookup,
)

PathOrStr = Union[str, os.PathLike]
PacksArg = Union[PackRegistry, Pack, PathOrStr, Iterable[Union[Pack, PathOrStr]], None]

_PATH_EXTENSIONS = (".toml", ".json", ".csv", ".tsv", ".txt")


class LintDeniedError(ValueError):
    """Raised by :func:`lock` when ``check=True`` and one or more lint rules are denied."""

    report: LintReport

    def __init__(self, message: str, *, report: LintReport) -> None:
        super().__init__(message)
        self.report = report


def _looks_like_file_path(text: str) -> bool:
    """Return True if a single-line non-existent string looks like a file path rather than inline content."""
    stripped = text.strip()
    if not stripped:
        return False
    # Inline TOML, JSON, or CSV content contains structured delimiters.
    if any(ch in stripped for ch in ("=", "{", "[", ",", "\t")):
        return False
    if stripped.lower().endswith(_PATH_EXTENSIONS):
        return True
    return "/" in stripped or "\\" in stripped


def _read_path_or_text_with_origin(
    path_or_str: PathOrStr, *, param_name: str
) -> Tuple[str, Optional[Path]]:
    """Read UTF-8 text from a file path or return raw inline text alongside its resolved path (if any)."""
    if isinstance(path_or_str, os.PathLike):
        p = Path(path_or_str)
        return p.read_text(encoding="utf-8"), p
    if isinstance(path_or_str, str):
        if "\n" not in path_or_str and "\r" not in path_or_str:
            p = Path(path_or_str)
            try:
                is_file = p.is_file()
            except OSError:
                is_file = False
            if is_file:
                return p.read_text(encoding="utf-8"), p
            try:
                is_dir = p.is_dir()
            except OSError:
                is_dir = False
            if is_dir:
                return p.read_text(encoding="utf-8"), p
            if _looks_like_file_path(path_or_str):
                raise FileNotFoundError(f"File not found: {path_or_str}")
        return path_or_str, None
    raise TypeError(
        f"{param_name} must be a str or os.PathLike, got {type(path_or_str).__name__}"
    )


def _read_path_or_text(path_or_str: PathOrStr, *, param_name: str) -> str:
    """Read UTF-8 text if `path_or_str` is a PathLike or file path, else return raw text."""
    text, _ = _read_path_or_text_with_origin(path_or_str, param_name=param_name)
    return text


def _resolve_registry(packs: PacksArg) -> Optional[PackRegistry]:
    """Resolve an optional `packs` argument into a `PackRegistry` (or `None` for cached bundled packs)."""
    if packs is None:
        return None
    if isinstance(packs, PackRegistry):
        return packs
    if isinstance(packs, (Pack, str, os.PathLike)):
        registry = PackRegistry.bundled()
        registry.mount(packs if isinstance(packs, Pack) else load_pack(packs))
        registry.check_alias_uniqueness()
        return registry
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
    registry.check_alias_uniqueness()
    return registry


def load_pack(path: PathOrStr) -> Pack:
    """Load an `xsec-pack/0` TOML or JSON file, automatically resolving sibling CSV tables."""
    return Pack.from_file(Path(path))


def lock(
    manifest_path_or_str: PathOrStr,
    *,
    packs: PacksArg = None,
    strict: bool = False,
    check: bool = True,
) -> Tuple[Catalog, LintReport]:
    """Compile an `xsec-analysis/0` manifest (file path or TOML string) into `(Catalog, LintReport)`.

    Args:
        manifest_path_or_str: Path to an `xsec.toml` manifest, or raw TOML string. When a file
            path is provided, any `overlays = [...]` declared in the manifest are resolved
            relative to the manifest's parent directory and mounted before locking.
        packs: Optional `PackRegistry` to use directly, or one or more `Pack` objects / pack file
            paths to mount on top of the bundled reference packs.
        strict: If `True`, promote all `warn` lint diagnostics to `deny`.
        check: If `True` (default), raise :class:`LintDeniedError` whenever
            ``report.denied_count > 0``. Pass ``check=False`` to opt out and inspect
            ``(catalog, report)`` directly.

    Returns:
        A `(Catalog, LintReport)` tuple.
    """
    manifest_toml, manifest_path = _read_path_or_text_with_origin(
        manifest_path_or_str, param_name="manifest_path_or_str"
    )
    manifest_dir: Optional[Path] = (
        manifest_path.parent if manifest_path is not None else None
    )
    registry = _resolve_registry(packs)

    cat, report = _lock_manifest(
        manifest_toml,
        registry=registry,
        strict=strict,
        manifest_dir=manifest_dir,
    )
    if check and report.denied_count > 0:
        denied_diags = [d for d in report.diagnostics if d.level == "deny"]
        details = "; ".join(
            f"{d.code} ({d.rule})"
            + (f" [{d.sample}]" if d.sample else "")
            + f": {d.message}"
            for d in denied_diags[:3]
        )
        suffix = f" ({details})" if details else ""
        raise LintDeniedError(
            f"lint check failed with {report.denied_count} denied diagnostic(s){suffix}",
            report=report,
        )
    return cat, report


def explain_process(
    process: str,
    *,
    sqrt_s: float,
    packs: PacksArg = None,
    **params: float,
) -> Provenance:
    """Build a self-verifying :class:`Provenance` explanation for a process cross-section lookup."""
    registry = _resolve_registry(packs)
    return _rust_explain_process(process, sqrt_s=sqrt_s, registry=registry, **params)


def explain_br(
    br_id: str,
    *,
    packs: PacksArg = None,
    **params: float,
) -> Provenance:
    """Build a self-verifying :class:`Provenance` explanation for a branching-ratio lookup."""
    registry = _resolve_registry(packs)
    return _rust_explain_br(br_id, registry=registry, **params)


def about(*, packs: PacksArg = None) -> Dict[str, Any]:
    """Return tool version, commit SHA, Cargo features, mounted pack metadata, and citation info."""
    registry = _resolve_registry(packs)
    return _rust_about(registry=registry)


def diff(
    old: Union[Catalog, PathOrStr],
    new: Union[Catalog, PathOrStr],
    *,
    format: str = "text",
) -> str:
    """Diff two `xsec-lock/0` catalogs or lockfile paths (`text`, `markdown`, or `json`)."""
    old_cat = old if isinstance(old, Catalog) else Catalog.from_lock(Path(old))
    new_cat = new if isinstance(new, Catalog) else Catalog.from_lock(Path(new))
    return _rust_diff(old_cat, new_cat, format=format)


def _check_table_with_status(
    table_path_or_str: PathOrStr,
    *,
    format: str = "auto",
    against: Optional[Union[Catalog, PathOrStr]] = None,
    rel_tol: float = 1e-4,
    as_json: bool = False,
) -> Tuple[str, bool]:
    """Validate or audit a CSV/JSON cross-section table and return `(rendered_output, has_failure)`."""
    table_text = _read_path_or_text(table_path_or_str, param_name="table_path_or_str")
    against_cat: Optional[Catalog]
    if against is None:
        against_cat = None
    elif isinstance(against, Catalog):
        against_cat = against
    else:
        against_cat = Catalog.from_lock(Path(against))
    return _rust_check_table_with_status(
        table_text,
        format=format,
        against=against_cat,
        rel_tol=rel_tol,
        as_json=as_json,
    )


def check_table(
    table_path_or_str: PathOrStr,
    *,
    format: str = "auto",
    against: Optional[Union[Catalog, PathOrStr]] = None,
    rel_tol: float = 1e-4,
    as_json: bool = False,
) -> str:
    """Validate an existing CSV/JSON cross-section table (and optionally audit against a lock)."""
    rendered, _ = _check_table_with_status(
        table_path_or_str,
        format=format,
        against=against,
        rel_tol=rel_tol,
        as_json=as_json,
    )
    return rendered


__all__ = [
    "AsymRel",
    "Catalog",
    "LintDeniedError",
    "LintDiagnostic",
    "LintReport",
    "LockedSample",
    "LookupResult",
    "Pack",
    "PackRegistry",
    "Provenance",
    "SuppressedLint",
    "TheoryUnc",
    "UncComponent",
    "__version__",
    "about",
    "check_table",
    "diff",
    "explain_br",
    "explain_process",
    "load_pack",
    "lock",
    "lookup",
]
