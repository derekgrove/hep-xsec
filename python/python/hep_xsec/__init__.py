"""Offline-first, typed particle physics cross-section lookup and validation library."""

from __future__ import annotations

import json
import os
import warnings
from pathlib import Path
from typing import (
    Any,
    Dict,
    Iterable,
    List,
    Literal,
    Mapping,
    Optional,
    Sequence,
    Tuple,
    Union,
    overload,
)

from ._hep_xsec import (
    AsymRel,
    Catalog,
    CorrelatedYieldShift,
    CrossSection,
    ExportError,
    InvalidLedgerError,
    InvalidLockError,
    InvalidReweightPlanError,
    InvalidUncertaintyError,
    InvalidValueError,
    LedgerLockMismatchError,
    LedgerSample,
    LintDeniedError,
    LintDiagnostic,
    LintReport,
    LockedSample,
    LookupResult,
    NormLedger,
    OutOfBoundsError,
    OutOfSupportError,
    Pack,
    PackRegistry,
    Provenance,
    ReweightBlockedError,
    ReweightEntry,
    ReweightPlan,
    SuppressedLint,
    TableAuditError,
    TheoryUnc,
    UncComponent,
    UnknownBranchingRatioError,
    UnknownProcessError,
    XsecError,
    XsecLintWarning,
    YieldShift,
    __version__,
    about as _rust_about,
    build_ledger_manifest as _build_ledger_manifest,
    check_table_with_status as _check_table_with_status,
    compute_input_digest,
    diff as _rust_diff,
    explain_br as _rust_explain_br,
    explain_process as _rust_explain_process,
    export_fig_process as _export_fig_process,
    lock_manifest as _lock_manifest,
    lookup,
    plan_reweight_ledgers as _plan_reweight_ledgers,
    plan_reweight_locks as _plan_reweight_locks,
    sum_lookup_results as _sum_lookup_results,
)

PathOrStr = Union[str, os.PathLike[str]]
PacksArg = Union[PackRegistry, Pack, PathOrStr, Iterable[Union[Pack, PathOrStr]], None]
SumTermSpec = Union[
    LookupResult,
    str,
    Tuple[str, float],
    Tuple[str, float, Mapping[str, float]],
    Mapping[str, Any],
]

_PATH_EXTENSIONS = (".toml", ".json", ".csv", ".tsv", ".txt")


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


def _read_path_or_text(
    path_or_str: PathOrStr, *, param_name: str
) -> Tuple[str, Optional[Path]]:
    """Read UTF-8 text from a file path or return raw inline text alongside its resolved path (if any)."""
    if isinstance(path_or_str, os.PathLike):
        p = Path(path_or_str)
        return p.read_text(encoding="utf-8"), p
    if not isinstance(path_or_str, str):
        raise TypeError(
            f"{param_name} must be a str or os.PathLike, got {type(path_or_str).__name__}"
        )
    if "\n" not in path_or_str and "\r" not in path_or_str:
        p = Path(path_or_str)
        try:
            exists = p.is_file() or p.is_dir()
        except OSError:
            exists = False
        if exists:
            return p.read_text(encoding="utf-8"), p
        if _looks_like_file_path(path_or_str):
            raise FileNotFoundError(f"File not found: {path_or_str}")
    return path_or_str, None


def _peek_json_file(path: PathOrStr) -> Tuple[Optional[str], str]:
    """Read a JSON file and return `(schema_str_or_none, raw_text)`."""
    text = Path(path).read_text(encoding="utf-8")
    try:
        parsed = json.loads(text)
    except ValueError:
        return None, text
    schema = parsed.get("schema") if isinstance(parsed, dict) else None
    return schema if isinstance(schema, str) else None, text


def _catalog(lock_or_path: Union[Catalog, PathOrStr]) -> Catalog:
    """Return a `Catalog` unchanged, or load one from a lockfile path."""
    if isinstance(lock_or_path, Catalog):
        return lock_or_path
    return Catalog.from_lock(Path(lock_or_path))


def _catalog_or_ledger(
    source: Union[Catalog, NormLedger, PathOrStr], *, param_name: str
) -> Union[Catalog, NormLedger]:
    """Return a `Catalog` or `NormLedger` unchanged, or load one from a path based on its schema."""
    if isinstance(source, (Catalog, NormLedger)):
        return source
    if not isinstance(source, (str, os.PathLike)):
        raise TypeError(
            f"{param_name} must be Catalog, NormLedger, or path, got {type(source).__name__}"
        )
    schema, text = _peek_json_file(source)
    if schema == "xsec-ledger/0":
        return NormLedger.from_json(text)
    if schema == "xsec-lock/0":
        return Catalog.from_lock_json(text)
    raise InvalidValueError(
        f"unsupported schema {schema!r} in '{source}' (expected 'xsec-lock/0' or 'xsec-ledger/0')"
    )


def _as_list(items: Optional[Iterable[str]]) -> Optional[List[str]]:
    return None if items is None else list(items)


def _resolve_registry(packs: PacksArg) -> Optional[PackRegistry]:
    """Resolve an optional `packs` argument into a `PackRegistry` (or `None` for cached bundled packs)."""
    if packs is None or isinstance(packs, PackRegistry):
        return packs
    items = [packs] if isinstance(packs, (Pack, str, os.PathLike)) else packs
    registry = PackRegistry.bundled()
    for item in items:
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


def _review_lints(report: LintReport, *, check: bool, warn_lints: bool) -> None:
    """Raise :class:`LintDeniedError` for ``deny`` diagnostics, and warn about ``warn`` diagnostics.

    The warnings point at the caller of the public function that calls this one.
    """

    def describe(diag: LintDiagnostic) -> str:
        sample_tag = f" [{diag.sample}]" if diag.sample else ""
        return f"{diag.code} ({diag.rule}){sample_tag}: {diag.message}"

    if check and report.denied_count > 0:
        denied = [describe(diag) for diag in report.diagnostics if diag.level == "deny"]
        raise LintDeniedError(
            f"lint check failed with {report.denied_count} denied diagnostic(s)"
            f" ({'; '.join(denied[:3])})",
            report=report,
        )
    if warn_lints:
        for diag in report.diagnostics:
            if diag.level == "warn":
                warnings.warn(describe(diag), XsecLintWarning, stacklevel=3)


def load_pack(path: PathOrStr) -> Pack:
    """Load an `xsec-pack/0` TOML or JSON file, automatically resolving sibling CSV tables."""
    return Pack.from_file(Path(path))


def lock(
    manifest_path_or_str: PathOrStr,
    *,
    packs: PacksArg = None,
    strict: bool = False,
    check: bool = True,
    manifest_dir: Optional[PathOrStr] = None,
    warn_lints: bool = True,
) -> Tuple[Catalog, LintReport]:
    """Compile an `xsec-analysis/0` manifest (file path or TOML string) into `(Catalog, LintReport)`.

    Args:
        manifest_path_or_str: Path to an `xsec.toml` manifest, or raw TOML string. When a file
            path is provided, any `overlays = [...]` declared in the manifest are resolved
            relative to the manifest's parent directory (or `manifest_dir` if specified) and
            mounted before locking. Inline TOML manifests declaring `overlays = [...]` require
            an explicit `manifest_dir`.
        packs: Optional `PackRegistry` to use directly, or one or more `Pack` objects / pack file
            paths to mount on top of the bundled reference packs.
        strict: If `True`, promote all `warn` lint diagnostics to `deny`.
        check: If `True` (default), raise :class:`LintDeniedError` whenever
            ``report.denied_count > 0``. Pass ``check=False`` to opt out and inspect
            ``(catalog, report)`` directly.
        manifest_dir: Optional base directory used to resolve `overlays = [...]` declared in an
            inline TOML manifest (or to override the parent directory of a file manifest).
        warn_lints: If `True` (default), emit :class:`XsecLintWarning` for each ``warn``-level
            lint diagnostic.

    Returns:
        A `(Catalog, LintReport)` tuple.
    """
    manifest_toml, manifest_path = _read_path_or_text(
        manifest_path_or_str, param_name="manifest_path_or_str"
    )
    overlay_dir: Optional[Path] = None
    if manifest_dir is not None:
        overlay_dir = Path(manifest_dir)
    elif manifest_path is not None:
        overlay_dir = manifest_path.parent

    catalog, report = _lock_manifest(
        manifest_toml,
        registry=_resolve_registry(packs),
        strict=strict,
        manifest_dir=overlay_dir,
    )
    _review_lints(report, check=check, warn_lints=warn_lints)
    return catalog, report


def build_ledger(
    manifest: PathOrStr,
    lock: Union[Catalog, PathOrStr],
    *,
    packs: PacksArg = None,
    strict: bool = False,
    check: bool = True,
    warn_lints: bool = True,
) -> Tuple[NormLedger, LintReport]:
    """Compile an `xsec-ledger/0` manifest against a verified lockfile into `(NormLedger, LintReport)`.

    Args:
        manifest: Path to a TOML or JSON `xsec-ledger/0` manifest, or inline TOML/JSON text.
        lock: Target :class:`Catalog` or path to an `xsec-lock/0` JSON lockfile.
        packs: Optional `PackRegistry`, `Pack`, or pack path(s) mounted on top of bundled packs.
        strict: If `True`, promote all `warn` lint diagnostics to `deny`.
        check: If `True` (default), raise :class:`LintDeniedError` when ``report.denied_count > 0``.
        warn_lints: If `True` (default), emit :class:`XsecLintWarning` for each ``warn``-level
            lint diagnostic.

    Returns:
        A `(NormLedger, LintReport)` tuple.
    """
    manifest_text, manifest_path = _read_path_or_text(manifest, param_name="manifest")
    is_json = None if manifest_path is None else manifest_path.suffix.lower() == ".json"
    compiled, report = _build_ledger_manifest(
        manifest_text,
        _catalog(lock),
        is_json=is_json,
        registry=_resolve_registry(packs),
        strict=strict,
    )
    _review_lints(report, check=check, warn_lints=warn_lints)
    return compiled, report


def ledger(
    manifest: PathOrStr,
    lock: Union[Catalog, PathOrStr],
    *,
    packs: PacksArg = None,
    strict: bool = False,
    check: bool = True,
    warn_lints: bool = True,
) -> Tuple[NormLedger, LintReport]:
    """Alias for :func:`build_ledger`."""
    return build_ledger(
        manifest,
        lock,
        packs=packs,
        strict=strict,
        check=check,
        warn_lints=warn_lints,
    )


def reweight(
    old: Union[Catalog, NormLedger, PathOrStr],
    new: Union[Catalog, NormLedger, PathOrStr],
    *,
    packs: PacksArg = None,
    registry: Optional[PackRegistry] = None,
    old_registry: Optional[PackRegistry] = None,
    new_registry: Optional[PackRegistry] = None,
    allow_anchor_change: Optional[Iterable[str]] = None,
    trust_sample_names: bool = False,
    allow_sumw_change: bool = False,
    match_by: str = "name",
) -> ReweightPlan:
    """Plan safe reweighting between two pinned `Catalog` lockfiles or two `NormLedger` snapshots."""
    if registry is not None and packs is not None:
        raise InvalidValueError("cannot specify both 'packs' and 'registry' in reweight()")
    shared_registry = registry if registry is not None else _resolve_registry(packs)
    anchors = _as_list(allow_anchor_change)
    old_obj = _catalog_or_ledger(old, param_name="old")
    new_obj = _catalog_or_ledger(new, param_name="new")

    if isinstance(old_obj, Catalog) and isinstance(new_obj, Catalog):
        return _plan_reweight_locks(
            old_obj,
            new_obj,
            registry=shared_registry,
            old_registry=old_registry,
            new_registry=new_registry,
            allow_anchor_change=anchors,
            trust_sample_names=trust_sample_names,
            allow_sumw_change=allow_sumw_change,
            match_by=match_by,
        )
    if isinstance(old_obj, NormLedger) and isinstance(new_obj, NormLedger):
        return _plan_reweight_ledgers(
            old_obj,
            new_obj,
            allow_anchor_change=anchors,
            trust_sample_names=trust_sample_names,
            allow_sumw_change=allow_sumw_change,
            match_by=match_by,
        )
    if old_obj is old and new_obj is new:
        raise InvalidValueError(
            "cannot reweight across mismatched types (pass two Catalogs or two NormLedgers)"
        )
    raise InvalidValueError(
        "cannot reweight across mismatched schemas (both inputs must be 'xsec-lock/0' or both 'xsec-ledger/0')"
    )


def plan_reweight(
    old: Union[Catalog, NormLedger, PathOrStr],
    new: Union[Catalog, NormLedger, PathOrStr],
    *,
    packs: PacksArg = None,
    registry: Optional[PackRegistry] = None,
    old_registry: Optional[PackRegistry] = None,
    new_registry: Optional[PackRegistry] = None,
    allow_anchor_change: Optional[Iterable[str]] = None,
    trust_sample_names: bool = False,
    allow_sumw_change: bool = False,
    match_by: str = "name",
) -> ReweightPlan:
    """Alias for :func:`reweight`."""
    return reweight(
        old,
        new,
        packs=packs,
        registry=registry,
        old_registry=old_registry,
        new_registry=new_registry,
        allow_anchor_change=allow_anchor_change,
        trust_sample_names=trust_sample_names,
        allow_sumw_change=allow_sumw_change,
        match_by=match_by,
    )


def plan_ledger_reweight(
    old: Union[NormLedger, PathOrStr],
    new: Union[NormLedger, PathOrStr],
    *,
    allow_anchor_change: Optional[Iterable[str]] = None,
    trust_sample_names: bool = False,
    allow_sumw_change: bool = False,
    match_by: str = "name",
) -> ReweightPlan:
    """Plan safe event-weight reweighting between two pinned `NormLedger` snapshots."""
    old_led = old if isinstance(old, NormLedger) else NormLedger.from_file(Path(old))
    new_led = new if isinstance(new, NormLedger) else NormLedger.from_file(Path(new))
    return _plan_reweight_ledgers(
        old_led,
        new_led,
        allow_anchor_change=_as_list(allow_anchor_change),
        trust_sample_names=trust_sample_names,
        allow_sumw_change=allow_sumw_change,
        match_by=match_by,
    )


def export_correctionlib(
    target: Union[Catalog, NormLedger, ReweightPlan, PathOrStr],
    *,
    packs: PacksArg = None,
    allow_partial: bool = False,
) -> str:
    """Export a `Catalog`, `NormLedger`, `ReweightPlan`, or JSON file path to `correctionlib` v2 JSON."""
    registry = _resolve_registry(packs)
    if isinstance(target, (str, os.PathLike)):
        schema, text = _peek_json_file(target)
        if schema == "xsec-ledger/0":
            target = NormLedger.from_json(text)
        elif schema == "xsec-reweight/0":
            target = ReweightPlan.from_json(text)
        else:
            target = Catalog.from_lock_json(text)
    if isinstance(target, Catalog):
        return target.export_correctionlib(registry=registry)
    if isinstance(target, NormLedger):
        return target.export_correctionlib()
    if isinstance(target, ReweightPlan):
        return target.export_correctionlib(allow_partial=allow_partial)
    raise TypeError(
        f"target must be Catalog, NormLedger, ReweightPlan, or path, got {type(target).__name__}"
    )


def export_combine(
    target: Union[Catalog, NormLedger, PathOrStr],
    *,
    packs: PacksArg = None,
    datacard: bool = False,
    bin_name: str = "ch1",
    signal_processes: Optional[Sequence[str]] = None,
    process_map: Optional[Mapping[str, str]] = None,
    era_bins: bool = False,
    nuisance_only: bool = False,
    nuisance_preset: str = "default",
    nuisance_rename: Optional[Mapping[str, str]] = None,
) -> str:
    """Export a `Catalog`, `NormLedger`, or JSON file path to Combine / `pyhf` JSON or datacard text."""
    registry = _resolve_registry(packs)
    options: Dict[str, Any] = {
        "datacard": datacard,
        "bin_name": bin_name,
        "signal_processes": _as_list(signal_processes),
        "process_map": None if process_map is None else dict(process_map),
        "era_bins": era_bins,
        "nuisance_only": nuisance_only,
        "nuisance_preset": nuisance_preset,
        "nuisance_rename": None if nuisance_rename is None else dict(nuisance_rename),
    }
    if isinstance(target, (str, os.PathLike)):
        schema, text = _peek_json_file(target)
        if schema == "xsec-ledger/0":
            target = NormLedger.from_json(text)
        else:
            target = Catalog.from_lock_json(text)
    if isinstance(target, Catalog):
        return target.export_combine(registry=registry, **options)
    if isinstance(target, NormLedger):
        return target.export_combine(**options)
    raise TypeError(
        f"target must be Catalog, NormLedger, or path, got {type(target).__name__}"
    )


def export_combine_datacard(
    target: Union[Catalog, NormLedger, PathOrStr],
    *,
    packs: PacksArg = None,
    bin_name: str = "ch1",
    signal_processes: Optional[Sequence[str]] = None,
    process_map: Optional[Mapping[str, str]] = None,
    era_bins: bool = False,
    nuisance_only: bool = False,
    nuisance_preset: str = "default",
    nuisance_rename: Optional[Mapping[str, str]] = None,
) -> str:
    """Export a `Catalog`, `NormLedger`, or JSON file path to a CMS Combine datacard.

    Requires non-empty ``signal_processes`` unless ``nuisance_only=True`` (raises
    :class:`ExportError` otherwise).
    """
    return export_combine(
        target,
        packs=packs,
        datacard=True,
        bin_name=bin_name,
        signal_processes=signal_processes,
        process_map=process_map,
        era_bins=era_bins,
        nuisance_only=nuisance_only,
        nuisance_preset=nuisance_preset,
        nuisance_rename=nuisance_rename,
    )


def export_fig(
    target_or_process: Union[Catalog, PathOrStr],
    *,
    sqrt_s: Optional[float] = None,
    packs: PacksArg = None,
    unit: str = "pb",
    experiment: str = "none",
    status: str = "Theory",
    log_x: bool = False,
    log_y: bool = True,
    split_components: bool = True,
    scan_axis: Optional[str] = None,
    title: Optional[str] = None,
    lumi_label: Optional[str] = None,
    x_range: Optional[Tuple[float, float]] = None,
    y_range: Optional[Tuple[float, float]] = None,
    ratio_pad: bool = False,
    **params: float,
) -> str:
    """Export a `hep-fig` `curve1d` JSON spec from a `Catalog`, lockfile path, or parameterized process."""
    options: Dict[str, Any] = {
        "registry": _resolve_registry(packs),
        "unit": unit,
        "experiment": experiment,
        "status": status,
        "log_x": log_x,
        "log_y": log_y,
        "split_components": split_components,
        "title": title,
        "lumi_label": lumi_label,
        "x_range": x_range,
        "y_range": y_range,
        "ratio_pad": ratio_pad,
    }
    is_lock = isinstance(target_or_process, (Catalog, os.PathLike))
    if isinstance(target_or_process, str):
        try:
            is_lock = Path(target_or_process).is_file()
        except (OSError, ValueError):
            pass
        is_lock = is_lock or _looks_like_file_path(target_or_process)
    if is_lock:
        if sqrt_s is not None or params or scan_axis is not None:
            raise InvalidValueError(
                "sqrt_s, scan_axis, and fixed params are only valid when exporting a process curve"
            )
        return _catalog(target_or_process).export_fig(**options)
    if not isinstance(target_or_process, str):
        raise TypeError(
            f"target_or_process must be Catalog, process str, or path, got {type(target_or_process).__name__}"
        )
    if sqrt_s is None:
        raise InvalidValueError(
            "missing required sqrt_s=<TeV> when exporting a process curve via export_fig()"
        )
    fixed_params: Dict[str, Any] = params
    return _export_fig_process(
        target_or_process, sqrt_s=sqrt_s, scan_axis=scan_axis, **options, **fixed_params
    )


def _sum_term(
    term: Union[str, Tuple[Any, ...], Mapping[str, Any]], default_sqrt_s: Optional[float]
) -> Tuple[str, Optional[float], Mapping[str, float]]:
    """Read one term of :func:`sum_processes` as `(process, sqrt_s, params)`."""

    def mapping_or_empty(params: Any, what: str) -> Mapping[str, float]:
        if params is not None and not isinstance(params, Mapping):
            raise TypeError(
                f"{what} must be a mapping or None, got {type(params).__name__}"
            )
        return params or {}

    if isinstance(term, str):
        return term, default_sqrt_s, {}
    if isinstance(term, tuple):
        if len(term) not in (2, 3):
            raise InvalidValueError(
                "tuple terms in sum_processes() must be (process, sqrt_s) or (process, sqrt_s, params)"
            )
        params = mapping_or_empty(
            term[2] if len(term) == 3 else None, "params in sum_processes() tuple term"
        )
        return term[0], float(term[1]), params
    if isinstance(term, Mapping):
        process = term.get("process")
        if not isinstance(process, str):
            raise InvalidValueError(
                "mapping terms in sum_processes() must contain string key 'process'"
            )
        energy = term.get("sqrt_s", default_sqrt_s)
        params = mapping_or_empty(
            term.get("params"), "mapping term 'params' in sum_processes()"
        )
        return process, None if energy is None else float(energy), params
    raise TypeError(f"unsupported term type in sum_processes(): {type(term).__name__}")


def sum_processes(
    terms: Iterable[SumTermSpec],
    *,
    sqrt_s: Optional[float] = None,
    packs: PacksArg = None,
    declared_cross_pack_tags: Optional[Iterable[str]] = None,
    title: Optional[str] = None,
    **params: float,
) -> Tuple[CrossSection, TheoryUnc, Provenance]:
    """Sum processes with correlation-tag uncertainty propagation and verified `Derivation::Sum` provenance.

    Each entry in ``terms`` may be a :class:`LookupResult`, a process query string (using the
    shared ``sqrt_s`` and ``**params``), a ``(process, sqrt_s[, params_dict])`` tuple, or a
    mapping ``{"process": ..., "sqrt_s": ..., "params": {...}}``.

    Returns:
        A ``(CrossSection, TheoryUnc, Provenance)`` tuple.
    """
    registry = _resolve_registry(packs)
    look_up = lookup if registry is None else registry.lookup
    resolved: List[LookupResult] = []
    for term in terms:
        if isinstance(term, LookupResult):
            resolved.append(term)
            continue
        process, energy, term_params = _sum_term(term, sqrt_s)
        if energy is None:
            raise InvalidValueError(
                f"missing required sqrt_s=<TeV> to look up process '{process}' in sum_processes()"
            )
        resolved.append(look_up(process, sqrt_s=energy, **{**params, **term_params}))
    return _sum_lookup_results(
        resolved,
        declared_cross_pack_tags=_as_list(declared_cross_pack_tags),
        title=title,
    )


def table(
    lock_or_path: Union[Catalog, PathOrStr],
    *,
    format: str = "latex",
    group_by: str = "none",
    units: str = "auto",
    siunitx: bool = False,
    longtable: bool = False,
    caption: Optional[str] = None,
    provenance_appendix: bool = False,
    rounding: str = "sigfig",
    packs: PacksArg = None,
) -> str:
    """Render an Analysis Note LaTeX or Markdown table from a `Catalog` or lockfile path."""
    return _catalog(lock_or_path).table(
        format=format,
        group_by=group_by,
        units=units,
        siunitx=siunitx,
        longtable=longtable,
        caption=caption,
        provenance_appendix=provenance_appendix,
        rounding=rounding,
        registry=_resolve_registry(packs),
    )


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


@overload
def diff(
    old: Union[Catalog, PathOrStr],
    new: Union[Catalog, PathOrStr],
    *,
    format: str = "text",
    return_changed: Literal[False] = False,
    match_by: str = "name",
    old_packs: PacksArg = None,
    new_packs: PacksArg = None,
    old_registry: Optional[PackRegistry] = None,
    new_registry: Optional[PackRegistry] = None,
) -> str: ...


@overload
def diff(
    old: Union[Catalog, PathOrStr],
    new: Union[Catalog, PathOrStr],
    *,
    format: str = "text",
    return_changed: Literal[True],
    match_by: str = "name",
    old_packs: PacksArg = None,
    new_packs: PacksArg = None,
    old_registry: Optional[PackRegistry] = None,
    new_registry: Optional[PackRegistry] = None,
) -> Tuple[str, bool]: ...


def diff(
    old: Union[Catalog, PathOrStr],
    new: Union[Catalog, PathOrStr],
    *,
    format: str = "text",
    return_changed: bool = False,
    match_by: str = "name",
    old_packs: PacksArg = None,
    new_packs: PacksArg = None,
    old_registry: Optional[PackRegistry] = None,
    new_registry: Optional[PackRegistry] = None,
) -> Union[str, Tuple[str, bool]]:
    """Diff two `xsec-lock/0` catalogs or lockfile paths (`text`, `markdown`, or `json`).

    When ``return_changed=True``, returns ``(rendered_diff, changed)`` where ``changed`` is
    ``True`` whenever the two lockfiles differ. Pass ``match_by="dataset"`` to pair renamed
    samples by ``(dataset, campaign)`` identity, and ``old_packs``/``new_packs`` (or
    ``old_registry``/``new_registry``) to verify each lockfile's pinned pack digests.
    """
    if old_packs is not None and old_registry is not None:
        raise InvalidValueError("cannot specify both 'old_packs' and 'old_registry' in diff()")
    if new_packs is not None and new_registry is not None:
        raise InvalidValueError("cannot specify both 'new_packs' and 'new_registry' in diff()")
    if old_registry is None:
        old_registry = _resolve_registry(old_packs)
    if new_registry is None:
        new_registry = _resolve_registry(new_packs)
    rendered, changed = _rust_diff(
        _catalog(old),
        _catalog(new),
        format=format,
        return_changed=True,
        match_by=match_by,
        old_registry=old_registry,
        new_registry=new_registry,
    )
    return (rendered, changed) if return_changed else rendered


def check_table(
    table_path_or_str: PathOrStr,
    *,
    format: str = "auto",
    against: Optional[Union[Catalog, PathOrStr]] = None,
    rel_tol: float = 1e-4,
    unc_rel_tol: float = 0.01,
    as_json: bool = False,
    packs: PacksArg = None,
    raise_on_failure: bool = True,
) -> str:
    """Validate an existing CSV/JSON cross-section table (and optionally audit against a lock).

    When ``raise_on_failure=True`` (default), raises :class:`TableAuditError` (carrying the
    rendered report on ``err.report``) if error-level findings or audit mismatches are found.
    Pass ``raise_on_failure=False`` to return the rendered report string unconditionally.
    """
    table_text, _ = _read_path_or_text(table_path_or_str, param_name="table_path_or_str")
    rendered, failed = _check_table_with_status(
        table_text,
        format=format,
        against=None if against is None else _catalog(against),
        rel_tol=rel_tol,
        unc_rel_tol=unc_rel_tol,
        as_json=as_json,
        registry=_resolve_registry(packs),
    )
    if raise_on_failure and failed:
        raise TableAuditError(rendered, report=rendered)
    return rendered


def audit_table(
    table_path_or_str: PathOrStr,
    against: Union[Catalog, PathOrStr],
    *,
    format: str = "auto",
    rel_tol: float = 1e-4,
    unc_rel_tol: float = 0.01,
    as_json: bool = False,
    packs: PacksArg = None,
    raise_on_failure: bool = True,
) -> str:
    """Audit a CSV/JSON cross-section table against a verified `xsec-lock/0` catalog."""
    return check_table(
        table_path_or_str,
        format=format,
        against=against,
        rel_tol=rel_tol,
        unc_rel_tol=unc_rel_tol,
        as_json=as_json,
        packs=packs,
        raise_on_failure=raise_on_failure,
    )


__all__ = [
    "AsymRel",
    "Catalog",
    "CorrelatedYieldShift",
    "CrossSection",
    "ExportError",
    "InvalidLedgerError",
    "InvalidLockError",
    "InvalidReweightPlanError",
    "InvalidUncertaintyError",
    "InvalidValueError",
    "LedgerLockMismatchError",
    "LedgerSample",
    "LintDeniedError",
    "LintDiagnostic",
    "LintReport",
    "LockedSample",
    "LookupResult",
    "NormLedger",
    "OutOfBoundsError",
    "OutOfSupportError",
    "Pack",
    "PackRegistry",
    "Provenance",
    "ReweightBlockedError",
    "ReweightEntry",
    "ReweightPlan",
    "SuppressedLint",
    "TableAuditError",
    "TheoryUnc",
    "UncComponent",
    "UnknownBranchingRatioError",
    "UnknownProcessError",
    "XsecError",
    "XsecLintWarning",
    "YieldShift",
    "__version__",
    "about",
    "audit_table",
    "build_ledger",
    "check_table",
    "compute_input_digest",
    "diff",
    "explain_br",
    "explain_process",
    "export_combine",
    "export_combine_datacard",
    "export_correctionlib",
    "export_fig",
    "ledger",
    "load_pack",
    "lock",
    "lookup",
    "plan_ledger_reweight",
    "plan_reweight",
    "reweight",
    "sum_processes",
    "table",
]
