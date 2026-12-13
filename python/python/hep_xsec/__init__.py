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
    check_table_with_status as _rust_check_table_with_status,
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


def _peek_json_file(path: Path) -> Tuple[Optional[str], str]:
    """Read a JSON file and return `(schema_str_or_none, raw_text)`."""
    text = path.read_text(encoding="utf-8")
    try:
        parsed = json.loads(text)
    except ValueError:
        return None, text
    if isinstance(parsed, dict) and isinstance(parsed.get("schema"), str):
        return parsed["schema"], text
    return None, text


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


def _raise_if_denied(report: LintReport) -> None:
    """Raise :class:`LintDeniedError` when ``report.denied_count > 0``."""
    if report.denied_count <= 0:
        return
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


def _emit_lint_warnings(report: LintReport, *, stacklevel: int = 3) -> None:
    """Emit :class:`XsecLintWarning` for each ``warn``-level diagnostic in ``report``."""
    for diag in report.diagnostics:
        if diag.level == "warn":
            sample_tag = f" [{diag.sample}]" if diag.sample else ""
            warnings.warn(
                f"{diag.code} ({diag.rule}){sample_tag}: {diag.message}",
                XsecLintWarning,
                stacklevel=stacklevel,
            )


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
    manifest_toml, manifest_path = _read_path_or_text_with_origin(
        manifest_path_or_str, param_name="manifest_path_or_str"
    )
    resolved_manifest_dir: Optional[Path]
    if manifest_dir is not None:
        resolved_manifest_dir = Path(manifest_dir)
    elif manifest_path is not None:
        resolved_manifest_dir = manifest_path.parent
    else:
        resolved_manifest_dir = None
    registry = _resolve_registry(packs)

    cat, report = _lock_manifest(
        manifest_toml,
        registry=registry,
        strict=strict,
        manifest_dir=resolved_manifest_dir,
    )
    if check:
        _raise_if_denied(report)
    if warn_lints:
        _emit_lint_warnings(report)
    return cat, report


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
    manifest_text, manifest_path = _read_path_or_text_with_origin(
        manifest, param_name="manifest"
    )
    is_json: Optional[bool] = (
        manifest_path.suffix.lower() == ".json" if manifest_path is not None else None
    )
    lock_cat = lock if isinstance(lock, Catalog) else Catalog.from_lock(Path(lock))
    registry = _resolve_registry(packs)

    compiled, report = _build_ledger_manifest(
        manifest_text,
        lock_cat,
        is_json=is_json,
        registry=registry,
        strict=strict,
    )
    if check:
        _raise_if_denied(report)
    if warn_lints:
        _emit_lint_warnings(report)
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
    anchor_list = (
        list(allow_anchor_change) if allow_anchor_change is not None else None
    )

    if isinstance(old, Catalog) and isinstance(new, Catalog):
        return _plan_reweight_locks(
            old,
            new,
            registry=shared_registry,
            old_registry=old_registry,
            new_registry=new_registry,
            allow_anchor_change=anchor_list,
            trust_sample_names=trust_sample_names,
            allow_sumw_change=allow_sumw_change,
            match_by=match_by,
        )
    if isinstance(old, NormLedger) and isinstance(new, NormLedger):
        return _plan_reweight_ledgers(
            old,
            new,
            allow_anchor_change=anchor_list,
            trust_sample_names=trust_sample_names,
            allow_sumw_change=allow_sumw_change,
            match_by=match_by,
        )
    if isinstance(old, (Catalog, NormLedger)) and isinstance(
        new, (Catalog, NormLedger)
    ):
        raise InvalidValueError(
            "cannot reweight across mismatched types (pass two Catalogs or two NormLedgers)"
        )

    old_obj: Union[Catalog, NormLedger]
    new_obj: Union[Catalog, NormLedger]

    if isinstance(old, (Catalog, NormLedger)):
        old_obj = old
    elif isinstance(old, (str, os.PathLike)):
        schema, text = _peek_json_file(Path(old))
        if schema == "xsec-ledger/0":
            old_obj = NormLedger.from_json(text)
        elif schema == "xsec-lock/0":
            old_obj = Catalog.from_lock_json(text)
        else:
            raise InvalidValueError(
                f"unsupported schema {schema!r} in '{old}' (expected 'xsec-lock/0' or 'xsec-ledger/0')"
            )
    else:
        raise TypeError(
            f"old must be Catalog, NormLedger, or path, got {type(old).__name__}"
        )

    if isinstance(new, (Catalog, NormLedger)):
        new_obj = new
    elif isinstance(new, (str, os.PathLike)):
        schema, text = _peek_json_file(Path(new))
        if schema == "xsec-ledger/0":
            new_obj = NormLedger.from_json(text)
        elif schema == "xsec-lock/0":
            new_obj = Catalog.from_lock_json(text)
        else:
            raise InvalidValueError(
                f"unsupported schema {schema!r} in '{new}' (expected 'xsec-lock/0' or 'xsec-ledger/0')"
            )
    else:
        raise TypeError(
            f"new must be Catalog, NormLedger, or path, got {type(new).__name__}"
        )

    if isinstance(old_obj, Catalog) and isinstance(new_obj, Catalog):
        return _plan_reweight_locks(
            old_obj,
            new_obj,
            registry=shared_registry,
            old_registry=old_registry,
            new_registry=new_registry,
            allow_anchor_change=anchor_list,
            trust_sample_names=trust_sample_names,
            allow_sumw_change=allow_sumw_change,
            match_by=match_by,
        )
    if isinstance(old_obj, NormLedger) and isinstance(new_obj, NormLedger):
        return _plan_reweight_ledgers(
            old_obj,
            new_obj,
            allow_anchor_change=anchor_list,
            trust_sample_names=trust_sample_names,
            allow_sumw_change=allow_sumw_change,
            match_by=match_by,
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
    anchor_list = (
        list(allow_anchor_change) if allow_anchor_change is not None else None
    )
    return _plan_reweight_ledgers(
        old_led,
        new_led,
        allow_anchor_change=anchor_list,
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
    if isinstance(target, Catalog):
        return target.export_correctionlib(registry=registry)
    if isinstance(target, NormLedger):
        return target.export_correctionlib()
    if isinstance(target, ReweightPlan):
        return target.export_correctionlib(allow_partial=allow_partial)
    if isinstance(target, (str, os.PathLike)):
        schema, text = _peek_json_file(Path(target))
        if schema == "xsec-ledger/0":
            return NormLedger.from_json(text).export_correctionlib()
        if schema == "xsec-reweight/0":
            return ReweightPlan.from_json(text).export_correctionlib(
                allow_partial=allow_partial
            )
        return Catalog.from_lock_json(text).export_correctionlib(registry=registry)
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
    signals = list(signal_processes) if signal_processes is not None else None
    proc_map = dict(process_map) if process_map is not None else None
    renames = dict(nuisance_rename) if nuisance_rename is not None else None
    if isinstance(target, Catalog):
        return target.export_combine(
            registry=registry,
            datacard=datacard,
            bin_name=bin_name,
            signal_processes=signals,
            process_map=proc_map,
            era_bins=era_bins,
            nuisance_only=nuisance_only,
            nuisance_preset=nuisance_preset,
            nuisance_rename=renames,
        )
    if isinstance(target, NormLedger):
        return target.export_combine(
            datacard=datacard,
            bin_name=bin_name,
            signal_processes=signals,
            process_map=proc_map,
            era_bins=era_bins,
            nuisance_only=nuisance_only,
            nuisance_preset=nuisance_preset,
            nuisance_rename=renames,
        )
    if isinstance(target, (str, os.PathLike)):
        schema, text = _peek_json_file(Path(target))
        if schema == "xsec-ledger/0":
            return NormLedger.from_json(text).export_combine(
                datacard=datacard,
                bin_name=bin_name,
                signal_processes=signals,
                process_map=proc_map,
                era_bins=era_bins,
                nuisance_only=nuisance_only,
                nuisance_preset=nuisance_preset,
                nuisance_rename=renames,
            )
        return Catalog.from_lock_json(text).export_combine(
            registry=registry,
            datacard=datacard,
            bin_name=bin_name,
            signal_processes=signals,
            process_map=proc_map,
            era_bins=era_bins,
            nuisance_only=nuisance_only,
            nuisance_preset=nuisance_preset,
            nuisance_rename=renames,
        )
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
    registry = _resolve_registry(packs)
    if isinstance(target_or_process, Catalog):
        if sqrt_s is not None or params or scan_axis is not None:
            raise InvalidValueError(
                "sqrt_s, scan_axis, and fixed params are only valid when exporting a process curve"
            )
        return target_or_process.export_fig(
            registry=registry,
            unit=unit,
            experiment=experiment,
            status=status,
            log_x=log_x,
            log_y=log_y,
            split_components=split_components,
            title=title,
            lumi_label=lumi_label,
            x_range=x_range,
            y_range=y_range,
            ratio_pad=ratio_pad,
        )
    is_lock_path = isinstance(target_or_process, os.PathLike)
    if not is_lock_path and isinstance(target_or_process, str):
        try:
            is_file = Path(target_or_process).is_file()
        except (OSError, ValueError):
            is_file = False
        is_lock_path = is_file or _looks_like_file_path(target_or_process)
    if is_lock_path:
        if sqrt_s is not None or params or scan_axis is not None:
            raise InvalidValueError(
                "sqrt_s, scan_axis, and fixed params are only valid when exporting a process curve"
            )
        cat = Catalog.from_lock(Path(target_or_process))
        return cat.export_fig(
            registry=registry,
            unit=unit,
            experiment=experiment,
            status=status,
            log_x=log_x,
            log_y=log_y,
            split_components=split_components,
            title=title,
            lumi_label=lumi_label,
            x_range=x_range,
            y_range=y_range,
            ratio_pad=ratio_pad,
        )
    if isinstance(target_or_process, str):
        if sqrt_s is None:
            raise InvalidValueError(
                "missing required sqrt_s=<TeV> when exporting a process curve via export_fig()"
            )
        return _export_fig_process(
            target_or_process,
            sqrt_s=sqrt_s,
            registry=registry,
            unit=unit,
            experiment=experiment,
            status=status,
            log_x=log_x,
            log_y=log_y,
            split_components=split_components,
            scan_axis=scan_axis,
            title=title,
            lumi_label=lumi_label,
            x_range=x_range,
            y_range=y_range,
            ratio_pad=ratio_pad,
            **params,
        )
    raise TypeError(
        f"target_or_process must be Catalog, process str, or path, got {type(target_or_process).__name__}"
    )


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
    resolved: List[LookupResult] = []

    def _do_lookup(proc: str, energy: Optional[float], extra: Mapping[str, float]) -> LookupResult:
        if energy is None:
            raise InvalidValueError(
                f"missing required sqrt_s=<TeV> to look up process '{proc}' in sum_processes()"
            )
        merged: Dict[str, float] = dict(params)
        merged.update(extra)
        if registry is not None:
            return registry.lookup(proc, sqrt_s=energy, **merged)
        return lookup(proc, sqrt_s=energy, **merged)

    for item in terms:
        if isinstance(item, LookupResult):
            resolved.append(item)
        elif isinstance(item, str):
            resolved.append(_do_lookup(item, sqrt_s, {}))
        elif isinstance(item, tuple):
            if len(item) == 2:
                proc, energy = item
                resolved.append(_do_lookup(proc, float(energy), {}))
            elif len(item) == 3:
                proc, energy, p_map = item
                if p_map is not None and not isinstance(p_map, Mapping):
                    raise TypeError(
                        f"params in sum_processes() tuple term must be a mapping or None, got {type(p_map).__name__}"
                    )
                resolved.append(
                    _do_lookup(proc, float(energy), p_map if p_map is not None else {})
                )
            else:
                raise InvalidValueError(
                    "tuple terms in sum_processes() must be (process, sqrt_s) or (process, sqrt_s, params)"
                )
        elif isinstance(item, Mapping):
            m_proc = item.get("process")
            if not isinstance(m_proc, str):
                raise InvalidValueError(
                    "mapping terms in sum_processes() must contain string key 'process'"
                )
            m_energy = item.get("sqrt_s", sqrt_s)
            m_params = item.get("params")
            if m_params is not None and not isinstance(m_params, Mapping):
                raise TypeError(
                    f"mapping term 'params' in sum_processes() must be a mapping or None, got {type(m_params).__name__}"
                )
            resolved.append(
                _do_lookup(
                    m_proc,
                    float(m_energy) if m_energy is not None else None,
                    m_params if m_params is not None else {},
                )
            )
        else:
            raise TypeError(
                f"unsupported term type in sum_processes(): {type(item).__name__}"
            )

    tags = (
        list(declared_cross_pack_tags)
        if declared_cross_pack_tags is not None
        else None
    )
    return _sum_lookup_results(
        resolved,
        declared_cross_pack_tags=tags,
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
    cat = (
        lock_or_path
        if isinstance(lock_or_path, Catalog)
        else Catalog.from_lock(Path(lock_or_path))
    )
    registry = _resolve_registry(packs)
    return cat.table(
        format=format,
        group_by=group_by,
        units=units,
        siunitx=siunitx,
        longtable=longtable,
        caption=caption,
        provenance_appendix=provenance_appendix,
        rounding=rounding,
        registry=registry,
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
    eff_old_reg = old_registry if old_registry is not None else _resolve_registry(old_packs)
    eff_new_reg = new_registry if new_registry is not None else _resolve_registry(new_packs)
    old_cat = old if isinstance(old, Catalog) else Catalog.from_lock(Path(old))
    new_cat = new if isinstance(new, Catalog) else Catalog.from_lock(Path(new))
    if return_changed:
        return _rust_diff(
            old_cat,
            new_cat,
            format=format,
            return_changed=True,
            match_by=match_by,
            old_registry=eff_old_reg,
            new_registry=eff_new_reg,
        )
    return _rust_diff(
        old_cat,
        new_cat,
        format=format,
        return_changed=False,
        match_by=match_by,
        old_registry=eff_old_reg,
        new_registry=eff_new_reg,
    )


def _check_table_with_status(
    table_path_or_str: PathOrStr,
    *,
    format: str = "auto",
    against: Optional[Union[Catalog, PathOrStr]] = None,
    rel_tol: float = 1e-4,
    unc_rel_tol: float = 0.01,
    as_json: bool = False,
    packs: PacksArg = None,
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
    registry = _resolve_registry(packs)
    return _rust_check_table_with_status(
        table_text,
        format=format,
        against=against_cat,
        rel_tol=rel_tol,
        unc_rel_tol=unc_rel_tol,
        as_json=as_json,
        registry=registry,
    )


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
    rendered, failed = _check_table_with_status(
        table_path_or_str,
        format=format,
        against=against,
        rel_tol=rel_tol,
        unc_rel_tol=unc_rel_tol,
        as_json=as_json,
        packs=packs,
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
