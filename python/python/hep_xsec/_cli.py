"""Command-line interface for the Python `hep-xsec` package."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import (
    Catalog,
    PackRegistry,
    __version__,
    _check_table_with_status,
    diff,
    load_pack,
    lock,
)


def _build_registry(extra_packs: List[str]) -> PackRegistry:
    reg = PackRegistry.bundled()
    for pack_path in extra_packs:
        reg.mount(load_pack(pack_path))
    reg.check_alias_uniqueness()
    return reg


def _parse_params(raw_params: List[str]) -> Dict[str, float]:
    kwargs: Dict[str, float] = {}
    for item in raw_params:
        if "=" not in item:
            raise ValueError(f"--param must be formatted as key=value, got {item!r}")
        k, v = item.split("=", 1)
        kwargs[k] = float(v)
    return kwargs


def _print_pack_details(pack: Dict[str, Any]) -> None:
    print(f"Pack:      {pack['id']}@{pack['edition']}")
    if "schema" in pack:
        print(f"Schema:    {pack['schema']}")
    print(f"License:   {pack['license']}")
    if pack["superseded_by"]:
        print(f"Status:    superseded by {pack['superseded_by']}")
    sources = pack.get("sources", [])
    if sources:
        print(f"Sources ({len(sources)}):")
        for key in sources:
            print(f"  - {key}")
    print(f"Processes ({pack['process_count']}):")
    for pid in pack["process_ids"]:
        print(f"  - {pid}")
    if pack["br_count"]:
        print(f"Branching ratios ({pack['br_count']}):")
        for bid in pack["br_ids"]:
            print(f"  - {bid}")


def _cmd_packs(ns: argparse.Namespace) -> int:
    reg = _build_registry(ns.pack)
    packs = reg.packs()
    if ns.action == "show":
        if not ns.target:
            raise ValueError("usage: hep-xsec packs show <id[@edition]>")
        query = ns.target
        want_ed: Optional[str]
        if "@" in query:
            want_id, want_ed = query.split("@", 1)
        else:
            want_id, want_ed = query, None
        matches = [
            p
            for p in packs
            if p["id"] == want_id and (want_ed is None or p["edition"] == want_ed)
        ]
        if not matches:
            raise KeyError(f"no mounted pack matching {query!r}")
        if ns.json:
            print(json.dumps(matches, indent=2))
            return 0
        for idx, pack in enumerate(matches):
            if idx > 0:
                print()
            _print_pack_details(pack)
        return 0

    if ns.target is not None:
        raise ValueError(f"unexpected positional argument {ns.target!r} for 'packs list'")

    if ns.json:
        print(json.dumps(packs, indent=2))
        return 0
    for pack in packs:
        sup = f" (superseded by {pack['superseded_by']})" if pack["superseded_by"] else ""
        print(
            f"{pack['id']}@{pack['edition']}{sup}  "
            f"[{pack['license']}, {pack['process_count']} processes, {pack['br_count']} BRs]"
        )
    return 0


def _cmd_lookup(ns: argparse.Namespace) -> int:
    reg = _build_registry(ns.pack)
    params = _parse_params(ns.param)
    res = reg.lookup(ns.process, sqrt_s=ns.sqrt_s, **params)
    if ns.json:
        payload = {
            "process": res.process,
            "edition": res.edition,
            "sqrt_s_tev": res.sqrt_s_tev,
            "pb": res.pb,
            "fb": res.fb,
            "nb": res.nb,
            "mb": res.mb,
            "unc_down_rel": res.unc_down_rel,
            "unc_up_rel": res.unc_up_rel,
            "total_rule": res.unc.total_rule,
            "order_label": res.order_label,
            "exact_node": res.exact_node,
            "interp_err_pb": res.interp_err_pb,
            "source": res.source,
            "refs": res.refs,
        }
        print(json.dumps(payload, indent=2))
        return 0
    print(
        f"{res.process}@{res.edition} ({res.sqrt_s_tev} TeV): "
        f"{res.pb:.6g} pb ({res.fb:.6g} fb)  "
        f"+{res.unc_up_rel * 100.0:.2f}% / -{res.unc_down_rel * 100.0:.2f}%  "
        f"[{res.order_label}]"
    )
    return 0


def _cmd_lock(ns: argparse.Namespace) -> int:
    reg = _build_registry(ns.pack) if ns.pack else None
    cat, report = lock(Path(ns.manifest), packs=reg, strict=ns.strict)

    if ns.lint_json:
        stream = sys.stderr if ns.output == "-" else sys.stdout
        print(report.to_json(), file=stream)
    else:
        for diag in report.diagnostics:
            sample_tag = f" [{diag.sample}]" if diag.sample else ""
            print(
                f"[{diag.level.upper()}] {diag.code} {diag.rule}{sample_tag}: {diag.message}",
                file=sys.stderr,
            )

    if ns.explain:
        explain_stream = sys.stderr if (ns.lint_json or ns.output == "-") else sys.stdout
        explain_stream.write(cat.explain())

    if report.denied_count > 0:
        print(
            f"error: lock failed with {report.denied_count} denied lint diagnostic(s)",
            file=sys.stderr,
        )
        return 1

    rendered = cat.to_canonical_json() if ns.canonical else (cat.to_pretty_json() + "\n")
    if ns.output == "-":
        sys.stdout.write(rendered)
    else:
        out_path = Path(ns.output)
        out_path.write_text(rendered, encoding="utf-8")
        if not ns.lint_json:
            print(
                f"Locked {len(cat)} sample(s) -> {out_path} (sha256: {cat.lock_sha256})"
            )
    return 0


def _cmd_export(ns: argparse.Namespace) -> int:
    reg = _build_registry(ns.pack) if ns.pack else None
    cat = Catalog.from_lock(Path(ns.lockfile))
    if ns.format == "json":
        rendered = cat.export_json(registry=reg) + "\n"
    else:
        rendered = cat.export_csv(registry=reg)

    if ns.output:
        Path(ns.output).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


def _cmd_diff(ns: argparse.Namespace) -> int:
    rendered = diff(Path(ns.old_lock), Path(ns.new_lock), format=ns.format)
    sys.stdout.write(rendered if rendered.endswith("\n") else rendered + "\n")
    return 0


def _cmd_table(ns: argparse.Namespace) -> int:
    reg = _build_registry(ns.pack) if ns.pack else None
    cat = Catalog.from_lock(Path(ns.lockfile))
    rendered = cat.to_latex(
        format=ns.format,
        group_by=ns.group_by,
        units=ns.units,
        siunitx=ns.siunitx,
        longtable=ns.longtable,
        caption=ns.caption,
        registry=reg,
    )
    if ns.bib:
        Path(ns.bib).write_text(cat.to_bibtex(), encoding="utf-8")
    if ns.output:
        Path(ns.output).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered if rendered.endswith("\n") else rendered + "\n")
    return 0


def _cmd_check(ns: argparse.Namespace) -> int:
    rendered, has_failure = _check_table_with_status(
        Path(ns.table), format=ns.format, as_json=ns.json
    )
    sys.stdout.write(rendered if rendered.endswith("\n") else rendered + "\n")
    return 1 if has_failure else 0


def _cmd_audit(ns: argparse.Namespace) -> int:
    rendered, has_failure = _check_table_with_status(
        Path(ns.table),
        format=ns.format,
        against=Path(ns.against),
        rel_tol=ns.rel_tol,
        as_json=ns.json,
    )
    sys.stdout.write(rendered if rendered.endswith("\n") else rendered + "\n")
    return 1 if has_failure else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hep-xsec",
        description="Offline-first, typed particle physics cross-section engine.",
    )
    parser.add_argument(
        "-V", "--version", action="version", version=f"hep-xsec {__version__}"
    )
    sub = parser.add_subparsers(dest="cmd")

    p_packs = sub.add_parser(
        "packs", help="List or inspect bundled and mounted reference packs"
    )
    p_packs.add_argument(
        "action",
        nargs="?",
        default="list",
        choices=("list", "show"),
        help="Action to perform (default: list)",
    )
    p_packs.add_argument(
        "target",
        nargs="?",
        default=None,
        help="Pack identifier id[@edition] for 'packs show'",
    )
    p_packs.add_argument(
        "--pack",
        action="append",
        default=[],
        help="Additional xsec-pack/0 TOML/JSON file to mount",
    )
    p_packs.add_argument(
        "--json", action="store_true", help="Emit pack metadata as JSON"
    )

    p_lookup = sub.add_parser("lookup", help="Look up a process cross section")
    p_lookup.add_argument("process", help="Canonical process ID (pack:slug) or alias")
    p_lookup.add_argument(
        "--sqrt-s",
        type=float,
        required=True,
        help="Center-of-mass energy in TeV (e.g. 13.6)",
    )
    p_lookup.add_argument(
        "--param",
        action="append",
        default=[],
        help="Grid parameter as key=value (repeatable, e.g. --param m_h=125.09)",
    )
    p_lookup.add_argument(
        "--pack",
        action="append",
        default=[],
        help="Additional xsec-pack/0 TOML/JSON file to mount",
    )
    p_lookup.add_argument(
        "--json", action="store_true", help="Emit lookup result as JSON"
    )

    p_lock = sub.add_parser(
        "lock", help="Compile an xsec-analysis/0 manifest into an xsec-lock/0 lockfile"
    )
    p_lock.add_argument(
        "manifest",
        nargs="?",
        default="xsec.toml",
        help="Path to xsec-analysis/0 TOML manifest (default: xsec.toml)",
    )
    p_lock.add_argument(
        "-o",
        "--output",
        default="xsec.lock.json",
        help="Output lockfile path or '-' for stdout (default: xsec.lock.json)",
    )
    p_lock.add_argument(
        "--pack",
        action="append",
        default=[],
        help="Additional xsec-pack/0 TOML/JSON file to mount",
    )
    p_lock.add_argument(
        "--strict",
        action="store_true",
        help="Promote all warn lint diagnostics to deny",
    )
    p_lock.add_argument(
        "--explain",
        action="store_true",
        help="Print per-sample multiplicative factor breakdown",
    )
    p_lock.add_argument(
        "--lint-json",
        action="store_true",
        help="Emit structured LintReport JSON",
    )
    p_lock.add_argument(
        "--canonical",
        action="store_true",
        help="Write compact canonical JSON instead of pretty-printed JSON",
    )

    p_export = sub.add_parser(
        "export", help="Export an xsec-lock/0 lockfile to resolved JSON or CSV"
    )
    p_export.add_argument("lockfile", help="Path to xsec-lock/0 JSON lockfile")
    p_export.add_argument(
        "-f",
        "--format",
        choices=("json", "csv"),
        required=True,
        help="Export format",
    )
    p_export.add_argument(
        "--pack",
        action="append",
        default=[],
        help="Additional xsec-pack/0 TOML/JSON file to mount for off-node resolution",
    )
    p_export.add_argument(
        "-o",
        "--output",
        default=None,
        help="Output file path (default: stdout)",
    )

    p_diff = sub.add_parser("diff", help="Diff two xsec-lock/0 lockfiles")
    p_diff.add_argument("old_lock", help="Baseline xsec-lock/0 JSON path")
    p_diff.add_argument("new_lock", help="Updated xsec-lock/0 JSON path")
    p_diff.add_argument(
        "-f",
        "--format",
        choices=("text", "markdown", "json"),
        default="text",
        help="Diff output format",
    )

    p_table = sub.add_parser(
        "table", help="Render an Analysis Note LaTeX or Markdown table from a lockfile"
    )
    p_table.add_argument("lockfile", help="Path to xsec-lock/0 JSON lockfile")
    p_table.add_argument(
        "-f",
        "--format",
        choices=("latex", "markdown"),
        default="latex",
        help="Table format (default: latex)",
    )
    p_table.add_argument(
        "--group-by",
        choices=("era", "process", "none"),
        default="none",
        help="Row grouping (default: none)",
    )
    p_table.add_argument(
        "--units",
        choices=("pb", "fb", "auto"),
        default="auto",
        help="Unit display mode (default: auto)",
    )
    p_table.add_argument("--siunitx", action="store_true", help="Format with siunitx")
    p_table.add_argument("--longtable", action="store_true", help="Use LaTeX longtable")
    p_table.add_argument("--caption", default=None, help="Custom caption prefix")
    p_table.add_argument("--bib", default=None, help="Write BibTeX references to path")
    p_table.add_argument(
        "--pack",
        action="append",
        default=[],
        help="Additional xsec-pack/0 TOML/JSON file to mount for off-node resolution",
    )
    p_table.add_argument("-o", "--output", default=None, help="Output file path")

    p_check = sub.add_parser(
        "check", help="Validate an existing CSV/JSON cross-section table"
    )
    p_check.add_argument("table", help="Path to CSV or JSON table")
    p_check.add_argument(
        "-f",
        "--format",
        choices=("auto", "csv", "json"),
        default="auto",
        help="Table format (default: auto)",
    )
    p_check.add_argument("--json", action="store_true", help="Emit JSON report")

    p_audit = sub.add_parser(
        "audit", help="Audit an existing CSV/JSON table against a frozen lockfile"
    )
    p_audit.add_argument("table", help="Path to CSV or JSON table")
    p_audit.add_argument("--against", required=True, help="Path to xsec-lock/0 lockfile")
    p_audit.add_argument(
        "-f",
        "--format",
        choices=("auto", "csv", "json"),
        default="auto",
        help="Table format (default: auto)",
    )
    p_audit.add_argument(
        "--rel-tol",
        type=float,
        default=1e-4,
        help="Relative tolerance for matching cross sections (default: 1e-4)",
    )
    p_audit.add_argument("--json", action="store_true", help="Emit JSON report")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    ns = parser.parse_args(argv)
    try:
        if ns.cmd == "packs":
            return _cmd_packs(ns)
        if ns.cmd == "lookup":
            return _cmd_lookup(ns)
        if ns.cmd == "lock":
            return _cmd_lock(ns)
        if ns.cmd == "export":
            return _cmd_export(ns)
        if ns.cmd == "diff":
            return _cmd_diff(ns)
        if ns.cmd == "table":
            return _cmd_table(ns)
        if ns.cmd == "check":
            return _cmd_check(ns)
        if ns.cmd == "audit":
            return _cmd_audit(ns)
    except (KeyError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
