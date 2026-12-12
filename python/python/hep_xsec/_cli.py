"""Command-line interface for the Python `hep-xsec` package."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import Catalog, PackRegistry, __version__, load_pack, lock


def _build_registry(extra_packs: list[str]) -> PackRegistry:
    reg = PackRegistry.bundled()
    for pack_path in extra_packs:
        reg.mount(load_pack(pack_path))
    return reg


def _parse_params(raw_params: list[str]) -> dict[str, float]:
    kwargs: dict[str, float] = {}
    for item in raw_params:
        if "=" not in item:
            raise ValueError(f"--param must be formatted as key=value, got {item!r}")
        k, v = item.split("=", 1)
        kwargs[k] = float(v)
    return kwargs


def _cmd_packs(ns: argparse.Namespace) -> int:
    reg = _build_registry(ns.pack)
    packs = reg.packs()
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
    cat = Catalog.from_lock(Path(ns.lockfile))
    if ns.format == "json":
        rendered = cat.export_json() + "\n"
    else:
        rendered = cat.export_csv()

    if ns.output:
        Path(ns.output).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hep-xsec",
        description="Offline-first, typed particle physics cross-section engine.",
    )
    parser.add_argument(
        "--version", action="version", version=f"hep-xsec {__version__}"
    )
    sub = parser.add_subparsers(dest="cmd")

    p_packs = sub.add_parser("packs", help="List bundled and mounted reference packs")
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
        "--format",
        choices=("json", "csv"),
        required=True,
        help="Export format",
    )
    p_export.add_argument(
        "-o",
        "--output",
        default=None,
        help="Output file path (default: stdout)",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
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
    except (KeyError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
