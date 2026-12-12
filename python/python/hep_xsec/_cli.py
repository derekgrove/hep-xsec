"""Thin CLI entrypoint for `hep-xsec` (Phase 0 scaffold)."""

from __future__ import annotations

import argparse
import sys

from . import __version__, lookup


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="hep-xsec")
    parser.add_argument("--version", action="version", version=f"hep-xsec {__version__}")
    sub = parser.add_subparsers(dest="cmd")

    p_lookup = sub.add_parser("lookup", help="Look up a process cross section")
    p_lookup.add_argument("process")
    p_lookup.add_argument("--sqrt-s", type=float, required=True)
    p_lookup.add_argument("--param", action="append", default=[])

    ns = parser.parse_args(argv)
    if ns.cmd == "lookup":
        kwargs: dict[str, float] = {}
        for item in ns.param:
            k, v = item.split("=", 1)
            kwargs[k] = float(v)
        res = lookup(ns.process, sqrt_s=ns.sqrt_s, **kwargs)
        print(f"{res.process}@{res.edition} ({res.sqrt_s_tev} TeV): {res.pb:.6g} pb ({res.fb:.6g} fb)")
        return 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
