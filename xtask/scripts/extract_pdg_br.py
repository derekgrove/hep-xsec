#!/usr/bin/env python3
"""Curated PDG Standard Model branching-ratio helper extractor.

Status & Caveats:
    This script is a **maintenance helper** (NOT an unattended drop-in generator
    for the committed ``crates/hep-xsec-data/packs/pdg-br/2026/pack.toml``).
    The PDG mode identifiers in ``DIRECT_PDG_MODES`` must be manually verified
    against the target PDG SQLite edition before trusting extracted numbers, and
    curated metadata (exact ``[br.origin]`` locators, trailing-zero ``printed``
    strings, LaTeX ``symbol`` annotations, and ``t_to_wb`` ratio warnings) is
    maintained by hand and cross-checked against ``provenance/golden_br.toml``
    via ``cargo run --offline -p xtask -- verify-packs``.

Supports two input backends:
1. The official Particle Data Group Python API (``pip install pdg``), which
   connects to the local CC-BY-4.0 SQLite database via ``pdg.connect()`` (or an
   explicit ``--database-url`` SQLAlchemy URI), or
2. A local CSV export of verified PDG summary-table branching fractions.

Usage:
    # Mode 1: Query official PDG Python API (`pip install pdg`)
    python3 xtask/scripts/extract_pdg_br.py --mode pdg-api --edition 2026
    python3 xtask/scripts/extract_pdg_br.py --mode pdg-api --database-url sqlite:///pdgall-2026.sqlite

    # Mode 2: Emit draft pack.toml from a verified CSV snapshot
    python3 xtask/scripts/extract_pdg_br.py --mode csv --csv path/to/pdg_br.csv

    # Verify committed pack against the golden ledger:
    cargo run --offline -p xtask -- verify-packs
"""

from __future__ import annotations

import argparse
import csv
import math
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


@dataclass(frozen=True)
class BrSpec:
    """Mapping between a ``pdg-br`` pack entry and its candidate PDG decay identifier."""

    slug: str
    pdg_id: str
    source_key: str
    description: str


# Candidate single-mode PDG identifiers (verify against the target PDG SQLite edition
# via `api.get(pdg_id).description` before committing extracted values).
DIRECT_PDG_MODES: tuple[BrSpec, ...] = (
    # W boson (PDG 2024/2026 identical)
    BrSpec("w_to_enu", "S043.1", "PDG:2024", "W+ -> e+ nu"),
    BrSpec("w_to_munu", "S043.2", "PDG:2024", "W+ -> mu+ nu"),
    BrSpec("w_to_taunu", "S043.3", "PDG:2024", "W+ -> tau+ nu"),
    BrSpec("w_to_lnu_1f", "S043.4", "PDG:2024", "W+ -> l+ nu (single flavor avg)"),
    BrSpec("w_to_qq", "S043.5", "PDG:2024", "W+ -> hadrons"),
    # Z boson (PDG 2024/2026 identical)
    BrSpec("z_to_ee", "S044.1", "PDG:2024", "Z -> e+ e-"),
    BrSpec("z_to_mumu", "S044.2", "PDG:2024", "Z -> mu+ mu-"),
    BrSpec("z_to_tautau", "S044.3", "PDG:2024", "Z -> tau+ tau-"),
    BrSpec("z_to_nunu", "S044.8", "PDG:2024", "Z -> invisible"),
    BrSpec("z_to_qq", "S044.9", "PDG:2024", "Z -> hadrons"),
    # Top quark (PDG 2026 Quarks Summary Table; note t_to_wb is Gamma(W b)/Gamma(W q))
    BrSpec("t_to_wb", "Q007.1", "PDG:2026", "Gamma(W b) / Gamma(W q)"),
    BrSpec("t_to_enub", "Q007.2", "PDG:2026", "t -> e nu_e b"),
    BrSpec("t_to_munub", "Q007.3", "PDG:2026", "t -> mu nu_mu b"),
    BrSpec("t_to_taunub", "Q007.4", "PDG:2026", "t -> tau nu_tau b"),
    BrSpec("t_to_qqb", "Q007.5", "PDG:2026", "t -> q q' b"),
    # Tau lepton (PDG 2026 Leptons Summary Table)
    BrSpec("tau_to_enunu", "S035.3", "PDG:2026", "tau- -> e- nubar_e nu_tau"),
    BrSpec("tau_to_mununu", "S035.4", "PDG:2026", "tau- -> mu- nubar_mu nu_tau"),
    BrSpec("tau_to_pinu", "S035.9", "PDG:2026", "tau- -> pi- nu_tau"),
    BrSpec("tau_to_rhonu", "S035.14", "PDG:2026", "tau- -> pi- pi0 nu_tau"),
)


@dataclass(frozen=True)
class ExtractedBr:
    """Resolved branching ratio ready for draft TOML serialization."""

    slug: str
    source_key: str
    value: float
    err_down: float
    err_up: float
    derived_op: str | None = None
    derived_factor: float | None = None
    derived_inputs: tuple[str, ...] = ()


def extract_from_pdg_api(database_url: str | None = None) -> list[ExtractedBr]:
    """Query the official ``pdg`` Python package (``pip install pdg``).

    Uses the valid ``pdg.connect(database_url=...)`` signature (no invalid
    ``edition=`` keyword). Verify each returned PDG ID description manually
    against the target PDG summary table before updating committed packs.
    """
    try:
        import pdg  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            "The official PDG Python package is not installed. "
            "Install it with `pip install pdg` or use `--mode csv`."
        ) from exc

    api = pdg.connect(database_url) if database_url else pdg.connect()
    rows: dict[str, ExtractedBr] = {}
    for spec in DIRECT_PDG_MODES:
        item = api.get(spec.pdg_id)
        summary = item.best_summary()
        val = float(summary.value)
        err_neg = abs(float(summary.error_negative or 0.0))
        err_pos = abs(float(summary.error_positive or 0.0))
        rows[spec.slug] = ExtractedBr(
            slug=spec.slug,
            source_key=spec.source_key,
            value=val,
            err_down=err_neg,
            err_up=err_pos,
        )

    # Derived inclusive convenience entries (explicitly tagged kind = "derived"):
    w1 = rows["w_to_lnu_1f"]
    rows["w_to_lnu"] = ExtractedBr(
        "w_to_lnu",
        "PDG:2024",
        round(3.0 * w1.value, 6),
        round(3.0 * w1.err_down, 6),
        round(3.0 * w1.err_up, 6),
        derived_op="scale",
        derived_factor=3.0,
        derived_inputs=("pdg-br:w_to_lnu_1f",),
    )
    zee, zmumu, ztau = rows["z_to_ee"], rows["z_to_mumu"], rows["z_to_tautau"]
    rows["z_to_emu"] = ExtractedBr(
        "z_to_emu",
        "PDG:2024",
        round(zee.value + zmumu.value, 6),
        round(math.hypot(zee.err_down, zmumu.err_down), 6),
        round(math.hypot(zee.err_up, zmumu.err_up), 6),
        derived_op="sum",
        derived_inputs=("pdg-br:z_to_ee", "pdg-br:z_to_mumu"),
    )
    rows["z_to_ll"] = ExtractedBr(
        "z_to_ll",
        "PDG:2024",
        round(zee.value + zmumu.value + ztau.value, 5),
        round(math.hypot(zee.err_down, zmumu.err_down, ztau.err_down), 5),
        round(math.hypot(zee.err_up, zmumu.err_up, ztau.err_up), 5),
        derived_op="sum",
        derived_inputs=("pdg-br:z_to_ee", "pdg-br:z_to_mumu", "pdg-br:z_to_tautau"),
    )
    te, tmu = rows["tau_to_enunu"], rows["tau_to_mununu"]
    tau_lep_err = round(math.hypot(te.err_down, tmu.err_down), 4)
    tau_lep = round(te.value + tmu.value, 4)
    rows["tau_to_lnunu"] = ExtractedBr(
        "tau_to_lnunu",
        "PDG:2026",
        tau_lep,
        tau_lep_err,
        tau_lep_err,
        derived_op="sum",
        derived_inputs=("pdg-br:tau_to_enunu", "pdg-br:tau_to_mununu"),
    )
    rows["tau_to_hadnu"] = ExtractedBr(
        "tau_to_hadnu",
        "PDG:2026",
        round(1.0 - tau_lep, 4),
        tau_lep_err,
        tau_lep_err,
        derived_op="one_minus",
        derived_inputs=("pdg-br:tau_to_enunu", "pdg-br:tau_to_mununu"),
    )
    return list(rows.values())


def extract_from_csv(csv_path: Path) -> list[ExtractedBr]:
    """Read verified branching ratios from a local CSV snapshot.

    Expected CSV header: ``id,source,value,err_down,err_up``.
    """
    extracted: list[ExtractedBr] = []
    with csv_path.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        required = {"id", "source", "value", "err_down", "err_up"}
        if reader.fieldnames is None or not required.issubset(set(reader.fieldnames)):
            raise ValueError(f"CSV {csv_path} must contain columns {sorted(required)}")
        for row in reader:
            extracted.append(
                ExtractedBr(
                    slug=row["id"].strip(),
                    source_key=row["source"].strip(),
                    value=float(row["value"]),
                    err_down=float(row["err_down"]),
                    err_up=float(row["err_up"]),
                )
            )
    return extracted


def render_pack_toml(entries: Iterable[ExtractedBr], edition: str) -> str:
    """Format extracted branching ratios as a draft ``xsec-pack/0`` TOML document."""
    lines = [
        'schema  = "xsec-pack/0"',
        'id      = "pdg-br"',
        f'edition = "{edition}"',
        'license = "CC-BY-4.0"',
        "",
        "[[source]]",
        'key     = "PDG:2024"',
        'kind    = "paper"',
        'doi     = "10.1103/PhysRevD.110.030001"',
        'url     = "https://pdg.lbl.gov/"',
        'license = "CC-BY-4.0"',
        "bibtex  = '''@article{PDG:2024,",
        "  author        = {Navas, S. and others},",
        "  collaboration = {Particle Data Group},",
        "  title         = {Review of Particle Physics},",
        "  journal       = {Phys. Rev. D},",
        "  volume        = {110},",
        "  number        = {3},",
        "  pages         = {030001},",
        "  year          = {2024},",
        "  doi           = {10.1103/PhysRevD.110.030001}",
        "}'''",
        "",
        "[[source]]",
        'key     = "PDG:2026"',
        'kind    = "paper"',
        'doi     = "10.1142/S0217751X26300115"',
        'url     = "https://pdg.lbl.gov/"',
        'license = "CC-BY-4.0"',
        "bibtex  = '''@article{PDG:2026,",
        "  author        = {Takahashi, F. and others},",
        "  collaboration = {Particle Data Group},",
        "  title         = {Review of Particle Physics},",
        "  journal       = {Int. J. Mod. Phys. A},",
        "  volume        = {41},",
        "  pages         = {2630011},",
        "  year          = {2026},",
        "  doi           = {10.1142/S0217751X26300115}",
        "}'''",
        "",
    ]
    br_source = f"pdg-{edition}"
    for entry in entries:
        lines.extend(
            [
                "[[br]]",
                f'id        = "{entry.slug}"',
                f'source    = "{entry.source_key}"',
                f'br_source = "{br_source}"',
                f"value     = {entry.value}",
            ]
        )
        if entry.derived_op is not None:
            inputs_toml = ", ".join(f'"{inp}"' for inp in entry.derived_inputs)
            lines.append("[br.origin]")
            lines.append('kind   = "derived"')
            lines.append(f'op     = "{entry.derived_op}"')
            if entry.derived_factor is not None:
                lines.append(f"factor = {entry.derived_factor}")
            lines.append(f"inputs = [{inputs_toml}]")
        lines.extend(
            [
                "[br.unc]",
                'kind       = "abs"',
                'total_rule = "given"',
                f"total      = {{ down = {entry.err_down}, up = {entry.err_up} }}",
                "",
            ]
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Draft-extract curated SM W/Z/top/tau branching ratios into xsec-pack/0 TOML."
    )
    parser.add_argument(
        "--mode",
        choices=("pdg-api", "csv"),
        default="pdg-api",
        help="Extraction backend: official `pdg` Python API or local CSV snapshot.",
    )
    parser.add_argument(
        "--edition",
        default="2026",
        help="PDG edition label written into pack metadata (default: 2026).",
    )
    parser.add_argument(
        "--database-url",
        default=None,
        help="Optional SQLAlchemy database URI passed to `pdg.connect(database_url)`.",
    )
    parser.add_argument(
        "--csv",
        type=Path,
        help="Input CSV path when --mode=csv (columns: id,source,value,err_down,err_up).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Optional output path; defaults to stdout.",
    )
    args = parser.parse_args(argv)

    if args.mode == "pdg-api":
        entries = extract_from_pdg_api(args.database_url)
    else:
        if args.csv is None:
            parser.error("--csv is required when --mode=csv")
        entries = extract_from_csv(args.csv)

    rendered = render_pack_toml(entries, args.edition)
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
