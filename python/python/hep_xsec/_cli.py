"""Command-line interface for the Python `hep-xsec` package."""

from __future__ import annotations

import sys
from typing import Optional, Sequence

from ._hep_xsec import _run_cli


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Invoke the unified Rust `hep-xsec` CLI and return its process exit code."""
    args = list(sys.argv[1:] if argv is None else argv)
    sys.stdout.flush()
    sys.stderr.flush()
    return int(_run_cli(args))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
