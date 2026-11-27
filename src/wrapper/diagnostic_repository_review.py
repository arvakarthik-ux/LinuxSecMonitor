"""Run one fixed, stage-aware review of the fresh checkout."""

from __future__ import annotations

import sys
from pathlib import Path

from scanner.repository_security_scanner import scan_repository_security

from .core import FRESH_CHECKOUT_ROOT
from .report import build_unified_report, render_json
from .scanners import ScannerOrchestrator


def _scan_security_including_generated(repository: str | Path):
    """Use the bounded static scanner while including generated Python paths."""
    return scan_repository_security(repository, include_generated=True)


def main(arguments: list[str] | None = None) -> int:
    """Run exactly one scanner orchestration and emit its full JSON report."""
    supplied = list(sys.argv[1:] if arguments is None else arguments)
    if supplied:
        print("Review not started: arguments_not_allowed.", file=sys.stderr)
        return 2
    if Path.cwd().resolve() != FRESH_CHECKOUT_ROOT:
        print("Review not started: wrong_working_directory.", file=sys.stderr)
        return 2
    prefix = Path(sys.prefix).resolve()
    expected_prefix = (FRESH_CHECKOUT_ROOT / ".venv").resolve()
    if sys.prefix == sys.base_prefix or prefix != expected_prefix:
        print("Review not started: checkout_venv_not_active.", file=sys.stderr)
        return 2

    scan = ScannerOrchestrator(
        timeout_seconds=120.0,
        security_scanner=_scan_security_including_generated,
    ).scan(FRESH_CHECKOUT_ROOT)
    report = build_unified_report(scan)
    report["scanner_versions"] = scan.get("scanner_versions", {})
    sys.stdout.write(render_json(report) + "\n")
    return 0 if report.get("coverage_complete") is True else 1


if __name__ == "__main__":
    raise SystemExit(main())
