"""Developer-only runner for a fixed, scanner-free wrapper diagnostic set.

This module is deliberately not a general pytest launcher. It accepts no
pytest arguments and always selects the fixed test nodes below. Scanner entry
points and process creation are replaced with rejecting mocks before pytest
collects those tests.
"""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from contextlib import ExitStack
from pathlib import Path
from typing import Sequence
from unittest.mock import patch


_TEST_NODES = (
    "tests/test_repository_malware_scanner.py::test_repository_workspace_cleanup_failure_does_not_mask_interrupt",
    "tests/test_repository_malware_scanner.py::test_limit_alert_records_only_mapped_path_and_fixed_alert_code",
    "tests/test_repository_malware_scanner.py::test_size_limit_skip_reports_only_exact_practical_sizes",
    "tests/test_repository_security_scanner.py::test_python_dynamic_execution_rule_matches_calls_but_not_re_compile",
    "tests/test_repository_security_scanner.py::test_credential_secret_rule_requires_command_word_boundary",
    "tests/test_repository_security_scanner.py::test_valid_git_config_keys_and_quoted_subsections_remain_assessable",
    "tests/test_repository_security_scanner.py::test_kali_os_release_standard_symlink_uses_fixed_target",
    "tests/test_repository_security_scanner.py::test_os_release_rejects_unexpected_link_and_untrusted_metadata",
    "tests/test_wrapper_scanner_integration.py::test_snapshot_copy_failure_reports_fixed_reason_without_paths_or_exception_text",
    "tests/test_wrapper_scanner_integration.py::test_snapshot_failure_preserves_hook_assessment_or_names_missing_result",
    "tests/test_wrapper_scanner_integration.py::test_snapshot_workspace_is_removed_after_snapshot_failure",
    "tests/test_wrapper_scanner_integration.py::test_snapshot_workspace_cleanup_failure_does_not_mask_interrupt",
    "tests/test_wrapper_scanner_integration.py::test_timed_out_scanner_keeps_real_workspace_until_worker_exits",
    "tests/test_wrapper_scanner_integration.py::test_static_finding_match_metadata_reaches_report_without_matched_text",
    "tests/test_wrapper_scanner_integration.py::test_report_preserves_verified_hook_coverage_separately",
    "tests/test_wrapper_scanner_integration.py::test_stage_reason_codes_propagate_without_exposing_scanner_details",
    "tests/test_wrapper_scanner_integration.py::test_report_exposes_bounded_clamav_limit_skip_diagnostics_without_output",
    "tests/test_wrapper_scanner_integration.py::test_terminal_report_renders_safe_skip_reason_and_size",
    "tests/test_wrapper_scanner_integration.py::test_report_drops_unrecognized_or_oversized_skip_size",
    "tests/test_wrapper_scanner_integration.py::test_diagnostic_review_includes_generated_paths_only_for_its_security_stage",
    "tests/test_wrapper_scanner_integration.py::test_unavailable_hook_reason_is_fixed_and_reported_without_changing_coverage",
    "tests/test_wrapper_scanner_integration.py::test_hook_syntax_diagnostics_identify_each_config_source_category",
    "tests/test_wrapper_scanner_integration.py::test_hook_config_diagnostic_report_serialization_is_allowlisted",
    "tests/test_wrapper_scanner_integration.py::test_synthetic_git_config_bytes_produce_fixed_syntax_categories",
    "tests/test_wrapper_scanner_integration.py::test_unsupported_config_diagnostic_flows_from_producer_through_orchestrator_fields_to_report",
    "tests/test_wrapper_core.py::test_incomplete_inspection_reason_uses_only_bounded_stage_codes",
    "tests/test_wrapper_core.py::test_clone_inconsistent_stage_errors_use_fixed_code_only",
    "tests/test_wrapper_core.py::test_git_hook_coverage_is_required_for_wrapper_approval",
    "tests/test_wrapper_core.py::test_git_hook_failure_reason_is_reported_without_changing_fail_closed_gate",
    "tests/test_wrapper_core.py::test_unknown_git_hook_reason_is_not_echoed",
    "tests/test_wrapper_core.py::test_git_hook_fingerprint_errors_are_specific_and_fail_closed",
    "tests/test_wrapper_core.py::test_missing_git_hook_fingerprint_key_is_fail_closed",
    "tests/test_wrapper_core.py::test_complete_git_hook_coverage_requires_valid_lowercase_sha256",
    "tests/test_wrapper_core.py::test_fresh_repository_review_launches_once_with_validated_venv",
)


class _RuntimeValidationError(RuntimeError):
    """A refusal represented only by a fixed, non-sensitive reason label."""

    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(reason)


def validate_arguments(arguments: Sequence[str]) -> tuple[str, ...]:
    """Return the fixed selection; reject every caller-supplied argument."""
    if arguments:
        raise ValueError("this developer runner accepts no arguments")
    return _TEST_NODES


def _candidate_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _validate_runtime(root: Path) -> None:
    """Require this checkout's .venv and its pytest installation."""
    candidate_environment = root / ".venv"
    if candidate_environment.is_symlink():
        raise _RuntimeValidationError("venv_redirected")
    if sys.prefix == sys.base_prefix:
        raise _RuntimeValidationError("venv_not_active")
    prefix = Path(sys.prefix).resolve()
    expected_prefix = candidate_environment.resolve()
    if prefix != expected_prefix:
        raise _RuntimeValidationError("venv_prefix_mismatch")
    if Path.cwd().resolve() != root:
        raise _RuntimeValidationError("wrong_working_directory")

    spec = importlib.util.find_spec("pytest")
    if spec is None or spec.origin is None:
        raise _RuntimeValidationError("pytest_unavailable")
    if not Path(spec.origin).resolve().is_relative_to(expected_prefix):
        raise _RuntimeValidationError("pytest_outside_venv")


def _deny_scanner(*_args: object, **_kwargs: object) -> None:
    raise RuntimeError("scanner operation disabled by developer diagnostic runner")


def _run_fixed_tests(root: Path, nodes: tuple[str, ...]) -> int:
    # Imports are safe module loads; no scanner is called. Install tripwires
    # before pytest imports or collects either selected test module.
    import scanner.repository_malware_scanner as malware_scanner
    import scanner.repository_scanner as inventory_scanner
    import scanner.repository_security_scanner as security_scanner
    import src.wrapper.scanners as wrapper_scanners
    from src.wrapper.scanners import ScannerOrchestrator

    os.environ["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    import pytest

    with ExitStack() as stack:
        for module, function_name in (
            (malware_scanner, "scan_repository_malware"),
            (inventory_scanner, "scan_repository"),
            (security_scanner, "scan_repository_security"),
            (security_scanner, "assess_git_hook_config_coverage"),
            (security_scanner, "assess_git_hook_config_coverage_with_reason"),
            (wrapper_scanners, "scan_repository_malware"),
            (wrapper_scanners, "scan_repository"),
            (wrapper_scanners, "scan_repository_security"),
            (wrapper_scanners, "assess_git_hook_config_coverage"),
            (wrapper_scanners, "assess_git_hook_config_coverage_with_reason"),
        ):
            stack.enter_context(patch.object(module, function_name, side_effect=_deny_scanner))
        stack.enter_context(patch.object(ScannerOrchestrator, "scan", side_effect=_deny_scanner))
        stack.enter_context(patch.object(ScannerOrchestrator, "_scan_locked", side_effect=_deny_scanner))
        # Repository ClamAV launches use subprocess. Blocking both APIs is a
        # final guard against a future selected test bypassing a scanner seam.
        stack.enter_context(patch.object(subprocess, "run", side_effect=_deny_scanner))
        stack.enter_context(patch.object(subprocess, "Popen", side_effect=_deny_scanner))
        selected = [
            f"{root / node.split('::', 1)[0]}::{node.split('::', 1)[1]}"
            for node in nodes
        ]
        return int(pytest.main([
            "-c", os.devnull, "-q", "-p", "no:cacheprovider", *selected,
        ]))


def main(arguments: Sequence[str] | None = None) -> int:
    """Run only fixed diagnostic nodes inside the fresh checkout's .venv."""
    supplied = list(sys.argv[1:] if arguments is None else arguments)
    try:
        nodes = validate_arguments(supplied)
        root = _candidate_root()
        _validate_runtime(root)
    except ValueError:
        print("Diagnostic tests not started: arguments_not_allowed.", file=sys.stderr)
        return 2
    except _RuntimeValidationError as exc:
        print(f"Diagnostic tests not started: {exc.reason}.", file=sys.stderr)
        return 2
    except (OSError, RuntimeError):
        print(
            "Diagnostic tests not started: runtime_validation_error.",
            file=sys.stderr,
        )
        return 2

    return _run_fixed_tests(root, nodes)


if __name__ == "__main__":
    raise SystemExit(main())
