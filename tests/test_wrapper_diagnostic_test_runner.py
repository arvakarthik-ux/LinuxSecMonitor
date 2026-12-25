"""Unit tests for the fixed developer-only diagnostic test selection."""

from __future__ import annotations

import pytest

import src.wrapper.diagnostic_test_runner as runner
from src.wrapper.diagnostic_test_runner import _TEST_NODES, validate_arguments


def test_runner_selects_only_fixed_diagnostic_nodes_from_approved_files():
    expected = (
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
    assert validate_arguments(()) == expected
    assert _TEST_NODES == expected
    assert {
        node.split("::", 1)[0] for node in _TEST_NODES
    } == {
        "tests/test_repository_malware_scanner.py",
        "tests/test_repository_security_scanner.py",
        "tests/test_wrapper_scanner_integration.py",
        "tests/test_wrapper_core.py",
    }
    assert all("::" in node for node in _TEST_NODES)


@pytest.mark.parametrize(
    "arguments",
    [
        ("tests/test_other.py",),
        ("tests/test_wrapper_core.py",),
        ("-k", "anything"),
        ("--", "arbitrary-command"),
    ],
)
def test_runner_rejects_paths_and_extra_pytest_arguments(arguments):
    with pytest.raises(ValueError, match="accepts no arguments"):
        validate_arguments(arguments)


@pytest.mark.parametrize(
    ("prefix", "base_prefix", "cwd_kind", "pytest_origin", "expected"),
    [
        ("same", "same", "root", "inside", "venv_not_active"),
        ("wrong", "/usr", "root", "inside", "venv_prefix_mismatch"),
        ("active", "/usr", "other", "inside", "wrong_working_directory"),
        ("active", "/usr", "root", "missing", "pytest_unavailable"),
        ("active", "/usr", "root", "outside", "pytest_outside_venv"),
    ],
)
def test_runtime_refusal_reports_first_fixed_reason(
    tmp_path, monkeypatch, prefix, base_prefix, cwd_kind, pytest_origin, expected,
):
    root = tmp_path / "checkout"
    root.mkdir()
    environment = root / ".venv"
    environment.mkdir()
    if prefix == "same":
        actual_prefix = "/usr"
        actual_base_prefix = "/usr"
    elif prefix == "wrong":
        actual_prefix = tmp_path / "other-venv"
        actual_base_prefix = base_prefix
    else:
        actual_prefix = environment
        actual_base_prefix = base_prefix
    outside = tmp_path / "outside"
    outside.mkdir()
    origin = environment / "lib" / "pythonX" / "site-packages" / "pytest.py"
    if pytest_origin == "outside":
        origin = outside / "pytest.py"
    monkeypatch.setattr(runner.sys, "prefix", str(actual_prefix))
    monkeypatch.setattr(runner.sys, "base_prefix", str(actual_base_prefix))
    cwd = outside if cwd_kind == "other" else root
    monkeypatch.setattr(runner.Path, "cwd", classmethod(lambda _cls: cwd))
    if pytest_origin == "missing":
        module_spec = None
    else:
        module_spec = type("ModuleSpec", (), {"origin": str(origin)})()
    monkeypatch.setattr(runner.importlib.util, "find_spec", lambda _name: module_spec)

    with pytest.raises(runner._RuntimeValidationError) as error:
        runner._validate_runtime(root)

    assert error.value.reason == expected


def test_runtime_refuses_symlinked_checkout_venv(tmp_path, monkeypatch):
    root = tmp_path / "checkout"
    root.mkdir()
    other_environment = tmp_path / "other-venv"
    other_environment.mkdir()
    (root / ".venv").symlink_to(other_environment)
    monkeypatch.setattr(runner.sys, "prefix", str(other_environment))
    monkeypatch.setattr(runner.sys, "base_prefix", "/usr")
    monkeypatch.setattr(runner.Path, "cwd", classmethod(lambda _cls: root))

    with pytest.raises(runner._RuntimeValidationError) as error:
        runner._validate_runtime(root)

    assert error.value.reason == "venv_redirected"
