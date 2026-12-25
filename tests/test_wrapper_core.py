"""Tests for wrapper core functionality."""

from __future__ import annotations

import os
import subprocess
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from src.wrapper.core import (
    FRESH_CHECKOUT_ROOT,
    CommandWrapper,
    WrapperDecision,
    WrapperTier,
    _is_fresh_repository_review,
    _is_fresh_test_install,
    _is_fresh_venv_setup,
    _validated_fresh_venv_python,
)
from src.wrapper.commands import CommandClassifier, Tier
from src.wrapper.detection import RepositoryDetector, RepositoryInfo, RepositoryType, DetectionMethod
from src.wrapper.cache import ScanCache, CacheKey


@pytest.fixture
def deterministic_git_config(monkeypatch, tmp_path):
    """Use a temporary repository and isolated real Git config files."""
    import scanner.repository_security_scanner as git_security

    rejected_git_environment = {
        "GIT_CONFIG", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM",
        "GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS", "GIT_DIR",
        "GIT_COMMON_DIR", "GIT_WORK_TREE",
    }
    for key in tuple(os.environ):
        if key in rejected_git_environment or key.startswith((
            "GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_",
        )):
            monkeypatch.delenv(key, raising=False)

    system_config = tmp_path / "system.gitconfig"
    system_config.write_text("[core]\n", encoding="utf-8")
    home = tmp_path / "home"
    home.mkdir()
    (home / ".gitconfig").write_text("", encoding="utf-8")
    xdg_config = tmp_path / "xdg" / "git" / "config"
    xdg_config.parent.mkdir(parents=True)
    xdg_config.write_text("", encoding="utf-8")

    repo = tmp_path / "repository"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg_config.parent.parent))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    subprocess.run(
        ["git", "init", "--quiet", str(repo)], cwd=tmp_path,
        check=True, capture_output=True, text=True,
    )
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "0")
    monkeypatch.setattr(
        git_security, "_system_git_config_path", lambda: system_config,
    )
    return repo


def test_fresh_venv_setup_route_matches_only_exact_command_and_checkout():
    assert _is_fresh_venv_setup(
        "python3", ("python3", "-m", "venv", ".venv"), FRESH_CHECKOUT_ROOT,
    )

    rejected = (
        ("python", ("python", "-m", "venv", ".venv"), FRESH_CHECKOUT_ROOT),
        ("python3", ("python3", "-m", "venv", "other"), FRESH_CHECKOUT_ROOT),
        ("python3", ("python3", "-m", "venv", ".venv", "--clear"), FRESH_CHECKOUT_ROOT),
        ("python3", ("python3", "-m", "pip", "install", "x"), FRESH_CHECKOUT_ROOT),
        ("python3", ("python3", "-m", "venv", ".venv"), FRESH_CHECKOUT_ROOT.parent),
    )
    assert all(not _is_fresh_venv_setup(command, argv, cwd) for command, argv, cwd in rejected)


def test_fresh_test_install_route_matches_only_exact_command_and_checkout():
    assert _is_fresh_test_install(
        "python3", ("python3", "-m", "pip", "install", ".[test]"),
        FRESH_CHECKOUT_ROOT,
    )
    rejected = (
        ("python", ("python", "-m", "pip", "install", ".[test]"), FRESH_CHECKOUT_ROOT),
        ("python3", ("python3", "-m", "pip", "install", "."), FRESH_CHECKOUT_ROOT),
        ("python3", ("python3", "-m", "pip", "install", "other[test]"), FRESH_CHECKOUT_ROOT),
        ("python3", ("python3", "-m", "pip", "install", ".[dev]"), FRESH_CHECKOUT_ROOT),
        ("python3", ("python3", "-m", "pip", "install", "--upgrade", ".[test]"), FRESH_CHECKOUT_ROOT),
        ("python3", ("python3", "-m", "pip", "install", ".[test]", "--no-deps"), FRESH_CHECKOUT_ROOT),
        ("python3", ("python3", "-m", "pip", "install", ".[test]"), FRESH_CHECKOUT_ROOT.parent),
    )
    assert all(
        not _is_fresh_test_install(command, argv, cwd)
        for command, argv, cwd in rejected
    )


def test_wrapper_reads_and_writes_the_shared_content_cache(tmp_path, monkeypatch):
    digest = "a" * 64
    report = {
        "repository_content_hash": digest,
        "coverage_complete": True,
        "repository_changed_during_scan": False,
        "scanner_status": {"inventory": {}, "malware": {}, "security": {}},
    }
    state = {"digest": digest, "engine": None, "report": report, "stored": None}

    class FakeContentCache:
        def __init__(self, *args, **kwargs):
            pass

        def get_complete_report(self, actual_digest, engine):
            state["digest"] = actual_digest
            state["engine"] = engine
            return state["report"]

        def set_complete_report(self, actual_digest, engine, value):
            state.update(digest=actual_digest, engine=engine, stored=value)

    monkeypatch.setattr("scanner.content_cache.ContentScanCache", FakeContentCache)
    monkeypatch.setattr("scanner.signature_info.signature_info", lambda: {"engine_version": "test"})
    monkeypatch.setattr(
        CommandWrapper, "_revalidate_cached_hook_coverage",
        staticmethod(lambda cached, _root, _argv: cached),
    )
    wrapper = CommandWrapper("git", ["git", "status"], cwd=tmp_path)

    loaded = wrapper._read_shared_repository_report(tmp_path, digest, ["git", "status"])
    assert loaded is report
    assert loaded["repository"] == str(tmp_path)
    assert state["engine"] and len(state["engine"]) == 64

    wrapper._write_shared_repository_report(digest, report)
    assert state["stored"] is report


def test_fresh_test_install_selects_python_inside_validated_venv(tmp_path, monkeypatch):
    import src.wrapper.core as wrapper_core

    checkout = tmp_path / "checkout"
    checkout.mkdir()
    venv = checkout / ".venv"
    bin_dir = venv / "bin"
    bin_dir.mkdir(parents=True)
    # The production validator rejects group/other-writable venv directories.
    venv.chmod(0o700)
    bin_dir.chmod(0o700)
    trusted_python = tmp_path / "python3"
    trusted_python.write_text("trusted interpreter placeholder")
    trusted_python.chmod(0o755)
    config = venv / "pyvenv.cfg"
    config.write_text(
        f"home = {tmp_path}\ninclude-system-site-packages = false\nversion = 3.14.0\n"
    )
    config.chmod(0o600)
    (bin_dir / "python").symlink_to(trusted_python)
    monkeypatch.setattr(wrapper_core, "FRESH_CHECKOUT_ROOT", checkout)

    selected = _validated_fresh_venv_python(checkout, trusted_python)

    assert selected is not None
    assert selected.is_relative_to((venv / "bin").absolute())
    assert selected.name == "python"


def test_fresh_test_install_blocks_untrusted_venv_configuration(tmp_path, monkeypatch):
    import src.wrapper.core as wrapper_core

    checkout = tmp_path / "checkout"
    checkout.mkdir()
    venv = checkout / ".venv"
    bin_dir = venv / "bin"
    bin_dir.mkdir(parents=True)
    trusted_python = tmp_path / "python3"
    trusted_python.write_text("trusted interpreter placeholder")
    trusted_python.chmod(0o755)
    (venv / "pyvenv.cfg").write_text(
        f"home = {tmp_path}\ninclude-system-site-packages = true\n"
    )
    (bin_dir / "python").symlink_to(trusted_python)
    monkeypatch.setattr(wrapper_core, "FRESH_CHECKOUT_ROOT", checkout)

    assert _validated_fresh_venv_python(checkout, trusted_python) is None


def test_fresh_repository_review_matches_only_exact_invocation():
    exact = ("python3", "-m", "src.wrapper.diagnostic_repository_review")
    assert _is_fresh_repository_review("python3", exact, FRESH_CHECKOUT_ROOT)

    rejected = (
        ("python", exact, FRESH_CHECKOUT_ROOT),
        ("python3", (*exact, "/tmp/other"), FRESH_CHECKOUT_ROOT),
        ("python3", ("python3", "-m", "src.wrapper.diagnostic_repository_review", "--json"),
         FRESH_CHECKOUT_ROOT),
        ("python3", ("python3", "-m", "src.wrapper.diagnostic_repository_review",
                     "/home/kali/LinuxSecMonitor-release"),
         FRESH_CHECKOUT_ROOT),
        ("python3", exact, FRESH_CHECKOUT_ROOT.parent),
    )
    assert all(
        not _is_fresh_repository_review(command, argv, cwd)
        for command, argv, cwd in rejected
    )


def test_fresh_repository_review_delegates_once_without_outer_decision(monkeypatch):
    wrapper = CommandWrapper(
        "python3",
        ("python3", "-m", "src.wrapper.diagnostic_repository_review"),
        cwd=FRESH_CHECKOUT_ROOT,
    )
    delegated = MagicMock(return_value=0)
    monkeypatch.setattr(wrapper, "_run_fresh_repository_review", delegated)
    monkeypatch.setattr(
        wrapper, "_make_decision",
        lambda: pytest.fail("exact review must not start an outer repository scan"),
    )

    assert wrapper.execute() == 0
    delegated.assert_called_once_with()


def test_fresh_repository_review_launches_once_with_validated_venv(monkeypatch):
    import src.wrapper.core as wrapper_core

    trusted_python = Path("/usr/bin/python3.14")
    venv_python = FRESH_CHECKOUT_ROOT / ".venv" / "bin" / "python"
    subprocess_run = MagicMock(return_value=SimpleNamespace(returncode=0))
    path_manager = SimpleNamespace(
        resolve_trusted_executable=MagicMock(return_value=trusted_python),
    )
    wrapper = CommandWrapper(
        "python3",
        ("python3", "-m", "src.wrapper.diagnostic_repository_review"),
        cwd=FRESH_CHECKOUT_ROOT,
        path_manager=path_manager,
    )
    monkeypatch.setattr(
        wrapper_core, "_validated_fresh_venv_python",
        lambda root, trusted: venv_python,
    )
    monkeypatch.setattr(wrapper_core.subprocess, "run", subprocess_run)

    assert wrapper._run_fresh_repository_review() == 0
    subprocess_run.assert_called_once_with(
        [str(venv_python), "-m", "src.wrapper.diagnostic_repository_review"],
        cwd=FRESH_CHECKOUT_ROOT,
        check=False,
        shell=False,
        env={"PATH": wrapper_core.FRESH_VENV_SETUP_PATH},
    )


class TestCommandIdentification:
    """Tests for command identification."""

    def test_command_name_extraction(self):
        """Test that command name is correctly extracted."""
        wrapper = CommandWrapper("git", ["git", "checkout", "main"])
        assert wrapper.command_name == "git"

    def test_argv_preservation(self):
        """Test that original argv is preserved exactly."""
        argv = ["git", "checkout", "-b", "feature"]
        wrapper = CommandWrapper("git", argv)
        assert wrapper.argv == tuple(argv)

    def test_absolute_path_command(self):
        """Test command with absolute path."""
        wrapper = CommandWrapper("/usr/bin/git", ["/usr/bin/git", "status"])
        assert wrapper.command_name == "/usr/bin/git"


class TestRepoRootDetection:
    """Tests for repository root detection."""

    def test_repo_detection_in_git_repo(self, tmp_path):
        """Test detection in a normal Git repository."""
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".git").mkdir()
        (repo / ".git" / "HEAD").write_text("ref: refs/heads/main")
        (repo / ".git" / "config").write_text("[core]\n")
        (repo / ".git" / "objects").mkdir()
        (repo / ".git" / "refs").mkdir()

        wrapper = CommandWrapper("git", ["git", "status"], cwd=repo)
        decision = wrapper.get_decision()

        assert decision.repository is not None
        assert decision.repository.is_repository
        assert decision.repository.repository_type == RepositoryType.GIT
        assert decision.repository.root == repo

    def test_repo_detection_in_subdirectory(self, tmp_path):
        """Test detection from a subdirectory of a Git repository."""
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".git").mkdir()
        (repo / ".git" / "HEAD").write_text("ref: refs/heads/main")
        (repo / ".git" / "config").write_text("[core]\n")
        (repo / ".git" / "objects").mkdir()
        (repo / ".git" / "refs").mkdir()

        subdir = repo / "src" / "subdir"
        subdir.mkdir(parents=True)

        wrapper = CommandWrapper("git", ["git", "status"], cwd=subdir)
        decision = wrapper.get_decision()

        assert decision.repository is not None
        assert decision.repository.is_repository
        assert decision.repository.root == repo

    def test_no_repo_detection_outside_repo(self, tmp_path):
        """Test no repository detected outside Git repo."""
        outside = tmp_path / "outside"
        outside.mkdir()

        wrapper = CommandWrapper("git", ["git", "status"], cwd=outside)
        decision = wrapper.get_decision()

        assert decision.repository is not None
        assert not decision.repository.is_repository

    def test_nested_repo_detection(self, tmp_path):
        """Test detection picks nearest repository in nested case."""
        outer = tmp_path / "outer"
        outer.mkdir()
        (outer / ".git").mkdir()
        (outer / ".git" / "HEAD").write_text("ref: refs/heads/main")
        (outer / ".git" / "config").write_text("[core]\n")
        (outer / ".git" / "objects").mkdir()
        (outer / ".git" / "refs").mkdir()

        inner = outer / "inner"
        inner.mkdir()
        (inner / ".git").mkdir()
        (inner / ".git" / "HEAD").write_text("ref: refs/heads/main")
        (inner / ".git" / "config").write_text("[core]\n")
        (inner / ".git" / "objects").mkdir()
        (inner / ".git" / "refs").mkdir()

        wrapper = CommandWrapper("git", ["git", "status"], cwd=inner)
        decision = wrapper.get_decision()

        assert decision.repository is not None
        assert decision.repository.is_repository
        assert decision.repository.root == inner


class TestTierSelection:
    """Tests for tier selection."""

    def test_tier1_classification(self):
        """Test Tier 1 (dangerous) classification."""
        wrapper = CommandWrapper("git", ["git", "checkout", "main"])
        decision = wrapper.get_decision()
        assert decision.tier == WrapperTier.TIER_1_DANGEROUS
        assert decision.requires_approval

    def test_tier2_classification(self):
        """Test Tier 2 (warn) classification."""
        wrapper = CommandWrapper("git", ["git", "status"])
        decision = wrapper.get_decision()
        assert decision.tier == WrapperTier.TIER_2_WARN
        assert decision.requires_warning

    def test_tier3_classification(self):
        """Test Tier 3 (passthrough) classification."""
        wrapper = CommandWrapper("git", ["git", "--version"])
        decision = wrapper.get_decision()
        assert decision.tier == WrapperTier.TIER_3_PASSTHROUGH
        assert decision.is_passthrough


    def test_bypass_absolute_path(self):
        """Test bypass for absolute path commands."""
        wrapper = CommandWrapper("/usr/bin/git", ["/usr/bin/git", "checkout", "main"])
        decision = wrapper.get_decision()
        assert decision.tier == WrapperTier.BYPASS
        assert decision.bypass_reason == "absolute_path"
        assert decision.is_passthrough

    def test_bypass_shell_builtin(self):
        """Test bypass for shell builtins."""
        wrapper = CommandWrapper("source", ["source", "script.sh"])
        decision = wrapper.get_decision()
        assert decision.tier == WrapperTier.BYPASS
        assert decision.bypass_reason == "shell_builtin"

    def test_bypass_inline_interpreter(self):
        """Test bypass for inline interpreter."""
        wrapper = CommandWrapper("bash", ["bash", "-c", "echo hello"])
        decision = wrapper.get_decision()
        assert decision.tier == WrapperTier.BYPASS
        assert decision.bypass_reason == "inline_interpreter"

    def test_bypass_sudo(self):
        """Test bypass for sudo commands."""
        wrapper = CommandWrapper("sudo", ["sudo", "npm", "install"])
        decision = wrapper.get_decision()
        assert decision.tier == WrapperTier.BYPASS
        assert decision.bypass_reason == "sudo_environment"


def test_incomplete_inspection_reason_uses_only_bounded_stage_codes():
    report = {
        "coverage_complete": False,
        "scanner_status": {
            "inventory": {"coverage_complete": True},
            "malware": {"coverage_complete": False, "reason_code": "timeout"},
            "security": {"coverage_complete": False, "reason_code": "password=hunter2"},
        },
        "repository": "/private/repository/path",
        "scanner_errors": {"malware": ["secret=do-not-print"]},
        "git_hook_config_coverage": "complete",
        "git_hook_config_fingerprint": "a" * 64,
    }
    reason = CommandWrapper._inspection_block_reason(report)
    assert reason == (
        "repository inspection is incomplete "
        "(inventory=complete; malware=timeout; security=incomplete_coverage)"
    )
    assert CommandWrapper._clone_review_block_reason(report, "same-hash") == reason
    assert "/private" not in reason
    assert "hunter2" not in reason
    assert "do-not-print" not in reason


def test_clone_inconsistent_stage_errors_use_fixed_code_only():
    report = {
        "coverage_complete": True,
        "scanner_status": {
            "inventory": {"coverage_complete": True},
            "malware": {
                "coverage_complete": True,
                "reason_code": "password=secret",
                "errors": ["private path /hidden/repo"],
            },
            "security": {"coverage_complete": True},
        },
        "repository_content_hash": "same-hash",
        "git_hook_config_coverage": "complete",
        "git_hook_config_fingerprint": "a" * 64,
    }

    reason = CommandWrapper._clone_review_block_reason(report, "same-hash")

    assert reason == "repository inspection is incomplete (malware=scanner_error)"
    assert "/hidden" not in reason
    assert "secret" not in reason


def test_git_hook_coverage_is_required_for_wrapper_approval():
    complete_stages = {
        "inventory": {"coverage_complete": True},
        "malware": {"coverage_complete": True, "status": "no_detection"},
        "security": {"coverage_complete": True},
    }
    report = {
        "coverage_complete": True,
        "scanner_status": complete_stages,
        "repository_content_hash": "same-hash",
        "repository_changed_during_scan": False,
        "malware_findings": [],
        "git_hook_config_fingerprint": "a" * 64,
    }
    assert CommandWrapper._inspection_block_reason(report) == (
        "Git hook configuration coverage status is missing"
    )
    assert CommandWrapper._clone_review_block_reason(report, "same-hash") == (
        "Git hook configuration coverage status is missing"
    )

    report["coverage_complete"] = False
    assert CommandWrapper._inspection_block_reason(report) == (
        "repository inspection is incomplete "
        "(inventory=complete; malware=complete; security=complete; "
        "git_hooks=coverage status is missing)"
    )
    report["coverage_complete"] = True

    report["git_hook_config_coverage"] = "local_only"
    report["git_hook_config_reason_code"] = "git_command_config_unresolved"
    assert CommandWrapper._inspection_block_reason(report) == (
        "Git hook configuration coverage is incomplete (reason=git_command_config_unresolved)"
    )
    assert CommandWrapper._clone_review_block_reason(report, "same-hash") == (
        "Git hook configuration coverage is incomplete (reason=git_command_config_unresolved)"
    )

    report["git_hook_config_coverage"] = "complete"
    report["git_hook_config_reason_code"] = "complete"
    assert CommandWrapper._inspection_block_reason(report) is None
    assert CommandWrapper._clone_review_block_reason(report, "same-hash") is None

    report["git_hook_config_coverage"] = "not_applicable"
    report.pop("git_hook_config_reason_code")
    assert CommandWrapper._inspection_block_reason(report) == (
        "Git hook configuration coverage is incomplete"
    )
    assert CommandWrapper._clone_review_block_reason(report, "same-hash") == (
        "Git hook configuration coverage is incomplete"
    )


@pytest.mark.parametrize("reason_code", [
    "host_config_unavailable", "git_command_config_unavailable",
    "git_command_config_unresolved", "git_environment_override",
    "git_config_nosystem_invalid", "local_config_unavailable",
    "system_config_unavailable", "git_home_unavailable",
    "git_xdg_config_unavailable", "config_syntax_unsupported",
    "hook_config_redirect_unresolved", "default_hook_review_incomplete",
    "config_changed_during_assessment", "environment_changed_during_assessment",
    "assessment_error", "assessment_not_attempted",
    "assessment_result_discarded_snapshot_failure", "incomplete_unknown",
    "unavailable_unknown",
])
def test_git_hook_failure_reason_is_reported_without_changing_fail_closed_gate(reason_code):
    report = {
        "coverage_complete": True,
        "git_hook_config_coverage": "unavailable",
        "git_hook_config_reason_code": reason_code,
    }

    assert CommandWrapper._git_hook_config_block_reason(report) is True
    assert CommandWrapper._inspection_block_reason(report) == (
        f"Git hook configuration coverage is incomplete (reason={reason_code})"
    )
    assert CommandWrapper._clone_review_block_reason(report, "same-hash") == (
        f"Git hook configuration coverage is incomplete (reason={reason_code})"
    )


def test_unknown_git_hook_reason_is_not_echoed():
    report = {
        "coverage_complete": True,
        "git_hook_config_coverage": "unavailable",
        "git_hook_config_reason_code": "password=hunter2",
    }
    assert CommandWrapper._inspection_block_reason(report) == (
        "Git hook configuration coverage is incomplete"
    )


@pytest.mark.parametrize(
    "fingerprint",
    [None, "a" * 63, "A" * 64, "g" + "a" * 63],
    ids=["missing", "wrong-length", "uppercase", "non-hex"],
)
def test_git_hook_fingerprint_errors_are_specific_and_fail_closed(fingerprint):
    report = {
        "coverage_complete": True,
        "scanner_status": {
            "inventory": {"coverage_complete": True},
            "malware": {"coverage_complete": True, "status": "no_detection"},
            "security": {"coverage_complete": True},
        },
        "repository_content_hash": "same-hash",
        "git_hook_config_coverage": "complete",
        "git_hook_config_fingerprint": fingerprint,
    }

    expected = (
        "Git hook configuration fingerprint is missing"
        if fingerprint is None
        else "Git hook configuration fingerprint is invalid"
    )
    assert CommandWrapper._git_hook_config_block_reason(report) is True
    assert CommandWrapper._inspection_block_reason(report) == expected
    assert CommandWrapper._clone_review_block_reason(report, "same-hash") == expected


def test_missing_git_hook_fingerprint_key_is_fail_closed():
    report = {
        "coverage_complete": True,
        "scanner_status": {
            "inventory": {"coverage_complete": True},
            "malware": {"coverage_complete": True, "status": "no_detection"},
            "security": {"coverage_complete": True},
        },
        "repository_content_hash": "same-hash",
        "git_hook_config_coverage": "complete",
    }

    assert CommandWrapper._git_hook_config_block_reason(report) is True
    assert CommandWrapper._inspection_block_reason(report) == (
        "Git hook configuration fingerprint is missing"
    )


def test_complete_git_hook_coverage_requires_valid_lowercase_sha256():
    report = {
        "coverage_complete": True,
        "scanner_status": {
            "inventory": {"coverage_complete": True},
            "malware": {"coverage_complete": True, "status": "no_detection"},
            "security": {"coverage_complete": True},
        },
        "repository_content_hash": "same-hash",
        "git_hook_config_coverage": "complete",
        "git_hook_config_fingerprint": "0123456789abcdef" * 4,
    }

    assert CommandWrapper._git_hook_config_block_reason(report) is False
    assert CommandWrapper._inspection_block_reason(report) is None
    assert CommandWrapper._clone_review_block_reason(report, "same-hash") is None


class TestUnknownCommands:
    """Tests for unknown command handling."""

    def test_unknown_command_defaults_to_tier3(self):
        """Test unknown benign command defaults to Tier 3 (passthrough)."""
        wrapper = CommandWrapper("unknown_tool", ["unknown_tool", "dangerous"])
        decision = wrapper.get_decision()
        assert decision.tier == WrapperTier.TIER_3_PASSTHROUGH

    def test_invalid_arguments(self):
        """Test handling of empty argv preserves command name."""
        wrapper = CommandWrapper("git", [])
        decision = wrapper.get_decision()
        assert decision.argv == ("git",)


class TestScannerIntegration:
    """Tests for scanner integration."""

    @patch("src.wrapper.core.CommandWrapper._run_command")
    @patch("src.wrapper.scanners.ScannerOrchestrator.scan")
    @patch("src.wrapper.report.build_unified_report")
    @patch("src.wrapper.approval.ApprovalManager.request_approval")
    @patch("src.wrapper.approval.ApprovalManager.consume")
    def test_tier1_calls_scanners(
        self, mock_consume, mock_request, mock_report, mock_scan, mock_run,
        deterministic_git_config,
    ):
        """Test Tier 1 execution calls scanner orchestration."""
        mock_scan.return_value = {
            "coverage_complete": True,
            "repository_content_hash": "abc123",
            "scanner_versions": {},
        }
        mock_report.return_value = {
            "coverage_complete": True,
            "repository_content_hash": "abc123",
            "malware_findings": [],
            "repository_changed_during_scan": False,
            "findings": [],
        }
        from scanner.repository_security_scanner import (
            assess_git_hook_config_coverage_with_reason,
        )
        (
            hook_status, hook_findings, hook_fingerprint, hook_reason,
            hook_diagnostics,
        ) = assess_git_hook_config_coverage_with_reason(
            deterministic_git_config, argv=("git", "checkout", "main"),
        )
        assert hook_status == "complete", (
            f"Git hook assessment status={hook_status}; reason={hook_reason}; "
            f"diagnostics={hook_diagnostics}"
        )
        mock_report.return_value.update({
            "git_hook_config_coverage": hook_status,
            "git_hook_findings": hook_findings,
            "git_hook_config_fingerprint": hook_fingerprint,
        })
        mock_request.return_value = object()  # non-None approval record
        mock_consume.return_value = True
        mock_run.return_value = 0

        wrapper = CommandWrapper(
            "git", ["git", "checkout", "main"], cwd=deterministic_git_config,
        )
        result = wrapper.execute()

        mock_scan.assert_called_once()
        mock_report.assert_called_once()
        mock_request.assert_called_once()
        mock_consume.assert_called_once()
        mock_run.assert_called_once()
        assert result == 0

    @patch("src.wrapper.core.CommandWrapper._run_command")
    @patch("src.wrapper.scanners.ScannerOrchestrator.scan")
    @patch("src.wrapper.report.build_unified_report")
    def test_tier2_runs_scans(
        self, mock_report, mock_scan, mock_run, deterministic_git_config,
    ):
        """Test Tier 2 execution runs scanner orchestration."""
        mock_scan.return_value = {
            "coverage_complete": True,
            "repository_content_hash": "abc123",
            "scanner_versions": {},
        }
        mock_report.return_value = {
            "coverage_complete": True,
            "repository_content_hash": "abc123",
            "malware_findings": [],
            "repository_changed_during_scan": False,
            "findings": [],
            "scanner_errors": {},
        }
        from scanner.repository_security_scanner import (
            assess_git_hook_config_coverage_with_reason,
        )
        (
            hook_status, hook_findings, hook_fingerprint, hook_reason,
            hook_diagnostics,
        ) = assess_git_hook_config_coverage_with_reason(
            deterministic_git_config, argv=("git", "status"),
        )
        assert hook_status == "complete", (
            f"Git hook assessment status={hook_status}; reason={hook_reason}; "
            f"diagnostics={hook_diagnostics}"
        )
        mock_report.return_value.update({
            "git_hook_config_coverage": hook_status,
            "git_hook_findings": hook_findings,
            "git_hook_config_fingerprint": hook_fingerprint,
        })
        mock_run.return_value = 0

        wrapper = CommandWrapper(
            "git", ["git", "status"], cwd=deterministic_git_config,
        )
        result = wrapper.execute()

        mock_scan.assert_called_once()
        mock_report.assert_called_once()
        mock_run.assert_called_once()
        assert result == 0


class TestOriginalArgvPreservation:
    """Tests that original argv is preserved when forwarding."""

    def test_argv_preserved_in_decision(self):
        """Test original argv stored in decision."""
        argv = ["git", "checkout", "-b", "feature-branch"]
        wrapper = CommandWrapper("git", argv)
        decision = wrapper.get_decision()
        assert decision.original_argv == tuple(argv)
        assert decision.argv == tuple(argv)


class TestRunCommandChildEnvironment:
    """Tests that the real _run_command path spawns with the explicit policy env."""

    def test_run_command_uses_explicit_child_environment(self, tmp_path, monkeypatch):
        """Real _run_command passes shell=False, explicit env, trusted argv[0]."""
        monkeypatch.setenv("LD_PRELOAD", "/evil.so")
        monkeypatch.setenv("GIT_CONFIG_GLOBAL", "/evil/gitconfig")
        monkeypatch.setenv("PYTHONPATH", "/evil/py")
        monkeypatch.setenv("VIRTUAL_ENV", "/evil/venv")
        monkeypatch.setenv("NODE_PATH", "/evil/node")
        environ_before = dict(os.environ)

        wrapper = CommandWrapper("ls", ["ls", "-la"], cwd=tmp_path)
        captured = {}

        def fake_run(safe_argv, **kwargs):
            captured["argv"] = safe_argv
            captured.update(kwargs)
            return SimpleNamespace(returncode=0)

        with patch(
            "src.wrapper.core.subprocess.run", side_effect=fake_run
        ) as run_mock:
            return_code = wrapper._run_command(wrapper.argv)

        assert return_code == 0
        assert run_mock.call_count == 1

        # argv[0] must be an absolute trusted executable path, argv preserved.
        safe_argv = captured["argv"]
        assert len(safe_argv) == 2
        assert os.path.isabs(safe_argv[0])
        assert safe_argv[0].endswith("/ls")
        assert safe_argv[1:] == ["-la"]

        # No shell, explicit policy-built environment.
        assert captured["shell"] is False
        assert captured["check"] is False
        child_env = captured["env"]
        assert isinstance(child_env, dict)
        for dangerous_key in ("LD_PRELOAD", "GIT_CONFIG_GLOBAL", "PYTHONPATH",
                              "VIRTUAL_ENV", "NODE_PATH"):
            assert dangerous_key not in child_env
        assert child_env["PWD"] == os.path.abspath(os.fspath(tmp_path))
        assert captured["cwd"] == tmp_path

        # Parent environment remains unchanged.
        assert dict(os.environ) == environ_before

    def test_vscode_shell_launcher_receives_only_gui_session_additions(
        self, tmp_path, monkeypatch,
    ):
        import src.wrapper.core as wrapper_core

        wrapper = CommandWrapper("sh", ["sh", "/usr/bin/code", "."], cwd=tmp_path)
        captured = {}
        monkeypatch.setattr(
            wrapper_core, "build_gui_session_environment",
            lambda: {"DISPLAY": ":test", "XDG_RUNTIME_DIR": "/run/user/1000"},
        )
        path_resolve = Path.resolve

        def resolve_vscode_path(path, *, strict=False):
            if path == Path("/usr/bin/code"):
                return Path("/usr/share/code/bin/code")
            return path_resolve(path, strict=strict)

        monkeypatch.setattr(Path, "resolve", resolve_vscode_path)
        monkeypatch.setattr(
            wrapper_core.subprocess, "run",
            lambda argv, **kwargs: captured.update(argv=argv, **kwargs)
            or SimpleNamespace(returncode=0),
        )

        assert wrapper._run_command(wrapper.argv) == 0
        assert captured["env"]["DISPLAY"] == ":test"
        assert captured["env"]["XDG_RUNTIME_DIR"] == "/run/user/1000"
        assert wrapper_core._is_vscode_shell_launcher(wrapper.argv)
        assert not wrapper_core._is_vscode_shell_launcher(
            ["sh", "/tmp/code", "."],
        )


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
