"""Wrapper core: command identification, repository context, and decision coordination."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Optional, Sequence

from scanner.child_environment import (
    build_child_environment,
    build_gui_session_environment,
)
from scanner.execution_guard import (
    AUTO_TERMINAL,
    open_controlling_terminal,
)

from .commands import CommandClassifier, Tier
from .detection import RepositoryDetector, RepositoryInfo
from .git_clone import parse_clone_invocation
from .cache import ScanCache, CacheKey
from .path import PathManager

# Exact post-clone acceptance prompt (3A.5). This acknowledges a reviewed
# snapshot only; it must never be presented as authorization for any command.
POST_CLONE_PROMPT = (
    "Post-clone review complete. Type exactly RUN to acknowledge this "
    "reviewed snapshot (this does not authorize any later command): "
)

FRESH_CHECKOUT_ROOT = Path("/home/kali/LinuxSecMonitor-fresh")
FRESH_VENV_SETUP_PATH = "/usr/bin:/bin"


def _is_vscode_shell_launcher(argv: Sequence[str]) -> bool:
    """Match the packaged VS Code CLI invoked through its POSIX shell wrapper."""
    if (
        len(argv) < 2
        or Path(argv[0]).name not in {"sh", "dash"}
        or argv[1] not in {"/usr/bin/code", "/bin/code"}
    ):
        return False
    try:
        return Path(argv[1]).resolve(strict=True) == Path("/usr/share/code/bin/code")
    except (OSError, RuntimeError, ValueError):
        return False


def _is_fresh_venv_setup(
    command_name: str, argv: Sequence[str], cwd: Path,
) -> bool:
    """Match only the one approved fresh-checkout venv setup invocation."""
    return (
        command_name == "python3"
        and tuple(argv) == ("python3", "-m", "venv", ".venv")
        and Path(cwd).resolve() == FRESH_CHECKOUT_ROOT
    )


def _is_fresh_test_install(
    command_name: str, argv: Sequence[str], cwd: Path,
) -> bool:
    """Match only installation of this checkout's pytest extra."""
    return (
        command_name == "python3"
        and tuple(argv) == ("python3", "-m", "pip", "install", ".[test]")
        and Path(cwd).resolve() == FRESH_CHECKOUT_ROOT
    )


def _is_fresh_repository_review(
    command_name: str, argv: Sequence[str], cwd: Path,
) -> bool:
    """Match only the checkout's fixed stage-aware repository review."""
    return (
        command_name == "python3"
        and tuple(argv) == (
            "python3", "-m", "src.wrapper.diagnostic_repository_review",
        )
        and Path(cwd).resolve() == FRESH_CHECKOUT_ROOT
    )


def _validated_fresh_venv_python(
    checkout_root: Path, trusted_python: Path,
) -> Optional[Path]:
    """Return the venv's lexical interpreter path only for a valid local venv."""
    try:
        root = Path(checkout_root).resolve(strict=True)
        if root != FRESH_CHECKOUT_ROOT or not root.is_dir():
            return None
        venv = root / ".venv"
        venv_stat = venv.lstat()
        if (
            venv.is_symlink() or not venv.is_dir()
            or venv_stat.st_uid != os.geteuid() or venv_stat.st_mode & 0o022
        ):
            return None

        config = venv / "pyvenv.cfg"
        config_stat = config.lstat()
        if (
            config.is_symlink() or not config.is_file()
            or config_stat.st_uid != os.geteuid() or config_stat.st_mode & 0o022
            or config_stat.st_size > 4096
        ):
            return None
        values: dict[str, str] = {}
        for line in config.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if "=" not in stripped:
                return None
            key, value = (part.strip() for part in stripped.split("=", 1))
            if not key or key in values:
                return None
            values[key] = value
        trusted = Path(trusted_python).resolve(strict=True)
        configured_home = Path(values.get("home", ""))
        if (
            not configured_home.is_absolute()
            or configured_home.resolve(strict=True) != trusted.parent
            or values.get("include-system-site-packages", "").casefold() != "false"
        ):
            return None

        bin_dir = venv / "bin"
        bin_stat = bin_dir.lstat()
        if (
            bin_dir.is_symlink() or not bin_dir.is_dir()
            or bin_stat.st_uid != os.geteuid() or bin_stat.st_mode & 0o022
        ):
            return None
        executable = bin_dir / "python"
        executable_stat = executable.lstat()
        if executable_stat.st_uid != os.geteuid() or not executable.is_file() or not os.access(executable, os.X_OK):
            return None
        resolved_executable = executable.resolve(strict=True)
        if not executable.is_symlink() or resolved_executable != trusted:
            return None
        return executable.absolute()
    except (OSError, RuntimeError, UnicodeError, ValueError):
        return None


class WrapperTier(Enum):
    """Wrapper execution tier classification."""

    TIER_1_DANGEROUS = "tier_1_dangerous"
    TIER_2_WARN = "tier_2_warn"
    TIER_3_PASSTHROUGH = "tier_3_passthrough"
    BYPASS = "bypass"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class WrapperDecision:
    """Structured decision from the wrapper framework."""

    command_name: str
    argv: tuple[str, ...]
    tier: WrapperTier
    repository: Optional[RepositoryInfo]
    should_intercept: bool
    bypass_reason: Optional[str] = None
    cache_key: Optional[CacheKey] = None
    original_argv: tuple[str, ...] = field(default_factory=tuple)

    @property
    def requires_approval(self) -> bool:
        """Whether this command requires explicit approval."""
        return self.tier == WrapperTier.TIER_1_DANGEROUS

    @property
    def requires_warning(self) -> bool:
        """Whether this command should warn but auto-approve."""
        return self.tier == WrapperTier.TIER_2_WARN

    @property
    def is_passthrough(self) -> bool:
        """Whether this command passes through without interception."""
        return self.tier in (WrapperTier.TIER_3_PASSTHROUGH, WrapperTier.BYPASS)


class CommandWrapper:
    """Central wrapper framework for automatic repository protection."""

    def __init__(
        self,
        command_name: str,
        argv: Sequence[str],
        *,
        cwd: Optional[Path] = None,
        classifier: Optional[CommandClassifier] = None,
        detector: Optional[RepositoryDetector] = None,
        cache: Optional[ScanCache] = None,
        path_manager: Optional[PathManager] = None,
        terminal: Optional[object] = None,
    ):
        """
        Initialize the wrapper with a command and arguments.

        Args:
            command_name: The executable name (e.g., 'git', 'npm', 'python')
            argv: Full argument vector including command (e.g., ['git', 'checkout', 'main'])
            cwd: Working directory (defaults to current working directory)
            classifier: Command classifier instance (created if not provided)
            detector: Repository detector instance (created if not provided)
            cache: Scan cache instance (created if not provided)
            path_manager: PATH manager for trusted executable resolution (created if not provided)
            terminal: Optional I/O terminal used only for the post-clone
                acceptance prompt (3A.5); ignored by other execution tiers.
        """
        self.command_name = command_name
        self.argv = tuple(argv) if argv else (command_name,)
        self.cwd = cwd or Path.cwd()
        self.classifier = classifier or CommandClassifier()
        self.detector = detector or RepositoryDetector()
        self.cache = cache or ScanCache()
        self.path_manager = path_manager or PathManager(Path.home() / ".local" / "bin")
        self.terminal = terminal

    def should_intercept(self) -> bool:
        """Determine if this command should be intercepted."""
        decision = self._make_decision()
        return decision.should_intercept

    def get_decision(self) -> WrapperDecision:
        """Get the full structured decision for this command."""
        return self._make_decision()

    def _make_decision(self) -> WrapperDecision:
        """Make the wrapper decision."""
        original_argv = self.argv

        tier, bypass_reason = self.classifier.classify(self.command_name, self.argv)

        if tier == Tier.BYPASS:
            wrapper_tier = WrapperTier.BYPASS
            repository = None
            should_intercept = False
            cache_key = None
        else:
            wrapper_tier = self._map_tier(tier)
            repository = self.detector.detect(self.cwd)
            should_intercept = tier != Tier.TIER_3_PASSTHROUGH

            if repository and repository.is_repository:
                cache_key = CacheKey.from_repository(
                    repository.root,
                    self.classifier.get_config_hash(),
                    self.classifier.get_scanner_version(),
                    self.classifier.get_malware_db_version(),
                )
            else:
                cache_key = None

        return WrapperDecision(
            command_name=self.command_name,
            argv=self.argv,
            tier=wrapper_tier,
            repository=repository,
            should_intercept=should_intercept,
            bypass_reason=bypass_reason,
            cache_key=cache_key,
            original_argv=original_argv,
        )

    def _map_tier(self, tier: Tier) -> WrapperTier:
        """Map command tier to wrapper tier."""
        mapping = {
            Tier.TIER_1_DANGEROUS: WrapperTier.TIER_1_DANGEROUS,
            Tier.TIER_2_WARN: WrapperTier.TIER_2_WARN,
            Tier.TIER_3_PASSTHROUGH: WrapperTier.TIER_3_PASSTHROUGH,
            Tier.BYPASS: WrapperTier.BYPASS,
            Tier.UNKNOWN: WrapperTier.UNKNOWN,
        }
        return mapping.get(tier, WrapperTier.UNKNOWN)

    def execute(self) -> int:
        """
        Execute the command after wrapper decision.

        This is the main entry point for the wrapper. It:
        1. Makes the wrapper decision
        2. Handles bypasses
        3. For Tier 1/2, coordinates with scanners and approval
        4. Executes the original command via argv (no shell)

        Returns:
            Exit code from the executed command
        """
        if _is_fresh_venv_setup(self.command_name, self.argv, self.cwd):
            return self._run_fresh_venv_setup()
        if _is_fresh_test_install(self.command_name, self.argv, self.cwd):
            return self._run_fresh_test_install()
        if _is_fresh_repository_review(self.command_name, self.argv, self.cwd):
            return self._run_fresh_repository_review()
        decision = self._make_decision()

        if decision.is_passthrough:
            return self._execute_passthrough(decision)

        if self._is_clone_invocation() and decision.tier == WrapperTier.TIER_1_DANGEROUS:
            return self._execute_clone(decision)

        if decision.tier == WrapperTier.TIER_1_DANGEROUS:
            return self._execute_tier1(decision)

        if decision.tier == WrapperTier.TIER_2_WARN:
            return self._execute_tier2(decision)

        return self._execute_passthrough(decision)

    def _execute_passthrough(self, decision: WrapperDecision) -> int:
        """Execute command without interception (Tier 3 or bypass)."""
        if decision.bypass_reason:
            print(f"[LinuxSecMonitor] PASSTHROUGH: {' '.join(decision.argv)} ({decision.bypass_reason})", file=sys.stderr)

        return self._run_command(decision.argv)

    def _execute_tier2(self, decision: WrapperDecision) -> int:
        """Execute Tier 2 command: scan + warn, then auto-approve."""
        print(f"[LinuxSecMonitor] TIER 2: Scanning repository before {' '.join(decision.argv)}", file=sys.stderr)

        if decision.repository and decision.repository.is_repository:
            report = self._scan_repository(decision)
            block_reason = self._inspection_block_reason(report)
            if block_reason:
                print(f"[LinuxSecMonitor] BLOCKED: {block_reason}", file=sys.stderr)
                return 1
            if report.get("malware_findings"):
                print("[LinuxSecMonitor] BLOCKED: confirmed malware detected", file=sys.stderr)
                return 1
            for finding in report.get("findings", []):
                if finding.get("severity") == "CRITICAL":
                    print("[LinuxSecMonitor] BLOCKED: critical security finding", file=sys.stderr)
                    return 1
            if not self._hook_report_current(report, decision.repository.root, decision.argv):
                print("[LinuxSecMonitor] BLOCKED: Git hook configuration changed or is unresolved", file=sys.stderr)
                return 1

        return self._run_command(decision.argv)

    def _execute_tier1(self, decision: WrapperDecision) -> int:
        """Execute Tier 1 command: scan + require explicit approval."""
        print(f"[LinuxSecMonitor] TIER 1: Scanning repository before {' '.join(decision.argv)}", file=sys.stderr)

        if not decision.repository or not decision.repository.is_repository:
            print("[LinuxSecMonitor] BLOCKED: no repository context; cannot enforce required approval", file=sys.stderr)
            return 1

        report = self._scan_repository(decision)
        block_reason = self._inspection_block_reason(report)
        if block_reason:
            print(f"[LinuxSecMonitor] BLOCKED: {block_reason}", file=sys.stderr)
            return 1
        if report.get("malware_findings") or report.get("repository_changed_during_scan"):
            print("[LinuxSecMonitor] BLOCKED: malware detected or repository assessment invalid", file=sys.stderr)
            return 1

        from .approval import ApprovalManager
        from .scanners import repository_content_hash
        approval = ApprovalManager(ttl_seconds=300.0)
        approval_terminal = self.terminal
        owns_terminal = False
        if approval_terminal is AUTO_TERMINAL:
            approval_terminal = open_controlling_terminal()
            owns_terminal = approval_terminal is not None
        try:
            record = approval.request_approval(
                repository_content_hash=str(report["repository_content_hash"]),
                argv=decision.argv,
                working_directory=self.cwd,
                config_hash=self.classifier.get_config_hash(),
                scanner_versions=report.get("scanner_versions", {}),
                malware_db_version=self.classifier.get_malware_db_version(),
                report=report,
                terminal=approval_terminal,
            )
        finally:
            if owns_terminal and approval_terminal is not None:
                try:
                    approval_terminal.close()
                except OSError:
                    pass
        if record is None:
            print("[LinuxSecMonitor] Approval cancelled or unavailable", file=sys.stderr)
            return 3
        if not self._hook_report_current(report, decision.repository.root, decision.argv):
            print("[LinuxSecMonitor] BLOCKED: Git hook configuration changed or is unresolved", file=sys.stderr)
            return 1
        if not approval.consume(
            record,
            repository_content_hash=repository_content_hash(decision.repository.root),
            argv=decision.argv,
            working_directory=self.cwd,
            config_hash=self.classifier.get_config_hash(),
            scanner_versions=report.get("scanner_versions", {}),
            malware_db_version=self.classifier.get_malware_db_version(),
        ):
            print("[LinuxSecMonitor] Approval revalidation failed", file=sys.stderr)
            return 1

        if not self._hook_report_current(report, decision.repository.root, decision.argv):
            print("[LinuxSecMonitor] BLOCKED: Git hook configuration changed or is unresolved", file=sys.stderr)
            return 1

        return self._run_command(
            decision.argv,
            working_directory=decision.repository.root if self.cwd == Path.cwd() else self.cwd,
        )

    def _is_clone_invocation(self) -> bool:
        """Whether argv is an exact ``git clone`` invocation."""
        return (
            Path(self.command_name).name.lower() == "git"
            and len(self.argv) >= 2
            and self.argv[1] == "clone"
        )

    def _execute_clone(self, decision: WrapperDecision) -> int:
        """Execute ``git clone`` and review the result afterwards.

        Clone contents cannot be inspected until the clone has completed, so
        the clone itself runs first with the original argv, cwd, and
        environment. Only a successful, non-bare clone at a verifiable worktree
        root proceeds to the post-clone review; every other outcome fails
        closed and leaves the clone on disk without claiming a review.
        """
        print(
            "[LinuxSecMonitor] TIER 1: git clone runs now because its contents "
            "cannot be inspected until the clone completes; the clone command "
            "itself is not gated by this review",
            file=sys.stderr,
        )

        returncode = self._run_command(decision.argv)
        if returncode != 0:
            # Preserve Git's exact exit status; do not scan or prompt.
            return returncode

        invocation = parse_clone_invocation(decision.argv, self.cwd)
        if invocation.error is not None:
            print(
                f"[LinuxSecMonitor] BLOCKED: {invocation.error}. The clone "
                "finished, but the wrapper cannot locate a reviewable "
                "worktree without guessing; no review was performed and the "
                "clone remains on disk",
                file=sys.stderr,
            )
            return 1
        if invocation.bare or invocation.mirror:
            print(
                "[LinuxSecMonitor] BLOCKED: a bare/mirror clone has no "
                "reviewable worktree, so no worktree review can be claimed. "
                "The clone remains on disk, unreviewed",
                file=sys.stderr,
            )
            return 1
        destination = invocation.destination
        if destination is None:
            print(
                "[LinuxSecMonitor] BLOCKED: clone destination is unknown; no "
                "review was performed and the clone remains on disk",
                file=sys.stderr,
            )
            return 1

        resolved_destination = destination.resolve(strict=False)
        info = self.detector.detect(destination)
        if (
            not info.is_repository
            or info.root != resolved_destination
        ):
            print(
                "[LinuxSecMonitor] BLOCKED: the clone destination is not a "
                "verifiable Git worktree repository root; no review was "
                "performed and the clone remains on disk",
                file=sys.stderr,
            )
            return 1

        return self._review_cloned_repository(info.root)

    def _review_cloned_repository(self, root: Path) -> int:
        """Display the unified report for a fresh clone and require snapshot acceptance.

        Acceptance explicitly acknowledges this reviewed snapshot only. It is
        not obtained through the approval manager and not persisted anywhere;
        it never authorizes any later command.
        """
        from .report import build_unified_report, render_terminal
        from .scanners import ScannerOrchestrator, repository_content_hash
        from scanner.execution_guard import confirm_execution
        current_hash = repository_content_hash(root)
        cache_key = CacheKey.from_repository(
            root,
            self.classifier.get_config_hash(),
            self.classifier.get_scanner_version(),
            self.classifier.get_malware_db_version(),
        )

        report: Optional[dict[str, object]] = None
        cached = self.cache.get(cache_key)
        if (
            isinstance(cached, dict)
            and cached.get("coverage_complete") is True
            and cached.get("repository_changed_during_scan") is not True
            and cached.get("repository_content_hash") == current_hash
        ):
            report = self._revalidate_cached_hook_coverage(cached, root, self.argv)
        if report is None:
            self.cache.invalidate(cache_key)
            scan = ScannerOrchestrator(timeout_seconds=120.0).scan(root, argv=self.argv)
            report = build_unified_report(scan)
            report["scanner_versions"] = scan.get("scanner_versions", {})
            if (
                report.get("coverage_complete") is True
                and not self._git_hook_config_block_reason(report)
                and report.get("repository_changed_during_scan") is not True
                and report.get("repository_content_hash") == current_hash
            ):
                self.cache.set(cache_key, report)

        final_hash = repository_content_hash(root)
        blocked_reason = self._clone_review_block_reason(report, final_hash)
        if blocked_reason is not None:
            print(
                f"[LinuxSecMonitor] BLOCKED: post-clone review failed "
                f"({blocked_reason}); the clone remains on disk, unaccepted",
                file=sys.stderr,
            )
            return 1

        assert report is not None
        print(render_terminal(report), file=sys.stderr)

        approval_terminal = self.terminal
        owns_terminal = False
        if approval_terminal is AUTO_TERMINAL:
            approval_terminal = open_controlling_terminal()
            owns_terminal = approval_terminal is not None
        try:
            accepted = confirm_execution(
                terminal=approval_terminal, prompt=POST_CLONE_PROMPT,
            )
        finally:
            if owns_terminal and approval_terminal is not None:
                try:
                    approval_terminal.close()
                except OSError:
                    pass
        if not accepted:
            print(
                "[LinuxSecMonitor] Clone remains on disk, unaccepted",
                file=sys.stderr,
            )
            return 3

        after_hash = repository_content_hash(root)
        if after_hash != final_hash:
            self.cache.invalidate(cache_key)
            print(
                "[LinuxSecMonitor] Repository changed after review; the "
                "cached assessment was invalidated and no acceptance stands",
                file=sys.stderr,
            )
            print(
                "[LinuxSecMonitor] Clone remains on disk, unaccepted",
                file=sys.stderr,
            )
            return 1

        if not self._hook_report_current(report, root, self.argv):
            self.cache.invalidate(cache_key)
            print(
                "[LinuxSecMonitor] Git hook configuration changed or is unresolved; "
                "the clone remains on disk, unaccepted",
                file=sys.stderr,
            )
            return 1

        print(
            "[LinuxSecMonitor] Post-clone snapshot review accepted; this grants "
            "no authorization for any later command",
            file=sys.stderr,
        )
        return 0

    @staticmethod
    def _clone_review_block_reason(
        report: object,
        current_hash: str,
    ) -> Optional[str]:
        """Return a fail-closed reason, or None when review may prompt."""
        if not isinstance(report, dict) or not report:
            return "assessment is missing"
        if report.get("coverage_complete") is not True:
            return (
                CommandWrapper._inspection_block_reason(report)
                or "repository inspection is incomplete (scan=incomplete_coverage)"
            )
        if report.get("repository_changed_during_scan") is True:
            return "repository changed during scanning"
        if CommandWrapper._git_hook_config_block_reason(report):
            return (
                "Git hook configuration coverage is unresolved "
                "(git_hooks=git_hook_unresolved)"
            )
        scanner_status = report.get("scanner_status")
        if not isinstance(scanner_status, dict):
            return "scanner status is unavailable"
        allowed_codes = {
            "timeout", "scanner_error", "invalid_result", "incomplete_coverage",
            "repository_changed", "snapshot_error", "scan_lock_error", "file_limit",
            "entry_limit", "size_limit", "time_limit", "filesystem_read_error",
            "filesystem_error",
        }
        for name in ("inventory", "malware", "security"):
            stage = scanner_status.get(name)
            if not isinstance(stage, dict):
                return f"repository inspection is incomplete ({name}=missing_result)"
            if stage.get("coverage_complete") is not True or stage.get("errors"):
                candidate = stage.get("reason_code")
                if isinstance(candidate, str) and candidate in allowed_codes:
                    code = candidate
                else:
                    code = "scanner_error" if stage.get("errors") else "incomplete_coverage"
                return f"repository inspection is incomplete ({name}={code})"
        malware_status = (scanner_status.get("malware") or {}).get("status") \
            if isinstance(scanner_status.get("malware"), dict) else None
        if malware_status == "detected" or report.get("malware_findings"):
            return "malware detected"
        scanned_hash = report.get("repository_content_hash")
        if not scanned_hash:
            return "assessment lacks a repository content hash"
        if current_hash != scanned_hash:
            return "repository content changed after scanning"
        return None

    def _scan_repository(self, decision: WrapperDecision) -> dict[str, object]:
        """Use a cached complete assessment or run the bounded scanner set."""
        from .report import build_unified_report
        from .scanners import ScannerOrchestrator

        if decision.cache_key is not None:
            cached = self.cache.get(decision.cache_key)
            if isinstance(cached, dict) and cached.get("coverage_complete") is True:
                refreshed = self._revalidate_cached_hook_coverage(
                    cached, decision.repository.root, decision.argv,
                )
                if refreshed is not None:
                    return refreshed
                self.cache.invalidate(decision.cache_key)

        scanner = ScannerOrchestrator(timeout_seconds=120.0)
        scan = scanner.scan(decision.repository.root, argv=decision.argv)
        report = build_unified_report(scan)
        report["scanner_versions"] = scan.get("scanner_versions", {})
        if (
            report.get("coverage_complete") is True
            and not self._git_hook_config_block_reason(report)
            and decision.cache_key is not None
        ):
            self.cache.set(decision.cache_key, report)
        return report

    @staticmethod
    def _revalidate_cached_hook_coverage(
        report: dict[str, object],
        repository: Path,
        argv: Sequence[str],
    ) -> Optional[dict[str, object]]:
        """Refresh mutable Git hook coverage before reusing a cached report."""
        from scanner.repository_security_scanner import assess_git_hook_config_coverage_with_reason

        status, findings, fingerprint, reason_code, diagnostics = assess_git_hook_config_coverage_with_reason(
            repository, argv=tuple(argv),
        )
        refreshed = dict(report)
        refreshed["git_hook_config_coverage"] = status
        refreshed["git_hook_config_reason_code"] = reason_code
        refreshed["git_hook_config_diagnostics"] = diagnostics
        refreshed["git_hook_findings"] = findings
        refreshed["git_hook_config_fingerprint"] = fingerprint
        if status != "complete":
            return refreshed
        if (
            report.get("git_hook_config_coverage") == "complete"
            and report.get("git_hook_findings") == findings
            and report.get("git_hook_config_fingerprint") == fingerprint
        ):
            return refreshed
        return None

    @staticmethod
    def _inspection_block_reason(report: dict[str, object]) -> Optional[str]:
        """Return a bounded, privacy-safe fail-closed inspection reason."""
        if report.get("coverage_complete") is not True:
            allowed = {"timeout", "scanner_error", "invalid_result", "incomplete_coverage",
                       "repository_changed", "snapshot_error", "scan_lock_error",
                       "file_limit", "entry_limit", "size_limit", "time_limit",
                       "filesystem_read_error", "filesystem_error", "missing_result"}
            status = report.get("scanner_status")
            stages = []
            if isinstance(status, dict):
                for name in ("inventory", "malware", "security"):
                    item = status.get(name)
                    if not isinstance(item, dict):
                        code = "missing_result"
                    elif item.get("coverage_complete") is True:
                        code = "complete"
                    else:
                        candidate = item.get("reason_code")
                        code = candidate if isinstance(candidate, str) and candidate in allowed else "incomplete_coverage"
                    stages.append(f"{name}={code}")
            if not stages:
                stages = ["scan=incomplete_coverage"]
            if CommandWrapper._git_hook_config_block_reason(report):
                stages.append("git_hooks=git_hook_unresolved")
            return "repository inspection is incomplete (" + "; ".join(stages) + ")"
        if CommandWrapper._git_hook_config_block_reason(report):
            return (
                "Git hook configuration coverage is unresolved "
                "(git_hooks=git_hook_unresolved)"
            )
        return None

    @staticmethod
    def _git_hook_config_block_reason(report: dict[str, object]) -> bool:
        """Whether effective hook configuration was not fully established."""
        fingerprint = report.get("git_hook_config_fingerprint")
        return not (
            report.get("git_hook_config_coverage") == "complete"
            and isinstance(fingerprint, str)
            and len(fingerprint) == 64
            and all(character in "0123456789abcdef" for character in fingerprint)
        )

    @staticmethod
    def _hook_report_current(
        report: dict[str, object],
        repository: Path,
        argv: Sequence[str],
    ) -> bool:
        """Recheck mutable Git config and hook files at the execution boundary."""
        from scanner.repository_security_scanner import assess_git_hook_config_coverage_with_reason

        try:
            status, findings, fingerprint, _reason_code, _diagnostics = assess_git_hook_config_coverage_with_reason(
                repository, argv=tuple(argv),
            )
        except Exception:
            return False
        return (
            status == "complete"
            and report.get("git_hook_config_coverage") == status
            and report.get("git_hook_findings") == findings
            and report.get("git_hook_config_fingerprint") == fingerprint
        )

    def _scan_and_warn(self, repo_root: Path) -> None:
        """Compatibility warning helper retained for callers and focused tests."""
        from scanner.repository_scanner import scan_repository
        from scanner.repository_malware_scanner import scan_repository_malware
        from scanner.repository_security_scanner import scan_repository_security

        inventory = scan_repository(repo_root)
        malware = scan_repository_malware(repo_root)
        security = scan_repository_security(repo_root)

        if malware.status == "detected":
            print("[LinuxSecMonitor] WARNING: Malware detected in repository", file=sys.stderr)
        if security.findings:
            print(f"[LinuxSecMonitor] WARNING: {len(security.findings)} security findings in repository", file=sys.stderr)

    def _run_fresh_venv_setup(self) -> int:
        """Run only the fixed venv bootstrap with trusted Python and PATH."""
        trusted = self.path_manager.resolve_trusted_executable("python3")
        if trusted is None:
            print(
                "[LinuxSecMonitor] Failed to resolve trusted executable for python3",
                file=sys.stderr,
            )
            return 1
        try:
            completed = subprocess.run(
                [str(trusted), "-m", "venv", ".venv"],
                cwd=FRESH_CHECKOUT_ROOT,
                check=False,
                shell=False,
                env={"PATH": FRESH_VENV_SETUP_PATH},
            )
            return completed.returncode
        except (OSError, RuntimeError, ValueError) as exc:
            print(f"[LinuxSecMonitor] Failed to create checkout venv: {exc}", file=sys.stderr)
            return 1

    def _run_fresh_test_install(self) -> int:
        trusted = self.path_manager.resolve_trusted_executable("python3")
        if trusted is None:
            print("[LinuxSecMonitor] BLOCKED: trusted python3 is unavailable", file=sys.stderr)
            return 1
        executable = _validated_fresh_venv_python(FRESH_CHECKOUT_ROOT, trusted)
        if executable is None:
            print("[LinuxSecMonitor] BLOCKED: fresh checkout venv validation failed", file=sys.stderr)
            return 1
        try:
            completed = subprocess.run(
                [str(executable), "-m", "pip", "install", ".[test]"],
                cwd=FRESH_CHECKOUT_ROOT,
                check=False,
                shell=False,
                env={"PATH": FRESH_VENV_SETUP_PATH},
            )
            return completed.returncode
        except (OSError, RuntimeError, ValueError) as exc:
            print(f"[LinuxSecMonitor] Failed to install checkout test extra: {exc}", file=sys.stderr)
            return 1

    def _run_fresh_repository_review(self) -> int:
        trusted = self.path_manager.resolve_trusted_executable("python3")
        if trusted is None:
            print("[LinuxSecMonitor] BLOCKED: trusted python3 is unavailable", file=sys.stderr)
            return 1
        executable = _validated_fresh_venv_python(FRESH_CHECKOUT_ROOT, trusted)
        if executable is None:
            print("[LinuxSecMonitor] BLOCKED: fresh checkout venv validation failed", file=sys.stderr)
            return 1
        try:
            completed = subprocess.run(
                [str(executable), "-m", "src.wrapper.diagnostic_repository_review"],
                cwd=FRESH_CHECKOUT_ROOT,
                check=False,
                shell=False,
                env={"PATH": FRESH_VENV_SETUP_PATH},
            )
            return completed.returncode
        except (OSError, RuntimeError, ValueError) as exc:
            print(f"[LinuxSecMonitor] Failed to launch checkout repository review: {exc}", file=sys.stderr)
            return 1

    def _run_command(self, argv: Sequence[str], working_directory: Optional[Path] = None) -> int:
        """Execute command via trusted executable (no shell, resolved cwd)."""
        try:
            repo_cwd = working_directory if working_directory is not None else self.cwd
            command = argv[0]

            trusted = self.path_manager.resolve_trusted_executable(command)
            if trusted is None:
                print(f"[LinuxSecMonitor] Failed to resolve trusted executable for {command}", file=sys.stderr)
                return 1

            safe_argv = [str(trusted)] + list(argv)[1:]

            # Explicit allowlist environment policy shared with the
            # execution guard (scanner.child_environment). PWD is built from
            # the same cwd passed to the child; prepend the managed shims to
            # its trusted PATH without reusing the caller's PATH.
            env = build_child_environment(cwd=repo_cwd)
            if _is_vscode_shell_launcher(argv):
                # VS Code needs the current desktop session to create its
                # window. Restore only validated display/session variables,
                # and only after this exact launch has passed repository review.
                env.update(build_gui_session_environment())
            env["PATH"] = self.path_manager.ensure_wrapper_dir_in_path(
                env["PATH"]
            )

            completed = subprocess.run(
                safe_argv,
                cwd=repo_cwd,
                check=False,
                shell=False,
                env=env,
            )
            return completed.returncode
        except (OSError, RuntimeError, ValueError) as exc:
            print(f"[LinuxSecMonitor] Failed to execute command: {exc}", file=sys.stderr)
            return 1

    @staticmethod
    def resolve_executable(command_name: str) -> Optional[str]:
        """Resolve executable to absolute path without trusting PATH for security decisions."""
        if os.path.isabs(command_name):
            return command_name if os.path.isfile(command_name) and os.access(command_name, os.X_OK) else None

        path = shutil.which(command_name)
        return path
