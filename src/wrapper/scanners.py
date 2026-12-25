"""Parallel, bounded orchestration for repository scanners."""

from __future__ import annotations

import hashlib
import fcntl
import errno
import os
import stat
import shutil
import tempfile
import time
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from pathlib import Path
from typing import Callable

from scanner.repository_malware_scanner import scan_repository_malware
from scanner.repository_scanner import scan_repository
from scanner.repository_security_scanner import (
    assess_git_hook_config_coverage,
    assess_git_hook_config_coverage_with_reason,
    scan_repository_security,
)

MAX_CONCURRENT_SCANNERS = 3
SCAN_LOCK_DIRECTORY = Path("/tmp")

_SNAPSHOT_FAILURE_REASONS = {
    "snapshot_tempdir_create", "snapshot_destination_create",
    "snapshot_directory_prepare", "snapshot_file_copy", "snapshot_cleanup",
}
_SNAPSHOT_ERROR_CATEGORIES = {
    "permission_denied", "source_missing", "no_space",
    "read_only_filesystem", "other_os_error",
}


def _snapshot_error_category(error: OSError) -> str:
    """Map errno to a bounded category without exposing exception details."""
    if error.errno in {errno.EACCES, errno.EPERM}:
        return "permission_denied"
    if error.errno == errno.ENOENT:
        return "source_missing"
    if error.errno in {errno.ENOSPC, getattr(errno, "EDQUOT", -1)}:
        return "no_space"
    if error.errno == errno.EROFS:
        return "read_only_filesystem"
    return "other_os_error"


class _SnapshotFailure(RuntimeError):
    """A bounded snapshot failure label that carries no path or OS text."""

    def __init__(self, reason_code: str, error_category: str | None = None,
                 hook_assessment: tuple[str, list[dict[str, object]], str | None, str,
                                        list[dict[str, str]]] | None = None):
        self.reason_code = reason_code if reason_code in _SNAPSHOT_FAILURE_REASONS else "snapshot_error"
        self.error_category = (
            error_category if error_category in _SNAPSHOT_ERROR_CATEGORIES else None
        )
        self.hook_assessment = hook_assessment
        super().__init__(self.reason_code)


@contextmanager
def _snapshot_workspace(hook_assessment=None):
    """Create and always clean one private temporary snapshot workspace."""
    try:
        temporary = tempfile.TemporaryDirectory(prefix="linuxsecmonitor-wrapper-")
        temporary.__enter__()
    except OSError:
        raise _SnapshotFailure("snapshot_tempdir_create", hook_assessment=hook_assessment) from None
    try:
        yield Path(temporary.name)
    except BaseException as primary:
        try:
            temporary.cleanup()
        except OSError:
            if isinstance(primary, (KeyboardInterrupt, SystemExit, GeneratorExit)):
                primary.add_note(
                    "Temporary snapshot cleanup failed (snapshot_cleanup)."
                )
                raise primary
            raise _SnapshotFailure(
                "snapshot_cleanup", hook_assessment=hook_assessment,
            ) from None
        raise
    else:
        try:
            temporary.cleanup()
        except OSError:
            raise _SnapshotFailure("snapshot_cleanup", hook_assessment=hook_assessment) from None

_SAFE_SCANNER_REASON_CODES = {
    "timeout", "scanner_error", "invalid_result", "incomplete_coverage",
    "repository_changed", "snapshot_error", "scan_lock_error", "file_limit",
    "entry_limit", "size_limit", "scanner_limit", "time_limit", "filesystem_read_error",
    "filesystem_error",
}

_SKIPPED_REASON_CODES = {
    "file_count_limit": "file_limit",
    "directory_entry_limit": "entry_limit",
    "directory_count_limit": "entry_limit",
    "directory_depth_limit": "entry_limit",
    "individual_file_size_limit": "size_limit",
    "total_size_limit": "size_limit",
    "copy_size_limit": "size_limit",
    "read_size_limit": "size_limit",
    "invalid_file_size": "size_limit",
    # ClamAV's generic limit alert includes non-size caps such as recursion.
    "clamav_scan_limit": "scanner_limit",
    "staging_time_limit": "time_limit",
    "static_review_time_limit": "time_limit",
    "directory_read_error": "filesystem_read_error",
    "entry_stat_error": "filesystem_read_error",
    "inventory_error": "filesystem_read_error",
    "directory_open_error": "filesystem_read_error",
    "file_open_error": "filesystem_read_error",
    "file_read_error": "filesystem_read_error",
    "directory_check_error": "filesystem_read_error",
    "file_read_or_stage_error": "filesystem_read_error",
    "directory_changed": "filesystem_error",
    "file_changed": "filesystem_error",
    "file_changed_or_limit_reached": "filesystem_error",
}


def _scanner_reason_code(result: dict[str, object]) -> str:
    """Classify incomplete scanner output without exposing its details."""
    if result.get("coverage_complete") is True:
        return "complete"

    candidate = result.get("reason_code")
    if (
        isinstance(candidate, str)
        and candidate in _SAFE_SCANNER_REASON_CODES
        and candidate != "incomplete_coverage"
    ):
        return candidate

    skipped = result.get("skipped_entry_details")
    if isinstance(skipped, list):
        for item in skipped:
            if isinstance(item, dict):
                reason = item.get("reason")
                if isinstance(reason, str) and reason in _SKIPPED_REASON_CODES:
                    return _SKIPPED_REASON_CODES[reason]

    details = [result.get("errors"), result.get("limitations")]
    text = " ".join(
        value.casefold()
        for group in details if isinstance(group, list)
        for value in group if isinstance(value, str)
    )
    if "timed out" in text or "timeout" in text:
        return "timeout"
    if "scan lock unavailable" in text:
        return "scan_lock_error"
    if "snapshot" in text and ("failed" in text or "failure" in text):
        return "snapshot_error"
    if "time limit" in text or "time-limit" in text:
        return "time_limit"
    if "file count limit" in text or "file-count limit" in text:
        return "file_limit"
    if "directory count limit" in text or "directory limit" in text or "entry limit" in text:
        return "entry_limit"
    if "size limit" in text or "file size" in text or "total-byte limit" in text:
        return "size_limit"
    if any(marker in text for marker in (
        "could not read", "could not inspect", "could not safely open",
        "could not inventory", "could not stage", "directory_read_error",
    )):
        return "filesystem_read_error"
    if any(marker in text for marker in ("changed during", "changed before", "was replaced")):
        return "filesystem_error"
    status = result.get("status")
    if isinstance(status, str) and status in {"error", "unavailable"}:
        return "scanner_error"
    if candidate == "incomplete_coverage":
        return candidate
    return "incomplete_coverage"


@contextmanager
def _serialized_scan():
    """Serialize scans across wrapper processes for this user."""
    lock_path = SCAN_LOCK_DIRECTORY / f"linuxsecmonitor-wrapper-scan-{os.getuid()}.lock"
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(lock_path, flags, 0o600)
    try:
        lock_stat = os.fstat(descriptor)
        if (not stat.S_ISREG(lock_stat.st_mode) or lock_stat.st_uid != os.getuid()
                or stat.S_IMODE(lock_stat.st_mode) & 0o077):
            raise OSError("unsafe scan lock")
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        os.close(descriptor)


def repository_content_hash(repository: str | Path) -> str:
    """Return a deterministic hash of repository worktree content."""
    root = Path(repository).expanduser().resolve(strict=False)
    hasher = hashlib.sha256()
    try:
        entries = sorted(
            (
                entry for entry in root.rglob("*")
                if entry.is_file() and not entry.is_symlink()
                and ".git" not in entry.relative_to(root).parts
            ),
            key=lambda entry: entry.relative_to(root).as_posix(),
        )
    except (OSError, RuntimeError):
        hasher.update(b"TRAVERSAL_ERROR")
        return hasher.hexdigest()

    for entry in entries:
        try:
            relative = entry.relative_to(root).as_posix()
            data = entry.read_bytes()
            hasher.update(relative.encode("utf-8", "surrogateescape"))
            hasher.update(b"\0")
            hasher.update(str(len(data)).encode("ascii"))
            hasher.update(b"\0")
            hasher.update(data)
        except (OSError, RuntimeError):
            hasher.update(b"READ_ERROR\0")
            hasher.update(relative.encode("utf-8", "surrogateescape"))
    return hasher.hexdigest()


def _snapshot_repository(repository: Path, destination: Path) -> None:
    """Copy regular repository worktree content into an isolated snapshot."""
    try:
        destination.mkdir(mode=0o700)
    except OSError:
        raise _SnapshotFailure("snapshot_destination_create") from None
    try:
        for source in repository.rglob("*"):
            try:
                relative = source.relative_to(repository)
            except ValueError:
                continue
            if ".git" in relative.parts:
                continue
            target = destination / relative
            if source.is_symlink() or source.is_file():
                continue
            if source.is_dir():
                target.mkdir(mode=0o700, exist_ok=True)
    except OSError:
        raise _SnapshotFailure("snapshot_directory_prepare") from None
    try:
        for source in repository.rglob("*"):
            try:
                relative = source.relative_to(repository)
            except ValueError:
                continue
            if ".git" in relative.parts or source.is_symlink() or not source.is_file():
                continue
            target = destination / relative
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            shutil.copyfile(source, target)
    except OSError as exc:
        raise _SnapshotFailure("snapshot_file_copy", _snapshot_error_category(exc)) from None
    except shutil.Error:
        raise _SnapshotFailure("snapshot_file_copy", "other_os_error") from None


def _serialize(value: object) -> dict[str, object]:
    if hasattr(value, "to_dict"):
        serialized = value.to_dict()
        if isinstance(serialized, dict):
            return serialized
    if isinstance(value, dict):
        return dict(value)
    raise TypeError(f"Scanner returned unsupported result type: {type(value).__name__}")


def _hook_assessment_fields(
    assessment: tuple[str, list[dict[str, object]], str | None, str,
                      list[dict[str, str]]],
) -> dict[str, object]:
    """Map the hook assessor result into bounded scanner report fields."""
    coverage, findings, fingerprint, reason_code, diagnostics = assessment
    return {
        "git_hook_config_coverage": coverage,
        "git_hook_config_reason_code": reason_code,
        "git_hook_config_diagnostics": diagnostics,
        "git_hook_findings": findings,
        "git_hook_config_fingerprint": fingerprint,
    }


def _run_bounded(operation: Callable[[], object], timeout: float) -> tuple[object | None, dict[str, object]]:
    executor = ThreadPoolExecutor(max_workers=1)
    future = executor.submit(operation)
    try:
        return future.result(timeout=timeout), {}
    except FuturesTimeoutError:
        future.cancel()
        # A running scanner cannot be cancelled by Future.cancel(). Keep the
        # process-wide scan lock until it has actually exited.
        executor.shutdown(wait=True, cancel_futures=True)
        return None, {"status": "timeout", "reason_code": "timeout", "coverage_complete": False,
                      "errors": ["Scanner exceeded its deadline."],
                      "limitations": [
                          "Scanner exceeded its deadline; waiting for active scanner work to exit "
                          "before releasing the repository scan lock. The deadline is not a hard "
                          "upper bound on wrapper completion."
                      ]}
    except Exception as exc:
        executor.shutdown(wait=False, cancel_futures=True)
        return None, {"status": "error", "reason_code": "scanner_error", "coverage_complete": False,
                      "errors": [f"Scanner failed: {type(exc).__name__}."],
                      "limitations": ["Scanner coverage incomplete due to an error."]}
    finally:
        executor.shutdown(wait=True, cancel_futures=True)


class ScannerOrchestrator:
    """Run the three repository scanners against one private snapshot."""

    def __init__(
        self,
        *,
        max_workers: int = MAX_CONCURRENT_SCANNERS,
        timeout_seconds: float = 120.0,
        inventory_scanner: Callable = scan_repository,
        malware_scanner: Callable = scan_repository_malware,
        security_scanner: Callable = scan_repository_security,
    ):
        self.max_workers = min(max_workers, MAX_CONCURRENT_SCANNERS)
        self.timeout_seconds = timeout_seconds
        self.inventory_scanner = inventory_scanner
        self.malware_scanner = malware_scanner
        self.security_scanner = security_scanner

    def scan(self, repository: str | Path, *, argv: tuple[str, ...] | list[str] = ()) -> dict[str, object]:
        root = Path(repository).expanduser().resolve(strict=False)
        started = time.monotonic()
        try:
            with _serialized_scan():
                return self._scan_locked(root, tuple(argv))
        except _SnapshotFailure as exc:
            hook_assessment = exc.hook_assessment
            return self._failed_result(
                root, repository_content_hash(root), started,
                ["Repository snapshot failed."], "snapshot_error",
                snapshot_failure_reason=exc.reason_code,
                snapshot_failure_category=exc.error_category,
                hook_assessment=hook_assessment,
            )
        except OSError:
            return self._failed_result(root, repository_content_hash(root), started,
                                       ["Repository scan lock unavailable."], "scan_lock_error")

    def _scan_locked(self, root: Path, argv: tuple[str, ...]) -> dict[str, object]:
        started = time.monotonic()
        initial_hash = repository_content_hash(root)
        if not root.is_dir():
            return self._failed_result(root, initial_hash, started, ["Repository is not a readable directory."])

        # Assess hook configuration against the original root before creating
        # the scanner snapshot, which intentionally excludes .git.
        (hook_config_coverage, hook_findings, hook_fingerprint,
         hook_config_reason_code, hook_config_diagnostics) = assess_git_hook_config_coverage_with_reason(
            root, argv=argv,
        )

        hook_assessment = (
            hook_config_coverage, hook_findings, hook_fingerprint,
            hook_config_reason_code, hook_config_diagnostics,
        )
        with _snapshot_workspace(hook_assessment) as temporary:
            snapshot = temporary / "repository"
            try:
                _snapshot_repository(root, snapshot)
            except _SnapshotFailure as exc:
                return self._failed_result(root, initial_hash, started,
                                           ["Repository snapshot failed."], "snapshot_error",
                                           snapshot_failure_reason=exc.reason_code,
                                           snapshot_failure_category=exc.error_category,
                                           hook_assessment=hook_assessment)

            snapshot_hash = repository_content_hash(snapshot)
            # A snapshot must describe the same worktree that was assessed.
            if snapshot_hash != initial_hash and repository_content_hash(root) != initial_hash:
                return self._failed_result(root, initial_hash, started,
                                           ["Repository changed while creating the scan snapshot."])

            operations = {
                "inventory": lambda: self.inventory_scanner(snapshot),
                "malware": lambda: self.malware_scanner(snapshot),
                "security": lambda: self.security_scanner(snapshot),
            }
            results: dict[str, dict[str, object]] = {}
            pool = ThreadPoolExecutor(max_workers=self.max_workers)
            try:
                futures = {name: pool.submit(_run_bounded, operation, self.timeout_seconds)
                           for name, operation in operations.items()}
                for name, future in futures.items():
                    value, error = future.result()
                    if error:
                        results[name] = error
                    else:
                        try:
                            results[name] = _serialize(value)
                            results[name]["reason_code"] = _scanner_reason_code(results[name])
                        except Exception as exc:
                            results[name] = {
                                "status": "error",
                                "reason_code": "invalid_result",
                                "coverage_complete": False,
                                "errors": [f"Scanner result invalid: {type(exc).__name__}."],
                            }
            finally:
                # Interruptions while collecting futures must not let the
                # process lock outlive active scanner workers.
                pool.shutdown(wait=True, cancel_futures=True)

        current_hash = repository_content_hash(root)
        changed = current_hash != initial_hash or current_hash != snapshot_hash
        duration = round(time.monotonic() - started, 3)
        coverage_complete = not changed and all(
            result.get("coverage_complete") is True for result in results.values()
        )
        if changed:
            for result in results.values():
                result["coverage_complete"] = False
                result["reason_code"] = "repository_changed"
            coverage_complete = False

        return {
            "repository": str(root),
            "repository_content_hash": initial_hash if not changed else None,
            "snapshot_hash": snapshot_hash,
            "coverage_complete": coverage_complete,
            **_hook_assessment_fields(hook_assessment),
            "repository_changed_during_scan": changed,
            "scan_duration_seconds": duration,
            "scanner_versions": {
                "inventory": "repository_scanner",
                "malware": "repository_malware_scanner",
                "security": "repository_security_scanner",
            },
            "inventory": results["inventory"],
            "malware": results["malware"],
            "security": results["security"],
        }

    @staticmethod
    def _failed_result(root: Path, content_hash: str, started: float, errors: list[str],
                       reason_code: str = "snapshot_error", *,
                       snapshot_failure_reason: str | None = None,
                       snapshot_failure_category: str | None = None,
                       hook_assessment: tuple[str, list[dict[str, object]], str | None, str,
                                              list[dict[str, str]]] | None = None
                       ) -> dict[str, object]:
        def failed(name: str) -> dict[str, object]:
            return {"status": "error", "coverage_complete": False,
                    "reason_code": reason_code, "errors": errors,
                    "limitations": [f"{name} was not run due to snapshot failure."]}
        if hook_assessment is not None:
            (hook_coverage, hook_findings, hook_fingerprint, hook_reason,
             hook_diagnostics) = hook_assessment
        elif snapshot_failure_reason is not None:
            hook_coverage, hook_findings, hook_fingerprint = "unavailable", [], None
            hook_reason = "assessment_result_discarded_snapshot_failure"
            hook_diagnostics = []
        else:
            hook_coverage, hook_findings, hook_fingerprint = "unavailable", [], None
            hook_reason = "assessment_not_attempted"
            hook_diagnostics = []
        return {
            "repository": str(root),
            "repository_content_hash": content_hash,
            "snapshot_hash": None,
            "coverage_complete": False,
            "snapshot_failure_category": (
                snapshot_failure_category
                if snapshot_failure_category in _SNAPSHOT_ERROR_CATEGORIES else None
            ),
            "snapshot_failure_reason": (
                snapshot_failure_reason
                if snapshot_failure_reason in _SNAPSHOT_FAILURE_REASONS else None
            ),
            "git_hook_config_coverage": hook_coverage,
            "git_hook_config_reason_code": hook_reason,
            "git_hook_config_diagnostics": hook_diagnostics,
            "git_hook_findings": hook_findings,
            "git_hook_config_fingerprint": hook_fingerprint,
            "repository_changed_during_scan": False,
            "scan_duration_seconds": round(time.monotonic() - started, 3),
            "inventory": failed("Inventory"),
            "malware": failed("Malware"),
            "security": failed("Security"),
        }
