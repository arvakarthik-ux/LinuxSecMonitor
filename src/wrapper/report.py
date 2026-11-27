"""Unified, redacted repository security reports."""

from __future__ import annotations

import json
import re
from typing import Any

SECRET_PATTERNS = (
    re.compile(r"(?i)\b(api[_-]?key|token|password|secret|authorization|cookie)\b\s*[:=]\s*[\"']?[^\s\"',;]+"),
    re.compile(r"(?i)\b(BEARER\s+)[A-Za-z0-9._~+/=-]+"),
    re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
)

SAFE_SCANNER_REASON_CODES = {
    "timeout", "scanner_error", "invalid_result", "incomplete_coverage",
    "repository_changed", "snapshot_error", "scan_lock_error", "file_limit",
    "entry_limit", "size_limit", "time_limit", "filesystem_read_error",
    "filesystem_error",
}

SAFE_GIT_HOOK_REASON_CODES = {
    "complete", "host_config_unavailable", "git_command_config_unavailable",
    "git_command_config_unresolved", "git_environment_override",
    "git_config_nosystem_invalid", "local_config_unavailable",
    "system_config_unavailable", "git_home_unavailable",
    "git_xdg_config_unavailable", "config_syntax_unsupported",
    "hook_config_redirect_unresolved", "default_hook_review_incomplete",
    "config_changed_during_assessment", "environment_changed_during_assessment",
    "assessment_error", "assessment_not_attempted",
    "assessment_result_discarded_snapshot_failure", "incomplete_unknown", "unavailable_unknown",
}
SAFE_GIT_HOOK_CONFIG_SOURCES = {"local", "system", "home-global", "XDG-global"}
SAFE_GIT_HOOK_CONFIG_OUTCOMES = {"unsupported_syntax", "worktree_config_present"}
SAFE_GIT_HOOK_SYNTAX_CATEGORIES = {
    "unsupported_section_form", "unsupported_key_form", "unsupported_value_quoting",
    "unsupported_value_escape", "unsupported_comment_form", "worktree_config_setting",
    "unsupported_syntax_unknown",
}

SAFE_SNAPSHOT_FAILURE_REASONS = {
    "snapshot_tempdir_create", "snapshot_destination_create",
    "snapshot_directory_prepare", "snapshot_file_copy", "snapshot_cleanup",
}
SAFE_SNAPSHOT_ERROR_CATEGORIES = {
    "permission_denied", "source_missing", "no_space",
    "read_only_filesystem", "other_os_error",
}

MAX_STATIC_FINDING_BYTES = 2 * 1024 * 1024
MAX_MALWARE_SKIP_DIAGNOSTICS = 8
MAX_MALWARE_SKIP_PATH_CHARS = 512
SAFE_MALWARE_SKIP_REASONS = {"clamav_scan_limit"}
SAFE_CLAMAV_ALERT_CODES = {
    "heuristics_limits_exceeded", "exceeds_max", "limit_exceeded",
}


def _safe_finding_location(item: dict[str, Any]) -> dict[str, object]:
    """Copy only bounded, non-content location metadata into a report."""
    safe: dict[str, object] = {}
    digest = item.get("file_sha256")
    if isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest):
        safe["file_sha256"] = digest

    keys = ("start_byte", "end_byte", "start_line", "end_line")
    values = [item.get(key) for key in keys]
    if all(type(value) is int for value in values):
        start_byte, end_byte, start_line, end_line = values
        if (
            0 <= start_byte <= end_byte <= MAX_STATIC_FINDING_BYTES
            and 1 <= start_line <= end_line <= MAX_STATIC_FINDING_BYTES
        ):
            safe.update(dict(zip(keys, values)))
    return safe


def _safe_malware_skip_diagnostics(malware: dict[str, Any]) -> list[dict[str, str]]:
    """Expose only bounded ClamAV skip paths and fixed reason codes."""
    raw = malware.get("skipped_entry_details")
    if not isinstance(raw, list):
        return []
    safe: list[dict[str, str]] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        path, reason = item.get("path"), item.get("reason")
        if (
            not isinstance(path, str) or not path or len(path) > MAX_MALWARE_SKIP_PATH_CHARS
            or path.startswith("/") or "\\" in path
            or any(ord(char) < 32 or ord(char) == 127 for char in path)
            or any(part in {"", ".", ".."} for part in path.split("/"))
            or not isinstance(reason, str) or reason not in SAFE_MALWARE_SKIP_REASONS
        ):
            continue
        entry = {"path": path, "reason": reason}
        alert_code = item.get("alert_code")
        if reason == "clamav_scan_limit" and alert_code in SAFE_CLAMAV_ALERT_CODES:
            entry["alert_code"] = alert_code
        if entry not in safe:
            safe.append(entry)
        if len(safe) >= MAX_MALWARE_SKIP_DIAGNOSTICS:
            break
    return safe


def redact_sensitive(value: Any) -> Any:
    if isinstance(value, str):
        redacted = value
        for pattern in SECRET_PATTERNS:
            redacted = pattern.sub("[REDACTED]", redacted)
        return redacted
    if isinstance(value, list):
        return [redact_sensitive(item) for item in value]
    if isinstance(value, tuple):
        return [redact_sensitive(item) for item in value]
    if isinstance(value, dict):
        return {str(key): redact_sensitive(item) for key, item in value.items()}
    return value


def classify_severity(finding: dict[str, Any]) -> str:
    explicit = str(finding.get("severity", "")).upper()
    if explicit in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
        return explicit
    score = finding.get("confidence_score", finding.get("confidence", 0))
    try:
        if float(score) >= 0.9:
            return "HIGH"
        if float(score) >= 0.7:
            return "MEDIUM"
    except (TypeError, ValueError):
        pass
    return "LOW"


def build_unified_report(scan: dict[str, Any]) -> dict[str, Any]:
    malware = scan.get("malware", {}) or {}
    detections = malware.get("detections", []) or []
    security = scan.get("security", {}) or {}
    security_findings = list(security.get("findings", []) or [])
    security_findings.extend(scan.get("git_hook_findings", []) or [])

    malware_findings = []
    for detection in detections:
        item = detection.to_dict() if hasattr(detection, "to_dict") else dict(detection)
        malware_findings.append({
            "kind": "confirmed_malware",
            "name": item.get("name", "Unknown"),
            "severity": "CRITICAL",
            "confidence": "confirmed",
            "path": item.get("path"),
        })

    findings = list(malware_findings)
    for finding in security_findings:
        item = finding.to_dict() if hasattr(finding, "to_dict") else dict(finding)
        safe_finding = {
            "kind": "security",
            "rule_id": item.get("rule_id"),
            "severity": classify_severity(item),
            "confidence": item.get("confidence", "heuristic"),
            "path": item.get("path"),
            "line_number": item.get("line_number"),
            "evidence": item.get("evidence"),
            "explanation": item.get("explanation"),
        }
        safe_finding.update(_safe_finding_location(item))
        findings.append(safe_finding)

    scanner_status = {}
    for name in ("inventory", "malware", "security"):
        result = scan.get(name, {}) or {}
        stage_complete = result.get("coverage_complete") is True
        reason_code = result.get("reason_code")
        if stage_complete:
            reason_code = "complete"
        elif not isinstance(reason_code, str) or reason_code not in SAFE_SCANNER_REASON_CODES:
            reason_code = "incomplete_coverage"
        scanner_status[name] = {
            "status": result.get("status", "error"),
            "reason_code": reason_code,
            "coverage_complete": stage_complete,
            "errors": result.get("errors", []),
        }

    hook_coverage = scan.get("git_hook_config_coverage", "unavailable")
    if not isinstance(hook_coverage, str) or hook_coverage not in {
        "complete", "incomplete", "unavailable",
    }:
        hook_coverage = "unavailable"
    default_hook_reason = {
        "complete": "complete",
        "incomplete": "incomplete_unknown",
        "unavailable": "unavailable_unknown",
    }[hook_coverage]
    hook_reason_code = scan.get("git_hook_config_reason_code", default_hook_reason)
    if not isinstance(hook_reason_code, str) or hook_reason_code not in SAFE_GIT_HOOK_REASON_CODES:
        hook_reason_code = "unavailable_unknown"
    hook_diagnostics: list[dict[str, str]] = []
    raw_hook_diagnostics = scan.get("git_hook_config_diagnostics")
    if isinstance(raw_hook_diagnostics, list):
        for item in raw_hook_diagnostics[:8]:
            if not isinstance(item, dict):
                continue
            source = item.get("source")
            outcome = item.get("outcome")
            syntax_category = item.get("syntax_category")
            if (
                isinstance(source, str) and source in SAFE_GIT_HOOK_CONFIG_SOURCES
                and isinstance(outcome, str) and outcome in SAFE_GIT_HOOK_CONFIG_OUTCOMES
                and isinstance(syntax_category, str)
                and syntax_category in SAFE_GIT_HOOK_SYNTAX_CATEGORIES
            ):
                safe_item = {
                    "source": source, "outcome": outcome,
                    "syntax_category": syntax_category,
                }
                if safe_item not in hook_diagnostics:
                    hook_diagnostics.append(safe_item)
    snapshot_failure_reason = scan.get("snapshot_failure_reason")
    if snapshot_failure_reason not in SAFE_SNAPSHOT_FAILURE_REASONS:
        snapshot_failure_reason = None
    snapshot_failure_category = scan.get("snapshot_failure_category")
    if snapshot_failure_category not in SAFE_SNAPSHOT_ERROR_CATEGORIES:
        snapshot_failure_category = None

    report = {
        "repository": scan.get("repository"),
        "repository_content_hash": scan.get("repository_content_hash"),
        "scanner_status": scanner_status,
        "git_hook_config_coverage": hook_coverage,
        "git_hook_config_reason_code": hook_reason_code,
        "git_hook_config_diagnostics": hook_diagnostics,
        "snapshot_failure_reason": snapshot_failure_reason,
        "snapshot_failure_category": snapshot_failure_category,
        "git_hook_findings": scan.get("git_hook_findings", []) or [],
        "git_hook_config_fingerprint": scan.get("git_hook_config_fingerprint"),
        "malware_findings": malware_findings,
        "malware_skip_diagnostics": _safe_malware_skip_diagnostics(malware),
        "security_findings": findings[len(malware_findings):],
        "findings": findings,
        "scanner_errors": {
            name: status["errors"] for name, status in scanner_status.items() if status["errors"]
        },
        "coverage_complete": scan.get("coverage_complete") is True,
        "coverage_limitations": [
            *(malware.get("limitations", []) or []),
            *((scan.get("security", {}) or {}).get("limitations", []) or []),
            *((scan.get("inventory", {}) or {}).get("limitations", []) or []),
        ],
        "repository_changed_during_scan": scan.get("repository_changed_during_scan", False),
        "scan_duration_seconds": scan.get("scan_duration_seconds", 0),
    }
    return redact_sensitive(report)


def render_json(report: dict[str, Any]) -> str:
    return json.dumps(redact_sensitive(report), indent=2, sort_keys=True)


def render_terminal(report: dict[str, Any]) -> str:
    lines = [
        "LinuxSecMonitor repository security report",
        f"Repository: {report.get('repository')}",
        f"Content hash: {report.get('repository_content_hash')}",
        f"Coverage complete: {report.get('coverage_complete')}",
        f"Scan duration: {report.get('scan_duration_seconds')} seconds",
    ]
    for finding in report.get("findings", []):
        location = finding.get("path", "")
        if finding.get("line_number") is not None:
            location += f":{finding['line_number']}"
        lines.append(f"- [{finding.get('severity', 'LOW')}] {finding.get('kind')}: {location}")
    for error in report.get("scanner_errors", {}).values():
        lines.extend(f"ERROR: {item}" for item in error)
    if report.get("repository_changed_during_scan"):
        lines.append("BLOCKED: repository content changed during scanning")
    return "\n".join(lines)
