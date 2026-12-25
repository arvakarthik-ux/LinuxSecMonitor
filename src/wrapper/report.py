"""Unified, redacted repository security reports."""

from __future__ import annotations

import json
import re
import unicodedata
from typing import Any

from scanner.repository_malware_scanner import MAX_REPORTED_SKIP_SIZE_BYTES

SECRET_PATTERNS = (
    re.compile(r"(?i)\b(api[_-]?key|token|password|secret|authorization|cookie)\b\s*[:=]\s*[\"']?[^\s\"',;]+"),
    re.compile(r"(?i)\b(BEARER\s+)[A-Za-z0-9._~+/=-]+"),
    re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
)

SAFE_SCANNER_REASON_CODES = {
    "timeout", "scanner_error", "invalid_result", "incomplete_coverage",
    "repository_changed", "snapshot_error", "scan_lock_error", "file_limit",
    "entry_limit", "size_limit", "scanner_limit", "time_limit", "filesystem_read_error",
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
MAX_MALWARE_DIAGNOSTIC_MESSAGES = 8
MAX_MALWARE_DIAGNOSTIC_MESSAGE_CHARS = 1024
SAFE_MALWARE_SKIP_REASONS = {
    "clamav_scan_limit", "individual_file_size_limit", "total_size_limit",
    "copy_size_limit", "read_size_limit", "invalid_file_size",
    "file_changed_or_limit_reached",
    "encrypted_archive_content", "symlink", "non_regular_entry",
    "file_count_limit", "directory_count_limit", "staging_time_limit",
    "entry_stat_error", "directory_changed", "directory_open_error",
    "directory_read_error", "directory_check_error", "file_open_error",
    "file_changed", "file_read_or_stage_error",
}
SAFE_CLAMAV_ALERT_CODES = {
    "heuristics_limits_exceeded", "exceeds_max", "limit_exceeded",
}
SAFE_MALWARE_STATUSES = {"detected", "no_detection", "incomplete", "unavailable", "error"}
MALWARE_ABSOLUTE_PATH = re.compile(r"(?<![\w:])/(?:[^/\s,:;]+/)*[^/\s,:;]+")
MALWARE_RELATIVE_PATH = re.compile(r"(?<![\w:])(?:[^/\s:]+/)+[^/\s:]+")


def _scrub_malware_message(value: str) -> str:
    """Keep scanner messages useful without leaking host paths or terminal controls."""
    scrubbed = redact_sensitive(value)
    scrubbed = MALWARE_ABSOLUTE_PATH.sub("[absolute path]", scrubbed)
    scrubbed = MALWARE_RELATIVE_PATH.sub("[relative path]", scrubbed)
    return "".join(
        char if char.isprintable() else f"\\u{ord(char):04x}"
        for char in scrubbed
    )


def _safe_malware_messages(value: object) -> tuple[list[str], int, int]:
    """Bound scanner-authored diagnostics and report omitted/truncated counts."""
    if not isinstance(value, list):
        return [], 0, 0
    messages: list[str] = []
    truncated = 0
    for item in value[:MAX_MALWARE_DIAGNOSTIC_MESSAGES]:
        if not isinstance(item, str):
            continue
        item = _scrub_malware_message(item)
        if len(item) > MAX_MALWARE_DIAGNOSTIC_MESSAGE_CHARS:
            item = item[:MAX_MALWARE_DIAGNOSTIC_MESSAGE_CHARS]
            truncated += 1
        messages.append(item)
    omitted = max(0, len(value) - len(messages))
    return messages, omitted, truncated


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


def _safe_malware_skip_diagnostics(malware: dict[str, Any]) -> list[dict[str, object]]:
    """Expose bounded relative paths, fixed skip reasons, and safe size metadata."""
    raw = malware.get("skipped_entry_details")
    if not isinstance(raw, list):
        return []
    safe: list[dict[str, object]] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        path, reason = item.get("path"), item.get("reason")
        if (
            not isinstance(path, str) or not path or len(path) > MAX_MALWARE_SKIP_PATH_CHARS
            or path.startswith("/") or "\\" in path
            or any(not char.isprintable() for char in path)
            or any(part in {"", ".", ".."} for part in path.split("/"))
            or not isinstance(reason, str) or reason not in SAFE_MALWARE_SKIP_REASONS
        ):
            continue
        entry = {"path": path, "reason": reason}
        alert_code = item.get("alert_code")
        if (
            reason == "clamav_scan_limit"
            and isinstance(alert_code, str)
            and alert_code in SAFE_CLAMAV_ALERT_CODES
        ):
            entry["alert_code"] = alert_code
        size_bytes = item.get("size_bytes")
        if (
            type(size_bytes) is int
            and 0 <= size_bytes <= MAX_REPORTED_SKIP_SIZE_BYTES
        ):
            entry["size_bytes"] = size_bytes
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
            "context": item.get("context"),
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
        stage_status = result.get("status", "error")
        if name == "malware" and (
            not isinstance(stage_status, str) or stage_status not in SAFE_MALWARE_STATUSES
        ):
            stage_status = "error"
        stage_errors = result.get("errors", [])
        if name == "malware":
            stage_errors = _safe_malware_messages(stage_errors)[0]
        scanner_status[name] = {
            "status": stage_status,
            "reason_code": reason_code,
            "coverage_complete": stage_complete,
            "errors": stage_errors,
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

    inventory_result = scan.get("inventory", {}) or {}
    malware_result = scan.get("malware", {}) or {}
    inventory_summary = {
        key: inventory_result.get(key)
        for key in ("files_observed", "files_scanned", "files_skipped")
        if type(inventory_result.get(key)) is int and inventory_result.get(key) >= 0
    }
    malware_summary = {
        key: malware_result.get(key)
        for key in ("files_scanned", "entries_skipped")
        if type(malware_result.get(key)) is int and malware_result.get(key) >= 0
    }
    malware_diagnostic = None
    malware_limitations = _safe_malware_messages(malware.get("limitations"))[0]
    if scan.get("coverage_complete") is not True:
        status = malware.get("status")
        if not isinstance(status, str) or status not in SAFE_MALWARE_STATUSES:
            status = "error"
        errors, errors_omitted, errors_truncated = _safe_malware_messages(
            malware.get("errors"),
        )
        limitations, limitations_omitted, limitations_truncated = _safe_malware_messages(
            malware.get("limitations"),
        )
        raw_skipped = malware.get("skipped_entry_details")
        safe_skipped = _safe_malware_skip_diagnostics(malware)
        raw_skipped_count = len(raw_skipped) if isinstance(raw_skipped, list) else 0
        reported_omitted = malware.get("skipped_entry_details_omitted", 0)
        if type(reported_omitted) is not int or reported_omitted < 0:
            reported_omitted = 0
        reason_code = scanner_status["malware"]["reason_code"]
        exit_status = malware.get("clamav_exit_status")
        malware_diagnostic = {
            "status": status,
            "reason_code": reason_code,
            "coverage_complete": malware.get("coverage_complete") is True,
            "errors": errors,
            "errors_omitted": errors_omitted,
            "errors_truncated": errors_truncated,
            "limitations": limitations,
            "limitations_omitted": limitations_omitted,
            "limitations_truncated": limitations_truncated,
            "skipped_entry_details": safe_skipped,
            "skipped_entry_details_omitted": reported_omitted,
            "skipped_entry_details_report_omitted": max(
                0, raw_skipped_count - len(safe_skipped),
            ),
            "clamav_exit_status": (
                exit_status if type(exit_status) is int and -255 <= exit_status <= 255 else None
            ),
        }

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
        "malware_skip_diagnostics": (
            [] if scan.get("coverage_complete") is True
            else _safe_malware_skip_diagnostics(malware)
        ),
        "malware_diagnostic": malware_diagnostic,
        "security_findings": findings[len(malware_findings):],
        "findings": findings,
        "scanner_errors": {
            name: status["errors"] for name, status in scanner_status.items() if status["errors"]
        },
        "coverage_complete": scan.get("coverage_complete") is True,
        "coverage_limitations": [
            *malware_limitations,
            *((scan.get("security", {}) or {}).get("limitations", []) or []),
            *((scan.get("inventory", {}) or {}).get("limitations", []) or []),
        ],
        "repository_changed_during_scan": scan.get("repository_changed_during_scan", False),
        "scan_duration_seconds": scan.get("scan_duration_seconds", 0),
        "inventory_summary": inventory_summary,
        "malware_summary": malware_summary,
    }
    return redact_sensitive(report)


def render_json(report: dict[str, Any]) -> str:
    return json.dumps(redact_sensitive(report), indent=2, sort_keys=True)


def render_terminal(report: dict[str, Any], *, width: int = 96) -> str:
    from scanner.signature_info import freshness_warning, signature_info

    signatures = signature_info()
    inventory = report.get("inventory_summary", {})
    malware = report.get("malware_summary", {})
    inventory = inventory if isinstance(inventory, dict) else {}
    malware = malware if isinstance(malware, dict) else {}

    def count(value: object) -> str:
        return str(value) if type(value) is int and value >= 0 else "unavailable"

    malware_findings = report.get("malware_findings")
    malware_findings = malware_findings if isinstance(malware_findings, list) else None
    diagnostic = report.get("malware_diagnostic")
    security_findings = report.get("security_findings")
    if not isinstance(security_findings, list):
        security_findings = [
            item for item in report.get("findings", [])
            if isinstance(item, dict) and item.get("kind") != "confirmed_malware"
        ] if isinstance(report.get("findings"), list) else None

    lines = [
        "LinuxSecMonitor - Repository Scan Report",
        f"Repository: {report.get('repository')}",
        "Files discovered: " + count(inventory.get("files_observed")),
        "Files scanned: inventory " + count(inventory.get("files_scanned"))
        + "; ClamAV " + count(malware.get("files_scanned")),
        "Files skipped: inventory " + count(inventory.get("files_skipped"))
        + "; ClamAV entries " + count(malware.get("entries_skipped")),
        "Malware detected: " + (
            "detected; count unavailable"
            if isinstance(diagnostic, dict) and diagnostic.get("status") == "detected"
            and not malware_findings
            else str(len(malware_findings)) if malware_findings is not None
            else "unavailable"
        ),
        "Security findings: " + (
            str(len(security_findings)) if security_findings is not None else "unavailable"
        ),
        "Scan coverage: " + (
            "complete" if report.get("coverage_complete") is True
            else "incomplete" if report.get("coverage_complete") is False
            else "unknown"
        ),
    ]
    if security_findings == []:
        lines.append("Security details: none")
    elif isinstance(security_findings, list):
        for finding in security_findings:
            if not isinstance(finding, dict):
                continue
            location = finding.get("path") or "location unavailable"
            if finding.get("line_number") is not None:
                location += f":{finding['line_number']}"
            lines.append(
                f"  [{finding.get('severity', 'LOW')}] "
                f"{finding.get('kind', 'security finding')}: {location}"
            )

    scanner_errors: list[str] = []
    scanner_errors_omitted = 0
    scanner_errors_truncated = 0
    raw_errors = report.get("scanner_errors", {})
    if isinstance(raw_errors, dict):
        for name, errors in raw_errors.items():
            if name == "malware" and isinstance(report.get("malware_diagnostic"), dict):
                continue
            if isinstance(errors, list):
                safe_errors, omitted, truncated = _safe_malware_messages(errors)
                scanner_errors.extend(f"{name}: {item}" for item in safe_errors)
                scanner_errors_omitted += omitted
                scanner_errors_truncated += truncated
    malware_detected = bool(malware_findings) or (
        isinstance(diagnostic, dict) and diagnostic.get("status") == "detected"
    )
    if isinstance(diagnostic, dict):
        safe_errors, _, _ = _safe_malware_messages(diagnostic.get("errors"))
        scanner_errors.extend(f"malware: {item}" for item in safe_errors)
    if scanner_errors:
        lines.append("Scanner errors: " + scanner_errors[0])
        lines.extend("  " + item for item in scanner_errors[1:])
        if scanner_errors_omitted:
            lines.append(f"  Additional scanner errors omitted: {scanner_errors_omitted}")
        if scanner_errors_truncated:
            lines.append(f"  Scanner errors truncated: {scanner_errors_truncated}")
    else:
        lines.append("Scanner errors: none")

    raw_limitations = report.get("coverage_limitations", [])
    limitation_values = list(raw_limitations) if isinstance(raw_limitations, list) else []
    if isinstance(diagnostic, dict):
        limitation_values.extend(
            diagnostic.get("limitations", [])
            if isinstance(diagnostic.get("limitations"), list) else []
        )
    stage_status = report.get("scanner_status")
    if isinstance(stage_status, dict):
        for name in ("inventory", "malware", "security"):
            stage = stage_status.get(name)
            if isinstance(stage, dict) and stage.get("coverage_complete") is not True:
                reason = stage.get("reason_code")
                if not isinstance(reason, str) or reason not in SAFE_SCANNER_REASON_CODES:
                    reason = "incomplete_coverage"
                limitation_values.append(f"{name} coverage incomplete (reason={reason})")
    safe_limitations, _, _ = _safe_malware_messages(limitation_values)
    safe_limitations = list(dict.fromkeys(safe_limitations))
    if safe_limitations:
        lines.append("Limitations: " + safe_limitations[0])
        lines.extend("  " + item for item in safe_limitations[1:])
    else:
        lines.append("Limitations: none")

    if report.get("allowlisted") is True:
        digest = report.get("allowlisted_hash")
        short_digest = digest[7:19] if isinstance(digest, str) and digest.startswith("sha256:") else "unknown"
        lines.append(f"✓ Previously reviewed (hash: {short_digest}...)")
        suppressed = report.get("suppressed_security_findings")
        if isinstance(suppressed, list):
            lines.append(f"Previously reviewed heuristic findings suppressed: {len(suppressed)}")
    if report.get("allowlist_unavailable") is True:
        lines.append("Allowlist unavailable; heuristic findings were not suppressed.")
    if isinstance(diagnostic, dict):
        status = diagnostic.get("status")
        if not isinstance(status, str) or status not in SAFE_MALWARE_STATUSES:
            status = "error"
        reason_code = diagnostic.get("reason_code")
        if not isinstance(reason_code, str) or reason_code not in SAFE_SCANNER_REASON_CODES:
            reason_code = "incomplete_coverage"
        coverage = diagnostic.get("coverage_complete")
        coverage_text = "complete" if coverage is True else "incomplete" if coverage is False else "unknown"
        lines.append(
            "Malware scan diagnostic: "
            f"status={status}; reason={reason_code}; coverage={coverage_text}"
        )
        exit_status = diagnostic.get("clamav_exit_status")
        if type(exit_status) is int and -255 <= exit_status <= 255:
            lines.append(f"ClamAV exit status: {exit_status}")

        for field, label in (("errors", "error"), ("limitations", "limitation")):
            messages, omitted, truncated = _safe_malware_messages(diagnostic.get(field))
            reported_omitted = diagnostic.get(f"{field}_omitted")
            reported_truncated = diagnostic.get(f"{field}_truncated")
            if type(reported_omitted) is int and 0 <= reported_omitted <= 1_000_000:
                omitted = reported_omitted
            if type(reported_truncated) is int and 0 <= reported_truncated <= 1_000_000:
                truncated = reported_truncated
            for message in messages:
                lines.append(f"Malware scan {label}: {message}")
            if omitted:
                lines.append(f"Malware scan {label}s omitted: {omitted}")
            if truncated:
                lines.append(f"Malware scan {label}s truncated: {truncated}")
        for key, label in (
            ("skipped_entry_details_omitted", "scanner omitted"),
            ("skipped_entry_details_report_omitted", "report omitted"),
        ):
            count = diagnostic.get(key)
            if type(count) is int and count > 0:
                lines.append(f"Malware skip details {label}: {count}")
    skip_diagnostics = report.get("malware_skip_diagnostics")
    safe_skip_diagnostics = _safe_malware_skip_diagnostics({
        "skipped_entry_details": skip_diagnostics,
    })
    if safe_skip_diagnostics:
        lines.append("Malware skip diagnostics:")
        for item in safe_skip_diagnostics:
            path = item.get("path")
            reason = item.get("reason")
            if not isinstance(path, str) or not isinstance(reason, str):
                continue
            safe_path = "".join(
                char if char.isprintable()
                else char.encode("unicode_escape").decode("ascii")
                for char in path
            )
            line = f"  {safe_path}: {reason}"
            alert_code = item.get("alert_code")
            if isinstance(alert_code, str) and alert_code in SAFE_CLAMAV_ALERT_CODES:
                line += f" ({alert_code})"
            size_bytes = item.get("size_bytes")
            if type(size_bytes) is int and 0 <= size_bytes <= MAX_REPORTED_SKIP_SIZE_BYTES:
                line += f"; observed size: {size_bytes} bytes"
            lines.append(line)
    warning = freshness_warning(signatures)
    if warning:
        lines.append(warning)
    if report.get("coverage_complete") is not True:
        assessment = "INCOMPLETE — no safety conclusion"
    elif malware_detected:
        assessment = "MALWARE DETECTED — do not continue"
    elif scanner_errors:
        assessment = "BLOCKED — scanner errors prevent a clean assessment"
    elif report.get("allowlisted") is True:
        assessment = "REVIEWED EXCEPTION — heuristic findings were previously reviewed; this is not a safety guarantee"
    elif report.get("security_findings"):
        assessment = "REVIEW REQUIRED — security findings are present"
    else:
        assessment = "SAFE — no known malware detection; this is not a safety guarantee"
    lines.append(f"Overall result: {assessment}")
    for finding in malware_findings or []:
        name = finding.get("name", "unknown")
        path = finding.get("path", "unknown")
        lines.extend((
            f"CONFIRMED MALWARE: {name}",
            "  What is it? A ClamAV signature match for a known malware pattern.",
            "  What can it do? The scanner does not establish this sample's behavior.",
            "  How is it harmful? Unknown from the available detection information.",
            f"  Affected file: {path}",
            "  Severity: Critical.",
            "  Recommended action: Do not run or install this repository content.",
            "  RECOMMENDATION: STOP AND DELETE THE CLONED REPOSITORY.",
        ))
    if malware_detected and not malware_findings:
        lines.extend((
            "CONFIRMED MALWARE: detection details unavailable.",
            "  RECOMMENDATION: STOP AND DELETE THE CLONED REPOSITORY.",
        ))
    if report.get("repository_changed_during_scan"):
        lines.append("BLOCKED: repository content changed during scanning")
    return _format_terminal_box(lines, width=width)


def _display_width(value: str) -> int:
    """Measure terminal cells without counting combining characters twice."""
    width = 0
    for character in value:
        if unicodedata.combining(character):
            continue
        width += 2 if unicodedata.east_asian_width(character) in {"W", "F"} else 1
    return width


def _wrap_terminal_line(value: str, width: int) -> list[str]:
    """Wrap one report row to a fixed number of terminal cells."""
    if not value:
        return [""]
    rows: list[str] = []
    remaining = value
    while _display_width(remaining) > width:
        cells = 0
        split_at = 0
        last_space = 0
        for index, character in enumerate(remaining):
            character_width = (
                0 if unicodedata.combining(character)
                else 2 if unicodedata.east_asian_width(character) in {"W", "F"}
                else 1
            )
            if cells + character_width > width:
                break
            cells += character_width
            split_at = index + 1
            if character.isspace():
                last_space = split_at
        boundary = last_space if last_space else split_at
        if boundary <= 0:
            boundary = 1
        row = remaining[:boundary].rstrip()
        rows.append(row)
        remaining = remaining[boundary:].lstrip()
    rows.append(remaining)
    return rows


def _format_terminal_box(lines: list[str], *, width: int = 96) -> str:
    """Wrap report rows into a box whose borders fit a terminal width."""
    width = max(20, min(160, int(width)))
    inner_width = width - 4
    rows: list[str] = []
    for line in lines:
        rows.extend(_wrap_terminal_line(str(line), inner_width))
    border = "+" + "-" * (width - 2) + "+"
    return "\n".join((
        border,
        *("| " + row + " " * (inner_width - _display_width(row)) + " |" for row in rows),
        border,
    ))
