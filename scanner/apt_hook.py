"""Fail-closed parser and runner for APT's Pre-Install-Pkgs v3 hook."""

from __future__ import annotations

import os
import hashlib
import json
import re
import select
import shlex
import stat
import sys
import unicodedata
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import BinaryIO, Callable, TextIO

from scanner.malware_scanner import MAX_PACKAGE_BYTES, MalwareAssessment, scan_deb
from scanner.policy import DEFAULT_POLICY_PATH, PolicyError, load_policy
from scanner.content_cache import ContentScanCache, DEFAULT_CACHE_DIR, ContentCacheError
from scanner.signature_info import signature_info
from scanner.package_scanner import Package
from scanner.system_info import collect_system_info
from scanner.vulnerability_assessment import assess_packages

MAX_PROTOCOL_BYTES = 8 * 1024 * 1024
MAX_PROTOCOL_LINE_BYTES = 64 * 1024
MAX_ACTIONS = 10_000
_PACKAGE_NAME = re.compile(r"^[a-z0-9][a-z0-9+.-]+$")
_CONFIG_KEY = re.compile(r"^(?:[A-Za-z0-9_.:+/-]|%[0-9A-Fa-f]{2})+$")
_MULTIARCH = {"same", "foreign", "allowed", "none", "no"}
_SPECIAL_ACTIONS = {"**CONFIGURE**", "**REMOVE**"}
_ASSESSMENT_STATUSES = {"detected", "no_detection", "unavailable", "incomplete", "error"}
_VULNERABILITY_STATUSES = {
    "vulnerable", "fixed", "not_affected", "mixed", "no_known_match",
    "requires_review", "unsupported", "error",
}
_TRUSTED_SCANNER_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
APPROVAL_TIMEOUT_SECONDS = 300
_NO_APPROVAL_TERMINAL = object()


class _AutoApprovalTerminal:
    """Ask the hook to open /dev/tty after dropping privileges."""


_AUTO_APPROVAL_TERMINAL = _AutoApprovalTerminal()


class AptProtocolError(ValueError):
    """Raised when APT hook input is malformed or incomplete."""


@dataclass(frozen=True)
class AptPackageAction:
    """One validated APT package action and its optional archive path."""

    package_name: str
    action: str
    archive_path: str | None
    target_version: str | None = None
    target_architecture: str | None = None
    target_multiarch: str | None = None


@dataclass(frozen=True)
class AptTransaction:
    """Validated protocol configuration and package action records."""

    configuration: tuple[tuple[str, str], ...]
    actions: tuple[AptPackageAction, ...]


@dataclass(frozen=True)
class _FileIdentity:
    device: int
    inode: int
    size: int
    mtime_ns: int
    ctime_ns: int

    @classmethod
    def from_stat(cls, result: os.stat_result) -> "_FileIdentity":
        return cls(
            result.st_dev, result.st_ino, result.st_size,
            getattr(result, "st_mtime_ns", int(result.st_mtime * 1e9)),
            getattr(result, "st_ctime_ns", int(result.st_ctime * 1e9)),
        )


def _line_text(raw: bytes) -> str:
    """Decode protocol bytes without losing valid filesystem path bytes."""
    return raw.decode("utf-8", errors="surrogateescape")


def _has_control(value: str) -> bool:
    return any(unicodedata.category(character) == "Cc" for character in value)


def _valid_percent_encoding(value: str) -> bool:
    index = 0
    while index < len(value):
        if value[index] == "%":
            if index + 2 >= len(value) or not re.fullmatch(
                r"[0-9A-Fa-f]{2}", value[index + 1:index + 3],
            ):
                return False
            index += 3
        else:
            index += 1
    return True


def _validate_package_action(line: str) -> AptPackageAction:
    fields = line.split(maxsplit=8)
    if len(fields) != 9:
        raise AptProtocolError("package action record must contain nine fields")
    name, old_version, old_arch, old_multiarch, direction, new_version, new_arch, new_multiarch, action = fields
    if not _PACKAGE_NAME.fullmatch(name):
        raise AptProtocolError("package action has an invalid package name")
    if direction not in {"<", ">", "="}:
        raise AptProtocolError("package action has an invalid version direction")
    for version in (old_version, new_version):
        if not version or _has_control(version):
            raise AptProtocolError("package action has an invalid version field")
    for architecture in (old_arch, new_arch):
        if not architecture or _has_control(architecture):
            raise AptProtocolError("package action has an invalid architecture field")
        if architecture != "-" and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]*", architecture):
            raise AptProtocolError("package action has a malformed architecture")
    if old_multiarch not in _MULTIARCH or new_multiarch not in _MULTIARCH:
        raise AptProtocolError("package action has an unsupported Multi-Arch value")
    if (old_version == "-") != (old_arch == "-"):
        raise AptProtocolError("missing old version and architecture fields disagree")
    if (new_version == "-") != (new_arch == "-"):
        raise AptProtocolError("missing new version and architecture fields disagree")
    if old_version == "-" and new_version == "-":
        raise AptProtocolError("package action has neither an old nor a new version")
    if old_version == "-" and direction != "<":
        raise AptProtocolError("new package action has an inconsistent version direction")
    if new_version == "-" and direction != ">":
        raise AptProtocolError("removed package action has an inconsistent version direction")
    if old_version == "-" and old_multiarch not in {"none", "no"}:
        raise AptProtocolError("missing old version has an inconsistent Multi-Arch value")
    if new_version == "-" and new_multiarch not in {"none", "no"}:
        raise AptProtocolError("missing new version has an inconsistent Multi-Arch value")
    if not action or _has_control(action):
        raise AptProtocolError("package action has an invalid action field")
    if action in _SPECIAL_ACTIONS:
        if action == "**REMOVE**" and new_version != "-":
            raise AptProtocolError("remove action unexpectedly contains a new package version")
        if action == "**CONFIGURE**" and new_version == "-":
            raise AptProtocolError("configure action is missing its target package version")
        return AptPackageAction(
            name,
            action,
            None,
            None if new_version == "-" else new_version,
            None if new_arch == "-" else new_arch,
            None if new_version == "-" else new_multiarch,
        )
    if action.startswith("**") or not action.startswith("/"):
        raise AptProtocolError("package action is neither a known operation nor an absolute archive path")
    if new_version == "-":
        raise AptProtocolError("archive action is missing its target package version")
    archive = PurePosixPath(action)
    if ".." in archive.parts or archive.suffix != ".deb":
        raise AptProtocolError("archive path is unsafe or is not a .deb file")
    return AptPackageAction(
        name, action, action, new_version, new_arch, new_multiarch,
    )


def parse_pre_install_v3(data: bytes | str) -> AptTransaction:
    """Parse and validate the complete APT pre-install protocol v3 stream."""
    if isinstance(data, bytes):
        if len(data) > MAX_PROTOCOL_BYTES:
            raise AptProtocolError("APT protocol input exceeds the size limit")
        raw_lines = data.split(b"\n")
        if any(len(line) > MAX_PROTOCOL_LINE_BYTES for line in raw_lines):
            raise AptProtocolError("APT protocol contains an oversized record")
        if b"\r" in data or b"\x00" in data:
            raise AptProtocolError("APT protocol contains an invalid control byte")
        text = _line_text(data)
    else:
        encoded = data.encode("utf-8", errors="surrogateescape")
        if len(encoded) > MAX_PROTOCOL_BYTES:
            raise AptProtocolError("APT protocol input exceeds the size limit")
        if any(len(line.encode("utf-8", errors="surrogateescape")) > MAX_PROTOCOL_LINE_BYTES
               for line in data.split("\n")):
            raise AptProtocolError("APT protocol contains an oversized record")
        if "\r" in data or "\x00" in data:
            raise AptProtocolError("APT protocol contains an invalid control character")
        text = data

    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if not lines or lines[0] != "VERSION 3":
        raise AptProtocolError("APT hook requires the exact VERSION 3 header")
    try:
        separator = lines.index("", 1)
    except ValueError as exc:
        raise AptProtocolError("APT configuration section is missing its blank-line terminator") from exc

    configuration: list[tuple[str, str]] = []
    for line in lines[1:separator]:
        key, marker, value = line.partition("=")
        if marker != "=" or not _CONFIG_KEY.fullmatch(key):
            raise AptProtocolError("APT configuration record is malformed")
        if not _valid_percent_encoding(key) or not _valid_percent_encoding(value):
            raise AptProtocolError("APT configuration record has invalid percent encoding")
        if _has_control(value):
            raise AptProtocolError("APT configuration record contains a control character")
        configuration.append((key, value))
    native_architectures = [
        value for key, value in configuration if key == "APT::Architecture"
    ]
    if len(native_architectures) != 1 or not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9-]*", native_architectures[0],
    ):
        raise AptProtocolError("APT configuration must contain one valid native architecture")

    action_lines = lines[separator + 1:]
    if not action_lines:
        raise AptProtocolError("APT transaction contains no package action records")
    if len(action_lines) > MAX_ACTIONS:
        raise AptProtocolError("APT transaction exceeds the package action limit")
    actions = tuple(_validate_package_action(line) for line in action_lines)

    archive_paths = [item.archive_path for item in actions if item.archive_path is not None]
    if len(archive_paths) != len(set(archive_paths)):
        raise AptProtocolError("APT transaction contains a duplicate archive path")
    return AptTransaction(tuple(configuration), actions)


def _read_protocol(stream: BinaryIO) -> bytes:
    """Read a bounded protocol stream through EOF, rejecting truncation by size."""
    data = stream.read(MAX_PROTOCOL_BYTES + 1)
    if len(data) > MAX_PROTOCOL_BYTES:
        raise AptProtocolError("APT protocol input exceeds the size limit")
    return data


def _safe_archive_path(raw_path: str) -> tuple[Path, _FileIdentity]:
    """Open and validate an archive without following symlinks or traversals."""
    candidate = Path(raw_path)
    if not candidate.is_absolute() or ".." in candidate.parts:
        raise OSError("APT archive path must be absolute and cannot contain parent traversal")
    if candidate.suffix != ".deb":
        raise OSError("APT archive path does not have a .deb suffix")
    try:
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise OSError(f"APT archive does not exist or cannot be resolved: {exc}") from exc
    if resolved != candidate:
        raise OSError("APT archive path or one of its parent directories is a symlink")

    try:
        path_info = candidate.lstat()
    except OSError as exc:
        raise OSError(f"APT archive cannot be inspected: {exc}") from exc
    if stat.S_ISLNK(path_info.st_mode):
        raise OSError("APT archive path is a symlink")
    if not stat.S_ISREG(path_info.st_mode):
        raise OSError("APT archive is not a regular file")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(candidate, flags)
    except OSError as exc:
        raise OSError(f"APT archive cannot be opened safely: {exc}") from exc
    try:
        result = os.fstat(descriptor)
        if not stat.S_ISREG(result.st_mode):
            raise OSError("APT archive is not a regular file")
        if result.st_size < 0 or result.st_size > MAX_PACKAGE_BYTES:
            raise OSError("APT archive exceeds the package size limit")
        identity = _FileIdentity.from_stat(result)
        if os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0:
            _require_root_protected_path(candidate)
        return resolved, identity
    finally:
        os.close(descriptor)


def _require_root_protected_path(path: Path) -> None:
    """Reject root-run APT inputs that an unprivileged user can replace."""
    chain = [*reversed(path.parents), path]
    for item in chain:
        info = item.lstat()
        if stat.S_ISLNK(info.st_mode):
            raise OSError("APT archive path contains a symbolic link")
        if info.st_uid != 0:
            raise OSError("APT archive path is not owned by root and could be replaced")
        writable_by_others = info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
        sticky_directory = stat.S_ISDIR(info.st_mode) and bool(info.st_mode & stat.S_ISVTX)
        if writable_by_others and not sticky_directory:
            raise OSError("APT archive path is writable by other users and could be replaced")
        if item != path and not stat.S_ISDIR(info.st_mode):
            raise OSError("APT archive parent component is not a directory")


def _identity_at_path(path: Path) -> _FileIdentity:
    result = path.stat(follow_symlinks=False)
    if not stat.S_ISREG(result.st_mode):
        raise OSError("APT archive changed to a non-regular file during scanning")
    return _FileIdentity.from_stat(result)


def _sha256_verified(path: Path, expected: _FileIdentity) -> str:
    """Hash a validated archive through a no-follow descriptor and recheck it."""
    descriptor = os.open(
        path,
        os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
    )
    digest = hashlib.sha256()
    with os.fdopen(descriptor, "rb") as handle:
        before = _FileIdentity.from_stat(os.fstat(handle.fileno()))
        if before != expected or before.size > MAX_PACKAGE_BYTES:
            raise OSError("APT archive identity changed before hashing")
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
        after = _FileIdentity.from_stat(os.fstat(handle.fileno()))
    if after != expected or _identity_at_path(path) != expected:
        raise OSError("APT archive changed while hashing")
    return "sha256:" + digest.hexdigest()


def _terminal_safe(value: object) -> str:
    """Escape terminal controls in package metadata and scanner messages."""
    text = str(value)
    safe: list[str] = []
    for character in text:
        if unicodedata.category(character).startswith("C"):
            safe.extend(f"\\u{ord(character):04x}")
        else:
            safe.append(character)
    return "".join(safe)


def _render_assessment(package_path: str, result: dict[str, object]) -> str:
    from scanner.signature_info import freshness_warning, signature_info

    signatures = signature_info()
    lines = [f"Archive: {_terminal_safe(package_path)}"]
    package = result.get("package")
    if isinstance(package, dict):
        name = _terminal_safe(package.get("name", "unknown"))
        version = _terminal_safe(package.get("version", "unknown"))
        lines.append(f"Package: {name} {version}")
    lines.extend((
        f"Status: {_terminal_safe(result.get('status', 'error'))}",
        f"Scanner: {_terminal_safe(result.get('scanner', 'unknown'))}",
        f"Coverage complete: {'yes' if result.get('coverage_complete') is True else 'no'}",
        f"Signature version: {_terminal_safe(signatures.get('signature_version', 'unavailable'))}",
        f"Signature date: {_terminal_safe(signatures.get('signature_date') or 'unavailable')}",
        f"Engine version: {_terminal_safe(signatures.get('engine_version', 'unavailable'))}",
    ))
    if result.get("allowlisted") is True:
        digest = result.get("content_hash")
        short_digest = digest[7:19] if isinstance(digest, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", digest) else "unknown"
        lines.append(f"✓ Previously reviewed (hash: {short_digest}...)")
    if result.get("allowlist_unavailable") is True:
        lines.append("Allowlist unavailable; heuristic findings were not suppressed.")
    warning = freshness_warning(signatures)
    if warning:
        lines.append(_terminal_safe(warning))
    detections = result.get("detections", [])
    if isinstance(detections, list):
        for finding in detections:
            if isinstance(finding, dict):
                lines.append(
                    f"CONFIRMED MALWARE: {_terminal_safe(finding.get('name', 'unknown'))} "
                    f"at {_terminal_safe(finding.get('path', 'unknown'))}"
                )
                lines.extend((
                    f"  Affected file: {_terminal_safe(finding.get('path', 'unknown'))}",
                    "  What is it? A ClamAV signature match for a known malware pattern.",
                    "  What can it do? The scanner does not establish this sample's behavior.",
                    "  How is it harmful? Unknown from the available detection information.",
                    "  Severity: Critical.",
                    "  Recommended action: Do not install this package.",
                ))
    error = result.get("error")
    if error:
        lines.append(f"Error: {_terminal_safe(error)}")
    limitations = result.get("limitations", [])
    if isinstance(limitations, list):
        lines.extend(f"Coverage limitation: {_terminal_safe(item)}" for item in limitations)
    script_findings = result.get("maintainer_script_findings", [])
    if isinstance(script_findings, list) and script_findings:
        lines.append("Maintainer-script static review (heuristic; scripts were not executed):")
        for finding in script_findings:
            if not isinstance(finding, dict):
                continue
            location = _terminal_safe(finding.get("path", "unknown"))
            line_number = finding.get("line_number")
            if isinstance(line_number, int) and not isinstance(line_number, bool):
                location += f":{line_number}"
            lines.append(
                f"Review lead [{_terminal_safe(finding.get('severity', 'unknown'))}]: "
                f"{_terminal_safe(finding.get('rule_id', 'unknown'))} at {location}"
            )
            if finding.get("evidence"):
                lines.append(f"Evidence: {_terminal_safe(finding['evidence'])}")
            if finding.get("explanation"):
                lines.append(f"Explanation: {_terminal_safe(finding['explanation'])}")
        lines.append("Review leads are heuristic and are not confirmed malware detections.")
    return "\n".join(lines)


def _assess_transaction_vulnerabilities(
    results: list[tuple[str, dict[str, object], bool]],
) -> dict[str, object]:
    """Query the supported distro advisory source once for all transaction archives."""
    packages: list[Package] = []
    for _, result, _ in results:
        package_data = result.get("package")
        if not isinstance(package_data, dict):
            return {
                "assessment_status": "requires_review",
                "distribution": None,
                "release": None,
                "source": None,
                "error": "A scanned archive did not provide package identity for vulnerability assessment.",
                "packages": [],
                "advisory_context": {},
            }
        name, version = package_data.get("name"), package_data.get("version")
        if not isinstance(name, str) or not name.strip() or not isinstance(version, str) or not version.strip():
            return {
                "assessment_status": "requires_review",
                "distribution": None,
                "release": None,
                "source": None,
                "error": "A scanned archive has incomplete package identity for vulnerability assessment.",
                "packages": [],
                "advisory_context": {},
            }
        source_name = package_data.get("source_name")
        source_version = package_data.get("source_version")
        packages.append(Package(
            name,
            version,
            source_name if isinstance(source_name, str) and source_name.strip() else None,
            source_version if isinstance(source_version, str) and source_version.strip() else None,
        ))

    try:
        system = collect_system_info().to_dict()
        report = assess_packages(
            packages,
            system.get("distribution") if isinstance(system.get("distribution"), str) else None,
            system.get("distribution_version")
            if isinstance(system.get("distribution_version"), str) else None,
        )
        serializer = getattr(report, "to_dict", None)
        if not callable(serializer):
            raise ValueError("vulnerability assessor returned no report serializer")
        result = serializer()
        if not isinstance(result, dict):
            raise ValueError("vulnerability assessor returned a non-object report")
    except Exception as exc:
        return {
            "assessment_status": "error",
            "distribution": None,
            "release": None,
            "source": None,
            "error": f"Transaction vulnerability assessment failed ({type(exc).__name__}).",
            "packages": [],
            "advisory_context": {},
        }

    status = result.get("assessment_status")
    if status not in _VULNERABILITY_STATUSES:
        return {
            "assessment_status": "error",
            "distribution": result.get("distribution"),
            "release": result.get("release"),
            "source": result.get("source"),
            "error": "Vulnerability assessor returned an unknown assessment status.",
            "packages": [],
            "advisory_context": {},
        }
    return result


def _render_vulnerability_assessment(result: dict[str, object]) -> str:
    """Render bounded package/advisory details for the APT transaction prompt."""
    lines = [
        "Transaction vulnerability assessment:",
        f"Status: {_terminal_safe(result.get('assessment_status', 'error'))}",
        f"Distribution: {_terminal_safe(result.get('distribution') or 'unknown')}",
        f"Release: {_terminal_safe(result.get('release') or 'unknown')}",
        f"Advisory source: {_terminal_safe(result.get('source') or 'unavailable')}",
    ]
    error = result.get("error")
    if isinstance(error, str) and error:
        lines.append(f"Assessment detail: {_terminal_safe(error)}")
    packages = result.get("packages")
    if isinstance(packages, list):
        for package in packages[:20]:
            if not isinstance(package, dict):
                continue
            lines.append(
                "Package: "
                f"{_terminal_safe(package.get('package_name', 'unknown'))} "
                f"{_terminal_safe(package.get('installed_version', 'unknown'))} — "
                f"{_terminal_safe(package.get('assessment_status', 'requires_review'))}"
            )
            explanation = package.get("explanation")
            if isinstance(explanation, str) and explanation:
                lines.append(f"Assessment: {_terminal_safe(explanation)}")
            findings = package.get("findings")
            if isinstance(findings, list):
                for finding in findings[:20]:
                    if not isinstance(finding, dict):
                        continue
                    severity = finding.get("severity")
                    severity_text = f" [{_terminal_safe(severity)}]" if severity else ""
                    lines.append(
                        f"Advisory: {_terminal_safe(finding.get('advisory_id', 'unknown'))}"
                        f"{severity_text} — {_terminal_safe(finding.get('assessment_status', 'unknown'))}"
                    )
                    reference = finding.get("source_reference")
                    if isinstance(reference, str) and reference:
                        lines.append(f"Reference: {_terminal_safe(reference)}")
    lines.append("No matching advisory does not establish that a package is safe.")
    return "\n".join(lines)


def _render_transaction_review(
    results: list[tuple[str, dict[str, object], bool]],
    vulnerability: dict[str, object] | None = None,
) -> str:
    """Build the complete APT review shown inside the shared terminal menu."""
    from scanner.signature_info import freshness_warning, signature_info

    scanned = sum(
        1 for _, result, unchanged in results
        if unchanged is True
        and result.get("coverage_complete") is True
        and result.get("status") in {"detected", "no_detection"}
    )
    skipped = len(results) - scanned
    detections = sum(1 for _, result, _ in results if result.get("status") == "detected")
    signature_state = signature_info()
    lines = [
        "LinuxSecMonitor security review",
        "Operation: APT install",
        f"Packages discovered: {len(results)}",
        f"Packages scanned: {scanned}",
        f"Packages skipped or incomplete: {skipped}",
        f"Malware detections: {detections}",
        f"Scan coverage: {'complete' if skipped == 0 else 'incomplete'}",
        f"Signature version: {signature_state.get('signature_version') or 'unavailable'}",
        f"Signature date: {signature_state.get('signature_date') or 'unavailable'}",
        f"Engine version: {signature_state.get('engine_version') or 'unavailable'}",
    ]
    warning = freshness_warning(signature_state)
    if warning:
        lines.append(warning)
    if vulnerability is not None:
        status = vulnerability.get("assessment_status")
        if detections and skipped:
            assessment = "BLOCKED — malware detected and scan coverage is incomplete"
        elif detections:
            assessment = "MALWARE DETECTED — do not install"
        elif skipped:
            assessment = "INCOMPLETE — no safety conclusion"
        elif status in {"error", "requires_review"}:
            assessment = "INCOMPLETE — vulnerability assessment requires review"
        elif status in {"vulnerable", "mixed"}:
            assessment = "REVIEW REQUIRED — vulnerability findings are present"
        elif status == "unsupported":
            assessment = "LIMITED — vulnerability assessment is unsupported"
        elif all(
            result.get("status") == "no_detection"
            and not result.get("maintainer_script_findings", [])
            for _, result, _ in results
        ):
            assessment = "SAFE — no known malware detection; this is not a guarantee"
        else:
            assessment = "REVIEW REQUIRED — security findings are present"
        lines.append(f"Overall security assessment: {assessment}")
    lines.extend(_render_assessment(path, result) for path, result, _ in results)
    if vulnerability is not None:
        lines.append(_render_vulnerability_assessment(vulnerability))
    return "\n".join(lines)


def _render_delete_commands(
    results: list[tuple[str, dict[str, object], bool]],
) -> str:
    """Show commands for removing only archives scanned without identity changes."""
    paths = [
        f"/var/cache/apt/archives/{Path(path).name}"
        for path, result, unchanged in results
        if unchanged is True
        and result.get("coverage_complete") is True
        and result.get("status") in {"detected", "no_detection"}
    ]
    if not paths:
        return ""
    commands = " \\\n  ".join(shlex.quote(path) for path in paths)
    return (
        "To remove the successfully scanned packages from the APT cache, run:\n\n"
        f"  sudo rm -f -- {commands}\n\n"
    )


def _render_allowlist_commands(hashes: list[str]) -> str:
    """Return administrator commands; the APT hook never elevates or writes."""
    from scanner.allowlist import AllowlistError, remember_command
    valid = sorted({value for value in hashes if re.fullmatch(r"sha256:[0-9a-f]{64}", value)})
    if not valid:
        return ""
    commands = []
    for digest in valid:
        try:
            commands.append("  " + remember_command(digest))
        except AllowlistError:
            continue
    if not commands:
        return ""
    command_text = "\n".join(commands)
    return (
        "To remember this review, run one of these commands separately; each will request root authorization:\n"
        f"{command_text}\n"
    )


def _validated_assessment_dict(assessment: object) -> dict[str, object]:
    """Reject malformed scanner results before they can affect APT's decision."""
    serializer = getattr(assessment, "to_dict", None)
    if not callable(serializer):
        raise ValueError("scanner returned an assessment without a serializer")
    return _validated_assessment_result(serializer())


def _validated_assessment_result(result: object) -> dict[str, object]:
    """Validate a serialized scanner result, including a cache entry."""
    if not isinstance(result, dict):
        raise ValueError("scanner returned an assessment that is not an object")

    status = result.get("status")
    if status not in _ASSESSMENT_STATUSES:
        raise ValueError("scanner returned an unknown assessment status")
    scanner_name = result.get("scanner")
    if not isinstance(scanner_name, str) or not scanner_name.strip():
        raise ValueError("scanner returned an invalid scanner name")
    package = result.get("package")
    if status in {"detected", "no_detection"} and (
        not isinstance(package, dict)
        or any(not isinstance(package.get(key), str) or not package[key].strip()
               for key in ("name", "version"))
    ):
        raise ValueError("scanner returned a result without package identity")
    coverage_complete = result.get("coverage_complete")
    if not isinstance(coverage_complete, bool):
        raise ValueError("scanner returned an invalid coverage flag")
    detections = result.get("detections")
    if not isinstance(detections, list):
        raise ValueError("scanner returned an invalid detections list")
    for detection in detections:
        if not isinstance(detection, dict):
            raise ValueError("scanner returned a malformed detection")
        if any(
            not isinstance(detection.get(key), str) or not detection[key].strip()
            for key in ("name", "path")
        ):
            raise ValueError("scanner returned a detection without a name or path")

    error = result.get("error")
    if error is not None and not isinstance(error, str):
        raise ValueError("scanner returned a malformed error detail")
    limitations = result.get("limitations")
    if not isinstance(limitations, list) or any(
        not isinstance(item, str) for item in limitations
    ):
        raise ValueError("scanner returned malformed coverage limitations")

    script_findings = result.get("maintainer_script_findings", [])
    if not isinstance(script_findings, list):
        raise ValueError("scanner returned a malformed maintainer-script findings list")
    for finding in script_findings:
        if not isinstance(finding, dict):
            raise ValueError("scanner returned a malformed maintainer-script finding")
        if any(
            not isinstance(finding.get(key), str) or not finding[key].strip()
            for key in ("rule_id", "severity", "path", "evidence", "explanation")
        ):
            raise ValueError("scanner returned an incomplete maintainer-script finding")
        line_number = finding.get("line_number")
        if isinstance(line_number, bool) or not isinstance(line_number, int) or line_number < 1:
            raise ValueError("scanner returned a maintainer-script finding with an invalid line")

    if status == "no_detection":
        if not coverage_complete or detections or error or limitations:
            raise ValueError("scanner returned an inconsistent no_detection result")
    elif status == "detected":
        if not detections:
            raise ValueError("scanner returned detected status without detection evidence")
        if coverage_complete and (error or limitations):
            # Keep valid detections visible, but do not let contradictory
            # complete-coverage metadata lead to an approval prompt or allow.
            result["coverage_complete"] = False
    elif status in {"unavailable", "incomplete", "error"} and coverage_complete:
        raise ValueError(f"scanner returned {status} with complete coverage")
    return result


def _drop_to_apt_sandbox_user() -> None:
    """Irreversibly drop hook credentials before parsing untrusted archives."""
    if os.name != "posix" or not hasattr(os, "geteuid") or os.geteuid() != 0:
        return
    import pwd

    account = pwd.getpwnam("_apt")
    # setgid/setuid rather than only changing effective IDs also discards the
    # saved root IDs inherited by subprocesses such as dpkg-deb and clamscan.
    os.setgroups([account.pw_gid])
    os.setgid(account.pw_gid)
    os.setuid(account.pw_uid)
    if hasattr(os, "getresuid") and os.getresuid() != (
        account.pw_uid, account.pw_uid, account.pw_uid,
    ):
        raise OSError("could not permanently drop all root user IDs for archive scanning")
    if hasattr(os, "getresgid") and os.getresgid() != (
        account.pw_gid, account.pw_gid, account.pw_gid,
    ):
        raise OSError("could not permanently drop all root group IDs for archive scanning")


def _scan_with_trusted_path(
    scanner: Callable[[Path], MalwareAssessment], path: Path,
) -> MalwareAssessment:
    """Avoid resolving dpkg-deb or clamscan from an inherited untrusted PATH."""
    original_path = os.environ.get("PATH")
    os.environ["PATH"] = _TRUSTED_SCANNER_PATH
    try:
        return scanner(path)
    finally:
        if original_path is None:
            os.environ.pop("PATH", None)
        else:
            os.environ["PATH"] = original_path


def _show_blocked_menu(
    terminal: TextIO | BinaryIO | None | _AutoApprovalTerminal,
    *,
    report: str,
    reason: str,
    results: list[tuple[str, dict[str, object], bool]] | None = None,
) -> None:
    """Show the shared disabled-Continue review when a real TTY is present."""
    owns_terminal = False
    if terminal is _AUTO_APPROVAL_TERMINAL:
        try:
            terminal = open("/dev/tty", "r+b", buffering=0)
            owns_terminal = True
        except OSError:
            return
    if terminal is None or terminal is _NO_APPROVAL_TERMINAL:
        return
    try:
        from scanner.review import interactive_review
        if results is not None:
            report = f"{report}\n\n{_render_delete_commands(results)}"
        interactive_review(
            operation="APT install", target="APT transaction", report=report,
            continue_enabled=False, blocked_reason=reason, terminal=terminal,
        )
    finally:
        if owns_terminal and hasattr(terminal, "close"):
            try:
                terminal.close()
            except OSError:
                pass


def _prompt_for_detection(terminal: TextIO | BinaryIO | None = None) -> bool:
    """Require exact interactive approval before APT may continue."""
    is_binary = False
    try:
        if terminal is None or terminal is _NO_APPROVAL_TERMINAL:
            return False
        if hasattr(terminal, "mode") and "b" in getattr(terminal, "mode", ""):
            is_binary = True

        prompt = (
            "APT transaction review is complete. Type exactly INSTALL to "
            "continue; anything else aborts: "
        )
        if is_binary:
            terminal.write(prompt.encode("utf-8"))
        else:
            terminal.write(prompt)
        terminal.flush()

        try:
            descriptor = terminal.fileno()
        except (AttributeError, OSError, ValueError):
            descriptor = None
        if descriptor is not None:
            try:
                readable, _, _ = select.select(
                    [descriptor], [], [], APPROVAL_TIMEOUT_SECONDS,
                )
            except (OSError, ValueError):
                return False
            if not readable:
                return False

        if is_binary:
            line = terminal.readline()
            if not line:
                return False
            answer = line.decode("utf-8", errors="replace")
        else:
            answer = terminal.readline()
        return answer.removesuffix("\n").removesuffix("\r") == "INSTALL"
    except (OSError, EOFError, KeyboardInterrupt):
        return False
def run_apt_preinstall_hook(
    *,
    stream: BinaryIO | None = None,
    terminal: TextIO | BinaryIO | None | _AutoApprovalTerminal = _AUTO_APPROVAL_TERMINAL,
    scanner: Callable[[Path], MalwareAssessment] = scan_deb,
    output: TextIO | None = None,
    policy_path: str | Path = DEFAULT_POLICY_PATH,
    cache_dir: str | Path = DEFAULT_CACHE_DIR,
) -> int:
    """Scan every archive in one APT v3 transaction and fail closed on gaps."""
    output_stream = output or sys.stderr
    protocol_stream = stream or getattr(sys.stdin, "buffer", None)
    if protocol_stream is None:
        print("APT hook protocol input is unavailable; transaction blocked.", file=output_stream)
        return 1
    info_fd = os.environ.get("APT_HOOK_INFO_FD")
    if info_fd is not None and info_fd != "0":
        print("Unexpected APT_HOOK_INFO_FD; transaction blocked.", file=output_stream)
        return 1

    try:
        transaction = parse_pre_install_v3(_read_protocol(protocol_stream))
    except (AptProtocolError, OSError) as exc:
        print(f"Invalid or incomplete APT protocol; transaction blocked: {_terminal_safe(exc)}", file=output_stream)
        return 1
    print("APT Pre-Install-Pkgs protocol version 3 accepted.", file=output_stream)
    print(f"APT transaction package actions: {len(transaction.actions)}", file=output_stream)
    for action in transaction.actions:
        package_name = _terminal_safe(action.package_name)
        if action.archive_path is not None:
            version = _terminal_safe(action.target_version or "unknown")
            architecture = _terminal_safe(action.target_architecture or "unknown")
            detail = f"target {version} {architecture}; archive inspection required"
        elif action.action == "**REMOVE**":
            detail = "remove action (not an install scan; archive-less script actions are blocked)"
        else:
            detail = f"configure action for {_terminal_safe(action.target_version or 'unknown')}"
        print(f"Planned package: {package_name} — {detail}", file=output_stream)

    archive_actions = [action for action in transaction.actions if action.archive_path is not None]
    archive_targets = {
        (
            action.package_name,
            action.target_version,
            action.target_architecture,
            "no" if action.target_multiarch == "none" else action.target_multiarch,
        )
        for action in archive_actions
    }
    unscannable_actions = [
        action for action in transaction.actions
        if (
            action.action == "**REMOVE**"
            or (
                action.action == "**CONFIGURE**"
                and (
                    action.package_name,
                    action.target_version,
                    action.target_architecture,
                    "no" if action.target_multiarch == "none" else action.target_multiarch,
                ) not in archive_targets
            )
        )
    ]
    if unscannable_actions:
        descriptions = ", ".join(
            f"{_terminal_safe(action.package_name)} {action.action}"
            for action in unscannable_actions
        )
        print(
            "APT transaction blocked: maintainer-script-capable action(s) have no "
            f"matching archive to scan ({descriptions}).",
            file=output_stream,
        )
        return 1
    if not archive_actions:
        print(
            "APT transaction blocked: it contains no package archives to scan.",
            file=output_stream,
        )
        return 1

    # Validate every path while root-protection checks are still available.
    # Only after this pass does a root-run hook permanently become _apt.
    pending: list[tuple[AptPackageAction, Path | None, _FileIdentity | None, str | None]] = []
    identities: set[str] = set()
    for action in archive_actions:
        raw_path = action.archive_path
        assert raw_path is not None
        try:
            resolved, identity = _safe_archive_path(raw_path)
            resolved_name = str(resolved)
            if resolved_name in identities:
                raise OSError("duplicate archive resolves to an already-scanned file")
            identities.add(resolved_name)
            pending.append((action, resolved, identity, None))
        except (OSError, RuntimeError, KeyError, PermissionError, ValueError) as exc:
            pending.append((action, None, None, str(exc)))
        except Exception as exc:
            pending.append((
                action, None, None,
                f"Archive validation raised {type(exc).__name__}: {exc}",
            ))

    if any(path is not None for _, path, _, _ in pending):
        try:
            _drop_to_apt_sandbox_user()
        except Exception as exc:
            detail = f"Could not drop privileges for package scanning: {type(exc).__name__}: {exc}"
            pending = [
                (action, None, None, error or detail)
                for action, path, identity, error in pending
            ]

    from scanner.allowlist import AllowlistError, load_hashes
    try:
        allowlisted_hashes = load_hashes()
        allowlist_unavailable = False
    except AllowlistError:
        # A broken exception store never suppresses review findings.
        allowlisted_hashes = frozenset()
        allowlist_unavailable = True

    cache: ContentScanCache | None = None
    cache_hits = 0
    cache_misses = 0
    try:
        cache = ContentScanCache(cache_dir)
    except (ContentCacheError, OSError, ValueError):
        print("Package scan cache is unavailable; scanning without cache.", file=output_stream)
    metadata = signature_info()
    engine_key = hashlib.sha256(json.dumps({
        "engine_version": metadata.get("engine_version"),
        "signature_version": metadata.get("signature_version"),
        "signature_date": metadata.get("signature_date"),
        "scanner": "apt-package-scan-v1",
    }, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()

    results: list[tuple[str, dict[str, object], bool]] = []
    transaction_hashes: list[str] = []
    for action, resolved, identity, validation_error in pending:
        raw_path = action.archive_path
        assert raw_path is not None
        if validation_error is not None:
            results.append((raw_path, {
                "status": "error", "scanner": "LinuxSecMonitor APT pre-install hook",
                "package": None, "detections": [], "error": validation_error,
                "limitations": [], "coverage_complete": False,
            }, False))
            continue
        assert resolved is not None and identity is not None
        try:
            if _identity_at_path(resolved) != identity:
                raise OSError("APT archive changed after path validation")
            archive_digest = _sha256_verified(resolved, identity)
            archive_hash = archive_digest.removeprefix("sha256:")
            cached_result = cache.get(archive_hash, engine_key) if cache is not None else None
            result = None
            cache_was_hit = False
            if cached_result is not None:
                try:
                    result = _validated_assessment_result(cached_result)
                    cache_hits += 1
                    cache_was_hit = True
                except (TypeError, ValueError):
                    result = None
            if result is None:
                cache_misses += 1
                assessment = _scan_with_trusted_path(scanner, resolved)
                result = _validated_assessment_dict(assessment)
            unchanged = _identity_at_path(resolved) == identity
            if result.get("status") in {"detected", "no_detection"}:
                package = result["package"]
                assert isinstance(package, dict)
                actual_multiarch = package.get("multi_arch", "no")
                if actual_multiarch == "none":
                    actual_multiarch = "no"
                expected_multiarch = action.target_multiarch
                if expected_multiarch == "none":
                    expected_multiarch = "no"
                if (
                    package.get("name") != action.package_name
                    or package.get("version") != action.target_version
                    or package.get("architecture") != action.target_architecture
                    or actual_multiarch != expected_multiarch
                ):
                    expected = (
                        f"{action.package_name} {action.target_version} "
                        f"{action.target_architecture} {expected_multiarch}"
                    )
                    actual = (
                        f"{package.get('name')} {package.get('version')} "
                        f"{package.get('architecture')} {actual_multiarch}"
                    )
                    mismatch_error = (
                        "Scanned archive identity does not match APT's transaction "
                        f"record (expected {expected}; found {actual})."
                    )
                    existing_error = result.get("error")
                    result["error"] = (
                        f"{existing_error} {mismatch_error}"
                        if isinstance(existing_error, str) and existing_error.strip()
                        else mismatch_error
                    )
                    result["limitations"].append(
                        "The scanned package could not be confirmed as the package APT plans to install."
                    )
                    result["coverage_complete"] = False
                    if result["status"] == "no_detection":
                        result["status"] = "error"
            if not unchanged:
                result["error"] = "APT archive changed while it was being scanned."
                result["coverage_complete"] = False
                result["status"] = "error"
            elif result.get("coverage_complete") is True and result.get("status") in {"detected", "no_detection"}:
                transaction_hashes.append(archive_digest)
                if cache is not None and not cache_was_hit:
                    try:
                        cache.set(archive_hash, engine_key, result)
                    except ContentCacheError:
                        print("Package scan cache write failed; the completed scan remains valid.", file=output_stream)
                result["content_hash"] = archive_digest
                if allowlist_unavailable:
                    result["allowlist_unavailable"] = True
                elif (
                    result.get("status") == "no_detection"
                    and archive_digest in allowlisted_hashes
                    and isinstance(result.get("maintainer_script_findings"), list)
                    and result["maintainer_script_findings"]
                ):
                    result["suppressed_maintainer_script_findings"] = result["maintainer_script_findings"]
                    result["maintainer_script_findings"] = []
                    result["allowlisted"] = True
            results.append((raw_path, result, unchanged))
        except (OSError, RuntimeError, KeyError, PermissionError, ValueError) as exc:
            results.append((raw_path, {
                "status": "error", "scanner": "LinuxSecMonitor APT pre-install hook",
                "package": None, "detections": [], "error": str(exc),
                "limitations": [], "coverage_complete": False,
            }, False))
        except Exception as exc:
            # Provider exceptions are not allowed to turn a transaction clean.
            results.append((raw_path, {
                "status": "error", "scanner": "LinuxSecMonitor APT pre-install hook",
                "package": None, "detections": [],
                "error": f"Scanner raised {type(exc).__name__}: {exc}",
                "limitations": [], "coverage_complete": False,
            }, False))

    for raw_path, result, _ in results:
        print(_render_assessment(raw_path, result), file=output_stream)

    scanned_count = sum(
        1 for _, result, unchanged in results
        if unchanged is True
        and result.get("coverage_complete") is True
        and result.get("status") in {"detected", "no_detection"}
    )
    skipped_count = len(results) - scanned_count
    malware_count = sum(1 for _, result, _ in results if result.get("status") == "detected")
    print(
        f"APT scan summary: archives={len(results)}, scanned={scanned_count}, "
        f"incomplete_or_skipped={skipped_count}, malware_detections={malware_count}, "
        f"cache_hits={cache_hits}, cache_misses={cache_misses}.",
        file=output_stream,
    )

    if any(
        not unchanged
        or result.get("status") not in {"detected", "no_detection"}
        or result.get("coverage_complete") is not True
        for _, result, unchanged in results
    ):
        _show_blocked_menu(
            terminal, report=_render_transaction_review(results),
            reason="one or more package scans are incomplete or failed",
            results=results,
        )
        print(
            "APT transaction blocked: at least one archive had incomplete coverage, "
            "an error, or an unavailable scanner.",
            file=output_stream,
        )
        print(json.dumps({"status": "error", "error": "APT scan incomplete or failed"}), file=output_stream)
        return 1

    vulnerability = _assess_transaction_vulnerabilities(results)
    print(_render_vulnerability_assessment(vulnerability), file=output_stream)
    vulnerability_status = vulnerability.get("assessment_status")
    if vulnerability_status in {"error", "requires_review"}:
        _show_blocked_menu(
            terminal,
            report=_render_transaction_review(results, vulnerability),
            reason="vulnerability assessment is incomplete or requires review",
            results=results,
        )
        print(
            "APT transaction blocked: vulnerability assessment failed or requires review.",
            file=output_stream,
        )
        print(json.dumps({"status": "error", "error": "vulnerability assessment failed or requires review"}), file=output_stream)
        return 1

    if vulnerability_status == "unsupported":
        print(
            "No authoritative vulnerability source supports this distribution; "
            "review the limitation before deciding.",
            file=output_stream,
        )
    elif vulnerability_status == "vulnerable":
        print(
            "One or more transaction packages match affected-version evidence. "
            "Exact INSTALL approval will allow APT to continue.",
            file=output_stream,
        )

    complete_no_detection = all(
        result.get("status") == "no_detection"
        and result.get("coverage_complete") is True
        and unchanged
        and not result.get("maintainer_script_findings", [])
        for _, result, unchanged in results
    )
    if any(result.get("status") == "detected" for _, result, _ in results):
        print("Overall assessment: MALWARE DETECTED — do not install.", file=output_stream)
    elif vulnerability_status in {"vulnerable", "mixed"}:
        print("Overall assessment: REVIEW REQUIRED — vulnerability findings are present.", file=output_stream)
    elif vulnerability_status == "unsupported":
        print("Overall assessment: LIMITED — vulnerability assessment is unsupported for this distribution.", file=output_stream)
    elif any(result.get("allowlisted") is True for _, result, _ in results):
        print(
            "Overall assessment: REVIEWED EXCEPTION — prior heuristic findings were suppressed for an exact hash; "
            "this is not a safety guarantee.",
            file=output_stream,
        )
    elif complete_no_detection:
        print(
            "Overall assessment: SAFE — no known malware detection; this is not a safety guarantee.",
            file=output_stream,
        )
    else:
        print("Overall assessment: INCOMPLETE — no safety conclusion.", file=output_stream)
    if complete_no_detection and not any(
        result.get("allowlisted") is True for _, result, _ in results
    ):
        print(
            "All transaction archives completed with no known detection. "
            "This does not guarantee that the packages are safe.",
            file=output_stream,
        )
    elif any(result.get("status") == "detected" for _, result, _ in results):
        print(
            "Confirmed malware detection found. CONTINUE is disabled; the APT "
            "transaction is blocked.",
            file=output_stream,
        )
    elif any(result.get("allowlisted") is True for _, result, _ in results):
        print(
            "Previously reviewed heuristic findings remain a recorded exception; this does not establish package safety.",
            file=output_stream,
        )
    else:
        print(
            "Maintainer-script review lead(s) require explicit approval before APT continues.",
            file=output_stream,
        )

    # A signature detection is a hard blocker. No terminal token, cached
    # approval, or headless hash policy may turn this result into permission
    # to run package maintainer scripts.
    if any(result.get("status") == "detected" for _, result, _ in results):
        _show_blocked_menu(
            terminal,
            report=_render_transaction_review(results, vulnerability),
            reason="confirmed malware detection blocks package installation",
            results=results,
        )
        print(
            "APT transaction blocked: confirmed malware detection; installation "
            "scripts will not be allowed to run.",
            file=output_stream,
        )
        print(json.dumps({"status": "error", "error": "confirmed malware detection blocks APT"}), file=output_stream)
        return 1

    # Open the controlling terminal after privilege drop, as _apt user.
    # This ensures the terminal is never held with root privileges.
    owns_terminal = False
    if terminal is _AUTO_APPROVAL_TERMINAL and any(
        result.get("status") in {"detected", "no_detection"}
        and result.get("coverage_complete") is True
        and unchanged
        for _, result, unchanged in results
    ):
        try:
            terminal = open("/dev/tty", "r+b", buffering=0)
            owns_terminal = True
        except OSError:
            terminal = _NO_APPROVAL_TERMINAL
    elif terminal is _AUTO_APPROVAL_TERMINAL or terminal is None:
        terminal = _NO_APPROVAL_TERMINAL

    if terminal is _NO_APPROVAL_TERMINAL:
        try:
            policy = load_policy(policy_path)
        except PolicyError as exc:
            error = f"Headless policy is invalid; APT transaction blocked ({exc})."
            print(error, file=output_stream)
            print(json.dumps({"status": "error", "error": error}), file=output_stream)
            return 1
        headless_allowed = bool(transaction_hashes) and len(transaction_hashes) == len(results) and all(
            policy.approves(
                content_hash=digest,
                coverage_complete=True,
                malware_detected=False,
                scanner_error=False,
            )
            for digest in transaction_hashes
        )
        if headless_allowed:
            print(json.dumps({
                "status": "approved", "operation": "apt-install",
                "archive_count": len(transaction_hashes), "policy": "auto_allow_hashes",
            }), file=output_stream)
            return 0
        error = "APT transaction blocked: no controlling terminal and no matching complete clean hash policy."
        print(error, file=output_stream)
        print(json.dumps({"status": "error", "error": error}), file=output_stream)
        return 1

    from scanner.review import interactive_review
    remember_hashes = [
        result["content_hash"]
        for _, result, unchanged in results
        if unchanged is True
        and result.get("status") == "no_detection"
        and result.get("coverage_complete") is True
        and result.get("maintainer_script_findings")
        and isinstance(result.get("content_hash"), str)
    ]
    menu = interactive_review(
        operation="APT install",
        target=f"{len(results)} package archive(s)",
        report=_render_transaction_review(results, vulnerability),
        continue_enabled=True,
        terminal=terminal,
        remember_hashes=remember_hashes,
    )
    if menu.action != "continue":
        print(f"APT transaction blocked: review stopped ({menu.reason or menu.action}).", file=output_stream)
        return 1

    approved = _prompt_for_detection(terminal)
    if owns_terminal and hasattr(terminal, "close"):
        try:
            terminal.close()
        except OSError:
            approved = False
    if not approved:
        print("APT transaction blocked: explicit terminal approval was not received.", file=output_stream)
        return 1
    print("Explicit INSTALL approval received; APT may continue.", file=output_stream)
    if menu.remember:
        print(_render_allowlist_commands(remember_hashes), file=output_stream)
    return 0
