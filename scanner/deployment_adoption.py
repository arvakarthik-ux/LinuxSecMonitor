"""Pure, non-executing validation for adoption of a partial deployment."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from pathlib import Path

LEGACY_SERVICE_SHA256 = "20f0e7dc5cf683fb2af05903795bf9c4eac8377300145011a3147b4067b105c0"
OLDER_LEGACY_SERVICE_SHA256 = "40aa5f5c8e187e1ac7a81d72cdb8ba355df7653bfba20ad41b87d39e961e9f2f"


def validate_release_marker(content: str, active_release: str) -> tuple[str, str]:
    """Validate exact marker fields and their consistency with release name."""
    lines = content.splitlines()
    keys = ("format", "version", "wheel_sha256", "release")
    if len(lines) != len(keys) or any("=" not in line for line in lines):
        raise ValueError("release marker must contain exactly four key/value lines")
    pairs = [line.split("=", 1) for line in lines]
    if tuple(key for key, _ in pairs) != keys:
        raise ValueError("release marker keys or order are invalid")
    marker = dict(pairs)
    if marker["format"] != "1" or marker["release"] != active_release:
        raise ValueError("release marker format or path mismatch")
    version = marker["version"]
    digest = marker["wheel_sha256"]
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+!_-]{0,127}", version):
        raise ValueError("release marker version is malformed")
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("release marker wheel hash is malformed")
    prefix = f"release-{version}-{digest}-"
    if not re.fullmatch(re.escape(prefix) + r"[0-9]{8}T[0-9]{6}Z-[0-9]+", Path(active_release).name):
        raise ValueError("release directory name disagrees with marker")
    return version, digest


def validate_apt_artifacts(hook: bytes, state_bytes: bytes, python: str) -> str:
    """Validate APT state schema, checksum, interpreter and exact hook bytes."""
    def unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("APT state contains a duplicate JSON key")
            result[key] = value
        return result

    try:
        state = json.loads(state_bytes.decode("utf-8"), object_pairs_hook=unique_pairs)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("APT integration state is malformed JSON") from exc
    if type(state) is not dict or set(state) != {"format", "hook_sha256", "hook_name", "python"}:
        raise ValueError("APT state schema mismatch")
    if type(state["format"]) is not int or state["format"] != 1:
        raise ValueError("APT state format mismatch")
    if state["hook_name"] != "00linuxsecmonitor":
        raise ValueError("APT hook name mismatch")
    if state["python"] != python:
        raise ValueError("APT interpreter path mismatch")
    digest = hashlib.sha256(hook).hexdigest()
    if state["hook_sha256"] != digest:
        raise ValueError("APT stored checksum does not match hook")
    expected = (
        "// Managed by LinuxSecMonitor; remove with --uninstall-apt-hook.\n"
        f'DPkg::Pre-Install-Pkgs {{ ""{python}" -m main --apt-preinstall-hook"; }};\n'
        f'DPkg::Tools::Options::{python}::Version "3";\n'
    ).encode("utf-8")
    if hook != expected:
        raise ValueError("APT hook content does not match active runtime")
    return digest


def validate_systemd_artifacts(
    service: bytes, timer: bytes, expected_service_sha256: str | tuple[str, ...],
    expected_timer_sha256: str,
) -> None:
    """Validate unit hashes against reviewed installer constants."""
    trusted_service_hashes = (
        (expected_service_sha256, LEGACY_SERVICE_SHA256, OLDER_LEGACY_SERVICE_SHA256)
        if isinstance(expected_service_sha256, str)
        else (*expected_service_sha256, LEGACY_SERVICE_SHA256, OLDER_LEGACY_SERVICE_SHA256)
    )
    if hashlib.sha256(service).hexdigest() not in trusted_service_hashes:
        raise ValueError("signature service hash differs from reviewed unit")
    if hashlib.sha256(timer).hexdigest() != expected_timer_sha256:
        raise ValueError("signature timer hash differs from reviewed unit")


def validate_partial_deployment(
    *, runtime_root: Path, state_dir: Path, apt_hook_path: Path,
    apt_state_path: Path, service_path: Path, timer_path: Path,
    expected_service_sha256: str, expected_timer_sha256: str,
    expected_uid: int = 0, timer_enabled: bool, timer_active: bool,
) -> tuple[str, str, Path]:
    """Inspect a complete partial installation without executing its code."""
    def owned(path: Path, mode: int | None = None, *, regular: bool = False) -> os.stat_result:
        try:
            info = path.lstat()
        except FileNotFoundError as exc:
            raise ValueError(f"required adoption artifact is missing: {path}") from exc
        if info.st_uid != expected_uid:
            raise ValueError(f"{path} has unexpected ownership")
        if stat.S_ISLNK(info.st_mode):
            if mode is not None or regular:
                raise ValueError(f"{path} is not a regular file or directory")
            return info
        if regular and not stat.S_ISREG(info.st_mode):
            raise ValueError(f"{path} is not a regular file")
        if mode is not None and stat.S_IMODE(info.st_mode) != mode:
            raise ValueError(f"{path} has unsafe permissions")
        if stat.S_IMODE(info.st_mode) & 0o022:
            raise ValueError(f"{path} is group or other writable")
        return info

    root = runtime_root
    releases = root / "releases"
    for directory in (root, releases, state_dir, apt_hook_path.parent, service_path.parent):
        expected_mode = 0o755 if directory in (root, releases, state_dir) else None
        info = owned(directory, expected_mode)
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError(f"{directory} is not a real directory")
    current = root / "current"
    link_info = owned(current)
    if not stat.S_ISLNK(link_info.st_mode):
        raise ValueError("current is not a symlink")
    active = current.resolve(strict=True)
    if active.parent != releases.resolve(strict=True):
        raise ValueError("current resolves outside the expected releases directory")
    release_info = owned(active, 0o755)
    if not stat.S_ISDIR(release_info.st_mode):
        raise ValueError("active release is not a directory")
    marker_path = active / ".linuxsecmonitor-release"
    marker_info = owned(marker_path, 0o600, regular=True)
    del marker_info
    marker = marker_path.read_text(encoding="utf-8")
    version, wheel_hash = validate_release_marker(marker, str(active))

    for base, dirs, files in os.walk(active, followlinks=False):
        for name in dirs + files:
            path = Path(base) / name
            info = path.lstat()
            if info.st_uid != expected_uid:
                raise ValueError(f"runtime path {path} has unexpected ownership")
            if stat.S_ISLNK(info.st_mode):
                target = path.resolve(strict=True)
                for component in (target, *target.parents):
                    target_info = component.stat()
                    if target_info.st_uid != expected_uid or stat.S_IMODE(target_info.st_mode) & 0o022:
                        raise ValueError(f"runtime symlink {path} has an unsafe target")
            elif stat.S_IMODE(info.st_mode) & 0o022:
                raise ValueError(f"runtime path {path} is group or other writable")

    hook_info = owned(apt_hook_path, 0o644, regular=True)
    state_info = owned(apt_state_path, 0o644, regular=True)
    if hook_info.st_size > 16384 or state_info.st_size > 16384:
        raise ValueError("APT artifact exceeds validation size limit")
    apt_python = str(current / "venv" / "bin" / "python")
    validate_apt_artifacts(apt_hook_path.read_bytes(), apt_state_path.read_bytes(), apt_python)

    service_info = owned(service_path, 0o644, regular=True)
    timer_info = owned(timer_path, 0o644, regular=True)
    del service_info, timer_info
    validate_systemd_artifacts(
        service_path.read_bytes(), timer_path.read_bytes(),
        expected_service_sha256, expected_timer_sha256,
    )
    if timer_enabled is not True or timer_active is not True:
        raise ValueError("signature timer is not enabled and active")
    return version, wheel_hash, active
