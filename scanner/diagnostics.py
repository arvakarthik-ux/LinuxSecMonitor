"""Read-only prerequisite and integration diagnostics."""

from __future__ import annotations

import os
import platform
import re
import subprocess
import sys
import stat
from pathlib import Path
from typing import Callable

SYSTEM_COMMANDS = {
    "apt-get": ("/usr/bin/apt-get", ["--version"]),
    "apt-config": ("/usr/bin/apt-config", ["dump"]),
    "dpkg-query": ("/usr/bin/dpkg-query", ["--version"]),
    "dpkg-deb": ("/usr/bin/dpkg-deb", ["--version"]),
    "clamscan": ("/usr/bin/clamscan", ["--version"]),
    "systemctl": ("/usr/bin/systemctl", ["--version"]),
}
SUPPORTED_DISTRIBUTIONS = {"debian", "ubuntu", "kali"}
MINIMUM_PYTHON = (3, 11)
COMMAND_TIMEOUT_SECONDS = 5
MAX_VERSION_OUTPUT_CHARS = 300


def _read_os_release(path: Path) -> dict[str, str]:
    """Read selected os-release key/value data without sourcing a shell file."""
    values: dict[str, str] = {}
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line or line.lstrip().startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            if key in {"ID", "PRETTY_NAME", "VERSION_ID"}:
                values[key] = value.strip().strip("\"'")
    except (OSError, UnicodeError):
        pass
    return values


def _safe_summary(value: str) -> str:
    """Keep one bounded tool-version line and escape terminal controls."""
    first_line = value.splitlines()[0][:MAX_VERSION_OUTPUT_CHARS] if value else ""
    return "".join(
        char if char.isprintable() else char.encode("unicode_escape").decode("ascii")
        for char in first_line
    )


def _wrapper_integration_status() -> dict[str, object]:
    """Summarize the read-only Git and GitHub CLI shim installation state."""
    try:
        from src.wrapper.config import WrapperConfig
        from src.wrapper.install import WrapperInstaller

        report = WrapperInstaller(WrapperConfig()).status()
    except Exception as exc:
        return {
            "status": "error",
            "message": f"Could not inspect user Git wrappers ({type(exc).__name__}).",
        }
    states = {
        item.get("command"): item.get("shim_state")
        for item in report.get("wrappers", [])
        if isinstance(item, dict)
    }
    git_state, gh_state = states.get("git", "unknown"), states.get("gh", "unknown")
    if git_state == "installed" and gh_state == "installed" and report.get("rc_configured") is True:
        status = "healthy"
    elif git_state == "missing" and gh_state == "missing" and report.get("rc_configured") is not True:
        status = "not_installed"
    else:
        status = "partial_or_broken"
    precedence = report.get("path_precedence")
    return {
        "status": status,
        "git_shim": git_state,
        "gh_shim": gh_state,
        "shell_rc_configured": report.get("rc_configured") is True,
        "path_precedence": precedence.get("ahead_of_system_dirs") if isinstance(precedence, dict) else None,
        "message": report.get("recovery"),
    }


def _systemd_integration_status(
    runner: Callable, systemctl_path: str,
    unit_dir: str | Path = "/etc/systemd/system",
) -> dict[str, object]:
    """Inspect signature service/timer state without changing systemd."""
    unit_root = Path(unit_dir)
    units = {
        "service": unit_root / "linuxsecmonitor-signatures.service",
        "timer": unit_root / "linuxsecmonitor-signatures.timer",
    }
    present: dict[str, bool] = {}
    protected: dict[str, bool] = {}
    for name, path in units.items():
        try:
            info = path.lstat()
        except FileNotFoundError:
            present[name] = False
            protected[name] = False
        except OSError:
            present[name] = False
            protected[name] = False
        else:
            present[name] = stat.S_ISREG(info.st_mode)
            protected[name] = (
                present[name] and info.st_uid == 0 and not info.st_mode & 0o022
            )
    if not any(present.values()):
        return {"status": "not_installed", **{f"{key}_installed": value for key, value in present.items()}}
    if not Path(systemctl_path).is_file() or not os.access(systemctl_path, os.X_OK):
        return {"status": "error", "message": "systemctl is unavailable"}
    states: dict[str, object] = {}
    for name, installed in present.items():
        if not installed:
            states[name] = {"installed": False, "load_state": "missing"}
            continue
        if not protected[name]:
            states[name] = {
                "installed": True, "load_state": "unverified",
                "status": "unsafe_ownership_or_permissions",
            }
            continue
        try:
            completed = runner(
                [systemctl_path, "show", "--no-page",
                 "--property=LoadState,ActiveState,UnitFileState", "--value", units[name].name],
                capture_output=True, text=True, timeout=COMMAND_TIMEOUT_SECONDS,
                check=False, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            states[name] = {"installed": True, "status": type(exc).__name__}
            continue
        values = (completed.stdout or "").splitlines()
        states[name] = {
            "installed": True,
            "load_state": values[0] if len(values) > 0 else "unknown",
            "active_state": values[1] if len(values) > 1 else "unknown",
            "unit_file_state": values[2] if len(values) > 2 else "unknown",
            "query_status": "ok" if completed.returncode == 0 else "failed",
        }
    failed = any(
        not isinstance(value, dict)
        or value.get("installed") is not True
        or value.get("load_state") != "loaded"
        or value.get("query_status") != "ok"
        for value in states.values()
    )
    timer = states.get("timer")
    if isinstance(timer, dict) and (
        timer.get("active_state") != "active"
        or timer.get("unit_file_state") != "enabled"
    ):
        failed = True
    return {"status": "error" if failed else "healthy", **states}


def collect_diagnostics(
    *,
    runner: Callable = subprocess.run,
    system_name: str | None = None,
    os_release_path: str | Path = "/etc/os-release",
    python_version: tuple[int, int] | None = None,
    command_paths: dict[str, tuple[str, list[str]]] | None = None,
    apt_conf_dir: str | Path = "/etc/apt/apt.conf.d",
    apt_state_dir: str | Path = "/var/lib/linuxsecmonitor",
    allowlist_path: str | Path = "/etc/linuxsecmonitor/allowlist.json",
    systemd_unit_dir: str | Path = "/etc/systemd/system",
) -> dict[str, object]:
    """Check platform and tool prerequisites without changing host state.

    APT configuration contents are captured only long enough to count hook
    entries. Values are intentionally never returned because they may include
    proxy credentials or other sensitive settings.
    """
    os_name = system_name or platform.system()
    version = python_version or (sys.version_info.major, sys.version_info.minor)
    release = _read_os_release(Path(os_release_path)) if os_name == "Linux" else {}
    distribution_id = release.get("ID", "").lower()
    supported_host = os_name == "Linux" and distribution_id in SUPPORTED_DISTRIBUTIONS
    commands = SYSTEM_COMMANDS if command_paths is None else command_paths
    from scanner.signature_info import freshness_warning, signature_info
    from scanner.content_cache import inspect_cache_health
    from scanner.allowlist import AllowlistError, load_hashes
    signature_state = signature_info()
    cache_state = inspect_cache_health()
    wrapper_state = _wrapper_integration_status()
    systemd_state = _systemd_integration_status(
        runner, commands.get("systemctl", SYSTEM_COMMANDS["systemctl"])[0],
        systemd_unit_dir,
    )
    try:
        Path(allowlist_path).lstat()
    except FileNotFoundError:
        allowlist_state = {"status": "not_configured", "entry_count": 0}
    except OSError:
        allowlist_state = {"status": "error", "entry_count": None}
    else:
        try:
            hashes = load_hashes(allowlist_path)
            allowlist_state = {"status": "healthy", "entry_count": len(hashes)}
        except AllowlistError as exc:
            allowlist_state = {
                "status": "error", "entry_count": None,
                "error": type(exc).__name__,
                "message": str(exc),
            }
    command_results: dict[str, dict[str, object]] = {}
    apt_config_output: str | None = None

    for name, (path, arguments) in commands.items():
        if not Path(path).is_file() or not os.access(path, os.X_OK):
            command_results[name] = {"available": False, "version": None}
            continue
        try:
            completed = runner(
                [path, *arguments],
                capture_output=True,
                text=True,
                timeout=COMMAND_TIMEOUT_SECONDS,
                check=False,
                env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
            )
        except subprocess.TimeoutExpired:
            command_results[name] = {
                "available": True, "version": None, "check": "timeout",
            }
            continue
        except OSError as exc:
            command_results[name] = {
                "available": True, "version": None,
                "check": type(exc).__name__,
            }
            continue
        except Exception as exc:
            command_results[name] = {
                "available": True, "version": None,
                "check": type(exc).__name__,
            }
            continue

        output = completed.stdout or completed.stderr or ""
        ok = completed.returncode == 0
        command_results[name] = {
            "available": True,
            "version": _safe_summary(output) if ok and name != "apt-config" else None,
            "check": "ok" if ok else "failed",
        }
        if name == "apt-config" and ok:
            apt_config_output = output

    pre_install_count = pre_invoke_count = None
    if apt_config_output is not None:
        pre_install_count = sum(
            bool(re.match(r"^\s*DPkg::Pre-Install-Pkgs::", line, re.IGNORECASE))
            for line in apt_config_output.splitlines()
        )
        pre_invoke_count = sum(
            bool(re.match(r"^\s*DPkg::Pre-Invoke::", line, re.IGNORECASE))
            for line in apt_config_output.splitlines()
        )

    from scanner.apt_lifecycle import LifecycleError, integration_status
    try:
        apt_registration = integration_status(
            apt_conf_dir=Path(apt_conf_dir), state_dir=Path(apt_state_dir),
        )
    except (LifecycleError, OSError) as exc:
        apt_registration = {
            "status": "error",
            "effective_order": "not_checked",
            "protocol_version": None,
            "error": type(exc).__name__,
        }
    else:
        effective_order = "not_applicable"
        protocol_version = None
        if apt_registration.get("status") == "enabled":
            runtime = apt_registration.get("python")
            if apt_config_output is None or not isinstance(runtime, str):
                effective_order = "unavailable"
            else:
                hook_lines = [
                    line for line in apt_config_output.splitlines()
                    if line.startswith("DPkg::Pre-Install-Pkgs:: ")
                    and line.count('"') >= 2
                ]
                expected_command = f'{runtime} -m main --apt-preinstall-hook'
                version_directive = f'DPkg::Tools::Options::{runtime}::Version "3";'
                protocol_version = 3 if version_directive in apt_config_output else None
                if hook_lines and expected_command in hook_lines[0]:
                    effective_order = "first"
                elif hook_lines:
                    effective_order = "not_first"
                else:
                    effective_order = "missing"
                if effective_order != "first" or protocol_version != 3:
                    apt_registration["status"] = "conflict"
        apt_registration["effective_order"] = effective_order
        apt_registration["protocol_version"] = protocol_version

    minimum_python = version >= MINIMUM_PYTHON
    package_inventory_ready = (
        supported_host and command_results.get("dpkg-query", {}).get("check") == "ok"
    )
    deb_scan_ready = (
        os_name == "Linux"
        and command_results.get("dpkg-deb", {}).get("check") == "ok"
        and command_results.get("clamscan", {}).get("check") == "ok"
    )
    apt_hook_prerequisites = supported_host and all(
        command_results.get(name, {}).get("check") == "ok"
        for name in ("apt-get", "apt-config", "dpkg-deb", "clamscan")
    ) and minimum_python

    limitations = [
        "ClamAV version output does not prove that signatures are current or that a real scan succeeds.",
        "APT hook counts do not prove protocol-v3 support, hook order, or maintainer-script cancellation timing.",
        "APT hook command contents are intentionally omitted from diagnostics.",
    ]
    if distribution_id == "kali":
        limitations.append("Kali vulnerability assessment is unsupported; Debian/Ubuntu records are not applied.")
    if pre_install_count is None:
        limitations.append("Effective APT hook counts are unavailable because apt-config could not be queried.")

    return {
        "status": "supported_host" if supported_host else "unsupported_host",
        "operating_system": os_name,
        "distribution_id": distribution_id or None,
        "distribution": _safe_summary(release.get("PRETTY_NAME", "")) or None,
        "distribution_version": _safe_summary(release.get("VERSION_ID", "")) or None,
        "python_version": f"{version[0]}.{version[1]}",
        "python_supported": minimum_python,
        "package_inventory_ready": package_inventory_ready,
        "deb_scan_prerequisites_available": deb_scan_ready,
        "apt_hook_prerequisites_available": apt_hook_prerequisites,
        "commands": command_results,
        "signatures": {
            **signature_state,
            "warning": freshness_warning(signature_state),
        },
        "scan_cache": cache_state,
        "allowlist": allowlist_state,
        "wrapper_integration": wrapper_state,
        "signature_timer": systemd_state,
        "apt_pre_install_hook_count": pre_install_count,
        "apt_pre_invoke_hook_count": pre_invoke_count,
        "apt_hook_registration": apt_registration,
        "limitations": limitations,
        "read_only": True,
    }
