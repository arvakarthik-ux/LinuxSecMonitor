"""Tests for read-only prerequisite diagnostics."""

from __future__ import annotations

import subprocess
import hashlib
import json
from pathlib import Path

from scanner.diagnostics import collect_diagnostics
from scanner.apt_lifecycle import HOOK_NAME, STATE_NAME, hook_contents


def _commands(tmp_path):
    commands = {}
    for name in ("apt-get", "apt-config", "dpkg-query", "dpkg-deb", "clamscan"):
        path = tmp_path / name
        path.write_text("fixture executable placeholder")
        path.chmod(0o755)
        commands[name] = (str(path), ["dump"] if name == "apt-config" else ["--version"])
    return commands


def test_diagnostics_summarize_tools_and_count_hooks_without_exposing_values(tmp_path):
    release = tmp_path / "os-release"
    release.write_text('ID=debian\nPRETTY_NAME="Debian Test"\nVERSION_ID="12"\n')
    commands = _commands(tmp_path)
    invocations = []

    def runner(command, **kwargs):
        invocations.append((command, kwargs))
        if command[0] == commands["apt-config"][0]:
            output = (
                'APT::Get::Proxy "http://user:password@example.invalid";\n'
                'DPkg::Pre-Install-Pkgs:: "/usr/bin/review-hook";\n'
                'DPkg::Pre-Install-Pkgs:: "/usr/bin/another-hook";\n'
                'DPkg::Pre-Invoke:: "/usr/bin/pre-invoke";\n'
            )
        else:
            output = f"{Path(command[0]).name} 1.2.3\n"
        return subprocess.CompletedProcess(command, 0, stdout=output, stderr="")

    report = collect_diagnostics(
        runner=runner,
        system_name="Linux",
        os_release_path=release,
        python_version=(3, 12),
        command_paths=commands,
    )

    assert report["status"] == "supported_host"
    assert report["package_inventory_ready"] is True
    assert report["deb_scan_prerequisites_available"] is True
    assert report["apt_hook_prerequisites_available"] is True
    assert report["apt_pre_install_hook_count"] == 2
    assert report["apt_pre_invoke_hook_count"] == 1
    assert report["commands"]["clamscan"]["version"] == "clamscan 1.2.3"
    assert "password" not in str(report)
    assert all("http://user" not in str(item) for item in report.values())
    assert all(call[1]["timeout"] == 5 for call in invocations)
    assert all(call[1]["env"]["LC_ALL"] == "C" for call in invocations)


def test_diagnostics_do_not_support_unknown_id_like_distribution(tmp_path):
    release = tmp_path / "os-release"
    release.write_text('ID=custom\nID_LIKE="debian"\nPRETTY_NAME="Custom OS"\n')
    report = collect_diagnostics(
        system_name="Linux",
        os_release_path=release,
        python_version=(3, 12),
        command_paths={},
    )
    assert report["status"] == "unsupported_host"
    assert report["package_inventory_ready"] is False
    assert report["apt_hook_prerequisites_available"] is False


def test_diagnostics_report_missing_tools_without_invoking_them(tmp_path):
    release = tmp_path / "os-release"
    release.write_text('ID=ubuntu\n')
    calls = []
    report = collect_diagnostics(
        runner=lambda *args, **kwargs: calls.append(args),
        system_name="Linux",
        os_release_path=release,
        python_version=(3, 9),
        command_paths={name: (str(tmp_path / name), ["--version"])
                       for name in ("apt-get", "dpkg-query", "dpkg-deb", "clamscan")},
    )
    assert report["status"] == "supported_host"
    assert report["python_supported"] is False
    assert report["package_inventory_ready"] is False
    assert report["deb_scan_prerequisites_available"] is False
    assert report["apt_hook_prerequisites_available"] is False
    assert not calls


def test_diagnostics_reject_python_310_after_end_of_life(tmp_path):
    release = tmp_path / "os-release"
    release.write_text("ID=debian\n")
    report = collect_diagnostics(
        system_name="Linux",
        os_release_path=release,
        python_version=(3, 10),
        command_paths={},
    )
    assert report["python_supported"] is False


def test_diagnostics_accept_python_311_minimum(tmp_path):
    release = tmp_path / "os-release"
    release.write_text("ID=debian\n")
    report = collect_diagnostics(
        system_name="Linux",
        os_release_path=release,
        python_version=(3, 11),
        command_paths={},
    )
    assert report["python_supported"] is True


def test_diagnostics_report_tool_timeout_without_failing(tmp_path):
    release = tmp_path / "os-release"
    release.write_text('ID=kali\n')
    commands = _commands(tmp_path)

    def timeout(command, **kwargs):
        raise subprocess.TimeoutExpired(command, kwargs["timeout"])

    report = collect_diagnostics(
        runner=timeout,
        system_name="Linux",
        os_release_path=release,
        python_version=(3, 12),
        command_paths=commands,
    )
    assert report["commands"]["clamscan"]["check"] == "timeout"
    assert report["apt_pre_install_hook_count"] is None
    assert any("hook counts are unavailable" in item for item in report["limitations"])


def test_doctor_verifies_apt_receipt_order_and_protocol_v3(tmp_path):
    release = tmp_path / "os-release"
    release.write_text("ID=debian\n")
    commands = _commands(tmp_path)
    conf_dir = tmp_path / "apt.conf.d"
    state_dir = tmp_path / "state"
    conf_dir.mkdir()
    state_dir.mkdir()
    runtime = "/opt/linuxsecmonitor/current/venv/bin/python"
    content = hook_contents(runtime)
    (conf_dir / HOOK_NAME).write_bytes(content)
    (state_dir / STATE_NAME).write_text(json.dumps({
        "format": 1,
        "hook_sha256": hashlib.sha256(content).hexdigest(),
        "hook_name": HOOK_NAME,
        "python": runtime,
    }))

    def run_with_hook(preceding: str = ""):
        def runner(command, **kwargs):
            if command[0] == commands["apt-config"][0]:
                return subprocess.CompletedProcess(command, 0, stdout=(
                    f'{preceding}DPkg::Pre-Install-Pkgs:: "{runtime} -m main --apt-preinstall-hook";\n'
                    f'DPkg::Tools::Options::{runtime}::Version "3";\n'
                ), stderr="")
            return subprocess.CompletedProcess(command, 0, stdout="tool 1.0\n", stderr="")
        return collect_diagnostics(
            runner=runner,
            system_name="Linux",
            os_release_path=release,
            python_version=(3, 12),
            command_paths=commands,
            apt_conf_dir=conf_dir,
            apt_state_dir=state_dir,
        )

    valid = run_with_hook()
    assert valid["apt_hook_registration"]["status"] == "enabled"
    assert valid["apt_hook_registration"]["effective_order"] == "first"
    assert valid["apt_hook_registration"]["protocol_version"] == 3

    invalid = run_with_hook(
        'DPkg::Pre-Install-Pkgs:: "/usr/bin/other-hook";\n',
    )
    assert invalid["apt_hook_registration"]["status"] == "conflict"
    assert invalid["apt_hook_registration"]["effective_order"] == "not_first"


def test_doctor_reports_allowlist_missing_corrupt_and_healthy_states(tmp_path, monkeypatch):
    release = tmp_path / "os-release"
    release.write_text("ID=debian\n")
    allowlist = tmp_path / "allowlist.json"

    missing = collect_diagnostics(
        system_name="Linux", os_release_path=release, command_paths={},
        allowlist_path=allowlist,
    )
    assert missing["allowlist"] == {"status": "not_configured", "entry_count": 0}

    allowlist.write_text("{}")
    corrupt = collect_diagnostics(
        system_name="Linux", os_release_path=release, command_paths={},
        allowlist_path=allowlist,
    )
    assert corrupt["allowlist"]["status"] == "error"

    monkeypatch.setattr(
        "scanner.allowlist.load_hashes",
        lambda _path: frozenset({"sha256:" + "a" * 64}),
    )
    healthy = collect_diagnostics(
        system_name="Linux", os_release_path=release, command_paths={},
        allowlist_path=allowlist,
    )
    assert healthy["allowlist"] == {"status": "healthy", "entry_count": 1}


def test_doctor_reports_user_wrappers_and_systemd_timer(tmp_path, monkeypatch):
    release = tmp_path / "os-release"
    release.write_text("ID=debian\n")
    unit_dir = tmp_path / "systemd"
    unit_dir.mkdir()
    (unit_dir / "linuxsecmonitor-signatures.service").write_text("[Unit]\n")
    (unit_dir / "linuxsecmonitor-signatures.timer").write_text("[Timer]\n")
    systemctl = tmp_path / "systemctl"
    systemctl.write_text("#!/bin/sh\n")
    systemctl.chmod(0o755)
    commands = {"systemctl": (str(systemctl), ["--version"])}

    def runner(command, **kwargs):
        if command[1] == "--version":
            return subprocess.CompletedProcess(command, 0, stdout="systemd 255\n", stderr="")
        return subprocess.CompletedProcess(command, 0, stdout="loaded\nactive\nenabled\n", stderr="")

    monkeypatch.setattr("scanner.diagnostics._wrapper_integration_status", lambda: {
        "status": "healthy", "git_shim": "installed", "gh_shim": "installed",
        "shell_rc_configured": True, "path_precedence": True,
    })
    report = collect_diagnostics(
        runner=runner, system_name="Linux", os_release_path=release,
        command_paths=commands, systemd_unit_dir=unit_dir,
    )
    assert report["wrapper_integration"]["gh_shim"] == "installed"
    assert report["signature_timer"]["status"] == "error"
    assert report["signature_timer"]["timer"]["status"] == "unsafe_ownership_or_permissions"
