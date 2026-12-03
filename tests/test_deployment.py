"""Tests for safe, unprivileged packaging validation."""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import os
import re
import stat
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from scanner.deployment import (
    WheelBuildError,
    WheelValidationError,
    build_release_wheel,
    prepare_build_tree,
    validate_wheel,
)


def _wheel(path, *, tamper_record=False):
    files = {
        "main.py": b"def main(): return 0\n",
        "scanner/__init__.py": b"\n",
        "src/__init__.py": b"\n",
        "linuxsecmonitor-1.2.3.dist-info/METADATA": b"Metadata-Version: 2.1\nName: linuxsecmonitor\nVersion: 1.2.3\n\n",
        "linuxsecmonitor-1.2.3.dist-info/WHEEL": b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        "linuxsecmonitor-1.2.3.dist-info/entry_points.txt": b"[console_scripts]\nlinuxsecmonitor = main:main\n",
    }
    rows = []
    for name, data in files.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
        rows.append((name, "sha256=" + digest, str(len(data))))
    rows.append(("linuxsecmonitor-1.2.3.dist-info/RECORD", "", ""))
    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    writer.writerows(rows)
    record = output.getvalue().encode()
    if tamper_record:
        files["main.py"] = b"modified after record\n"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in files.items():
            archive.writestr(name, data)
        archive.writestr("linuxsecmonitor-1.2.3.dist-info/RECORD", record)


def test_validate_wheel_reads_version_and_checks_record(tmp_path):
    wheel = tmp_path / "arbitrary-discovered-name.whl"
    _wheel(wheel)

    result = validate_wheel(wheel)

    assert result.name == "linuxsecmonitor"
    assert result.version == "1.2.3"
    assert len(result.sha256) == 64


def test_validate_wheel_rejects_record_mismatch(tmp_path):
    wheel = tmp_path / "candidate.whl"
    _wheel(wheel, tamper_record=True)

    with pytest.raises(WheelValidationError, match="digest mismatch"):
        validate_wheel(wheel)


def test_validate_wheel_rejects_unexpected_top_level_payload(tmp_path):
    wheel = tmp_path / "candidate.whl"
    _wheel(wheel)
    with zipfile.ZipFile(wheel, "a") as archive:
        archive.writestr("evil.pth", b"import os; os.system('touch /tmp/not-run')")

    with pytest.raises(WheelValidationError, match="top-level payload"):
        validate_wheel(wheel)


def test_validate_wheel_rejects_replacement_between_record_check_and_hash(tmp_path, monkeypatch):
    import scanner.deployment as deployment

    wheel = tmp_path / "candidate.whl"
    replacement = tmp_path / "replacement.whl"
    _wheel(wheel)
    _wheel(replacement)
    original_validate_record = deployment._validate_record

    def replace_after_validation(archive, names, dist_info):
        original_validate_record(archive, names, dist_info)
        os.replace(replacement, wheel)

    monkeypatch.setattr(deployment, "_validate_record", replace_after_validation)
    with pytest.raises(WheelValidationError, match="changed while it was being validated"):
        validate_wheel(wheel)


def test_prepare_build_tree_copies_only_packaging_inputs(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    for name in ("pyproject.toml", "requirements-build.txt", "lsm_build_backend.py", "README.md", "main.py"):
        (source / name).write_text("input", encoding="utf-8")
    for name in ("scanner", "src"):
        (source / name).mkdir()
        (source / name / "__init__.py").write_text("", encoding="utf-8")
    (source / ".git").mkdir()
    (source / ".git" / "secret").write_text("not copied", encoding="utf-8")
    destination = tmp_path / "build"

    result = prepare_build_tree(source, destination)

    assert result == destination
    assert (destination / "main.py").read_text(encoding="utf-8") == "input"
    assert (destination / "main.py").stat().st_mode & 0o777 == 0o644
    assert not (destination / ".git").exists()


def test_isolated_build_uses_selected_python_and_creates_validated_wheel(tmp_path):
    source = Path(__file__).resolve().parents[1]
    python = tmp_path / "python311"
    python.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    python.chmod(0o755)
    destination = tmp_path / "wheel-output"
    invocations = []

    def runner(command, **kwargs):
        invocations.append((command, kwargs))
        if command[1:4] == ["-I", "-m", "venv"]:
            venv = Path(command[-1])
            (venv / "bin").mkdir(parents=True)
            (venv / "bin" / "python").write_text("", encoding="utf-8")
        elif command[4:6] == ["install", "--isolated"]:
            requirements = Path(command[-1]).read_text(encoding="utf-8")
            assert "pip==25.3" in requirements
            assert "setuptools==80.9.0" in requirements
        elif command[4:6] == ["wheel", "--isolated"]:
            assert "--no-build-isolation" in command
            assert "--no-index" in command
            wheel_dir = Path(command[command.index("--wheel-dir") + 1])
            _wheel(wheel_dir / "linuxsecmonitor-1.2.3-py3-none-any.whl")
        else:
            raise AssertionError(f"unexpected build command: {command}")
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    result = build_release_wheel(source, destination, python, runner=runner)

    assert result.version == "1.2.3"
    assert result.path == destination / "linuxsecmonitor-1.2.3-py3-none-any.whl"
    # Debian 12's /usr/bin/python3.11 is used only to create a venv; pip and
    # setuptools commands are always run using that temporary venv's Python.
    assert invocations[0][0][:4] == [str(python), "-I", "-m", "venv"]
    assert all(invocation[0][0] != str(python) for invocation in invocations[1:])
    assert all("PYTHONPATH" not in invocation[1]["env"] for invocation in invocations)
    assert not list(tmp_path.glob(".linuxsecmonitor-build-*"))


@pytest.mark.parametrize("failure_stage", ["dependencies", "wheel"])
def test_isolated_build_failure_cleans_build_environment_and_partial_output(tmp_path, failure_stage):
    source = Path(__file__).resolve().parents[1]
    python = tmp_path / "python3"
    python.touch()
    destination = tmp_path / "wheel-output"

    def runner(command, **kwargs):
        if command[1:4] == ["-I", "-m", "venv"]:
            venv = Path(command[-1])
            (venv / "bin").mkdir(parents=True)
            (venv / "bin" / "python").touch()
        elif command[4:6] == ["install", "--isolated"] and failure_stage == "dependencies":
            raise subprocess.CalledProcessError(1, command)
        elif command[4:6] == ["wheel", "--isolated"] and failure_stage == "wheel":
            (destination / "partial.whl").write_bytes(b"partial build output")
            raise subprocess.CalledProcessError(1, command)
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    with pytest.raises(WheelBuildError):
        build_release_wheel(source, destination, python, runner=runner)

    assert not destination.exists()
    assert not list(tmp_path.glob(".linuxsecmonitor-build-*"))


def test_installer_avoids_system_setuptools_import_and_preserves_protected_install_checks():
    root = Path(__file__).resolve().parents[1]
    installer = (root / "install.sh").read_text(encoding="utf-8")
    pyproject = (root / "pyproject.toml").read_text(encoding="utf-8")
    requirements = (root / "requirements-build.txt").read_text(encoding="utf-8")
    assert "import pip, setuptools" not in installer
    assert '"$python_path" -m pip' not in installer
    assert "python=${PYTHON:-/usr/bin/python3}" in installer
    assert 'python_path=$(/usr/bin/readlink -f -- "$python")' in installer
    assert "build-wheel" in installer
    assert "-u PYTHONPATH -u PYTHONHOME -u VIRTUAL_ENV" in installer
    assert "trap on_exit EXIT" in installer
    assert '"$stage_dir/$wheel_file"' in installer
    assert '"$wheel_hash" || die \'Staged wheel hash does not match the validated wheel.\'' in installer
    assert "setuptools==80.9.0" in requirements
    assert "pip==25.3" in requirements
    assert 'requires = ["setuptools>=61"]' in pyproject
    assert "sys.version_info < (3, 11)" in installer
    assert installer.index("build-wheel") < installer.index("sudo -v")
    assert '"$release_dir/venv/bin/python" -I -m pip install --no-deps --no-index' in installer
    assert 'find "$release_dir" -xdev -type d -exec /usr/bin/chmod 0755' in installer
    assert 'find "$release_dir" -xdev -type f -perm /111 -exec /usr/bin/chmod 0755' in installer
    assert 'find "$release_dir" -xdev -type f ! -perm /111 -exec /usr/bin/chmod 0644' in installer
    assert 'sudo /usr/bin/find "$release_dir" -xdev \\( -type f -o -type d \\) \\( ! -uid 0 -o -perm /022 \\)' in installer
    assert 'runtime_cli_mode" == 755' in installer
    assert 'x["sha256"]' in installer
    assert '"$old_current" "$swap"' in installer
    assert 'rm -rf --one-file-system -- "$release_dir"' in installer
    wrapper_install = next(
        line for line in installer.splitlines()
        if "--wrapper-integration install" in line and "RUNTIME_ROOT/current" in line
    )
    assert wrapper_install.startswith("(cd / && env ")
    assert "sudo " not in wrapper_install
    assert "HOME=" not in wrapper_install
    apt_install = next(
        line for line in installer.splitlines()
        if "--apt-integration install" in line and "RUNTIME_ROOT/current" in line
    )
    timer_enable = next(line for line in installer.splitlines() if "systemctl enable --now" in line)
    assert installer.index(wrapper_install) < installer.index(apt_install) < installer.index(timer_enable)


def test_installer_runtime_module_commands_use_isolated_python_from_root():
    root = Path(__file__).resolve().parents[1]
    installer = (root / "install.sh").read_text(encoding="utf-8")
    runtime_commands = [line for line in installer.splitlines() if "-m main" in line]

    assert runtime_commands
    for command in runtime_commands:
        assert "(cd / &&" in command
        assert "-I -m main" in command
        if "sudo " in command:
            assert "sudo /usr/bin/env -i" in command
            assert "HOME=/root" in command
            assert "PYTHONNOUSERSITE=1" in command

    privileged_python_commands = [
        line for line in installer.splitlines()
        if "sudo " in line and "python" in line
    ]
    assert privileged_python_commands
    for command in privileged_python_commands:
        assert "(cd / &&" in command
        assert "sudo /usr/bin/env -i" in command
        assert " -I " in command


def test_isolated_runtime_import_ignores_untrusted_checkout_cwd_and_pythonpath(tmp_path):
    untrusted_checkout = tmp_path / "LinuxSecMonitor"
    untrusted_checkout.mkdir()
    (untrusted_checkout / "main.py").write_text(
        "print('UNTRUSTED_CHECKOUT')\n", encoding="utf-8",
    )

    runtime_venv = tmp_path / "protected-runtime" / "venv"
    subprocess.run(
        [sys.executable, "-m", "venv", "--without-pip", str(runtime_venv)],
        cwd="/", env={"PATH": os.defpath, "HOME": str(tmp_path)},
        check=True, capture_output=True, text=True,
    )
    runtime_python = runtime_venv / "bin" / "python"
    purelib = subprocess.run(
        [str(runtime_python), "-I", "-c", "import sysconfig; print(sysconfig.get_paths()['purelib'])"],
        cwd="/", env={"PATH": os.defpath, "HOME": str(tmp_path)},
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    installed_main = Path(purelib) / "main.py"
    installed_main.write_text("print(__file__)\n", encoding="utf-8")

    result = subprocess.run(
        [str(runtime_python), "-I", "-m", "main"],
        cwd=untrusted_checkout,
        env={
            "PATH": os.defpath,
            "HOME": str(tmp_path),
            "PYTHONPATH": str(untrusted_checkout),
            "PYTHONHOME": str(untrusted_checkout),
        },
        check=True, capture_output=True, text=True,
    )

    assert Path(result.stdout.strip()).resolve() == installed_main.resolve()


def test_installer_failure_rollback_restores_runtime_and_removes_first_install_hooks():
    root = Path(__file__).resolve().parents[1]
    installer = (root / "install.sh").read_text(encoding="utf-8")
    rollback = installer.split("rollback() {", 1)[1].split("\non_exit() {", 1)[0]

    assert "local result=$1" in rollback
    assert "set +e" in rollback
    assert 'local result=$?' in installer.split("on_exit() {", 1)[1].split("\n}\ntrap on_exit EXIT", 1)[0]
    assert 'rollback "$result"' in installer
    assert "trap on_exit EXIT" in installer
    assert "trap 'if [[ ${lock_owned:-0} == 1 ]]" not in installer
    assert "if (( activated == 1 )); then" in rollback
    assert 'if (( apt_was_present == 0 )); then' in rollback
    assert "(cd / && sudo /usr/bin/env -i" in rollback
    assert '"$release_dir/venv/bin/linuxsecmonitor" --apt-integration uninstall' in rollback
    assert 'sudo /usr/bin/ln -s -- "$old_current" "$swap"' in rollback
    assert 'sudo /usr/bin/rm -f -- "$RUNTIME_ROOT/current"' in rollback
    assert 'sudo /usr/bin/rm -rf --one-file-system -- "$release_dir"' in rollback
    assert 'sudo /usr/bin/rm -rf --one-file-system -- "$stage_dir"' in rollback
    assert 'if (( wrapper_attempted == 1 )); then' in rollback


def test_installer_exit_handler_preserves_failure_status_for_rollback():
    root = Path(__file__).resolve().parents[1]
    installer = (root / "install.sh").read_text(encoding="utf-8")
    handler = installer.split("on_exit() {", 1)[1].split("\n}\ntrap on_exit EXIT", 1)[0]
    shell = f'''set -Eeuo pipefail
rollback() {{
    local status=$1
    printf 'ROLLBACK_STATUS=%s\\n' "$status"
    exit "$status"
}}
on_exit() {{{handler}
}}
trap on_exit EXIT
exit 37
'''

    result = subprocess.run(
        ["/usr/bin/bash", "-c", shell],
        check=False, capture_output=True, text=True,
    )

    assert result.returncode == 37
    assert "ROLLBACK_STATUS=37" in result.stdout


def test_protected_runtime_modes_allow_execution_and_deny_untrusted_writes(tmp_path):
    runtime = tmp_path / "release"
    runtime_venv = runtime / "venv"
    runtime_bin = runtime_venv / "bin"
    source_checkout = tmp_path / "LinuxSecMonitor"
    marker = runtime / ".linuxsecmonitor-release"

    previous_umask = os.umask(0o077)
    try:
        subprocess.run(
            [sys.executable, "-m", "venv", "--without-pip", str(runtime_venv)],
            cwd="/", env={"PATH": os.defpath, "HOME": str(tmp_path)},
            check=True, capture_output=True, text=True,
        )
        source_checkout.mkdir()
        runtime_python = runtime_bin / "python"
        purelib = subprocess.run(
            [str(runtime_python), "-I", "-c", "import sysconfig; print(sysconfig.get_paths()['purelib'])"],
            cwd="/", env={"PATH": os.defpath, "HOME": str(tmp_path)},
            check=True, capture_output=True, text=True,
        ).stdout.strip()
        site_packages = Path(purelib)
        installed_main = site_packages / "main.py"
        installed_main.write_text("def main(): print(__file__)\n", encoding="utf-8")
        cli = runtime_bin / "linuxsecmonitor"
        cli.write_text(
            f"#!{runtime_python}\nfrom main import main\nmain()\n",
            encoding="utf-8",
        )
        cli.chmod(0o700)
        (source_checkout / "main.py").write_text(
            "raise RuntimeError('untrusted checkout was imported')\n", encoding="utf-8",
        )
    finally:
        os.umask(previous_umask)

    policy = (
        ["/usr/bin/find", str(runtime), "-xdev", "-type", "d", "-exec", "/usr/bin/chmod", "0755", "--", "{}", "+"],
        ["/usr/bin/find", str(runtime), "-xdev", "-type", "f", "-perm", "/111", "-exec", "/usr/bin/chmod", "0755", "--", "{}", "+"],
        ["/usr/bin/find", str(runtime), "-xdev", "-type", "f", "!", "-perm", "/111", "-exec", "/usr/bin/chmod", "0644", "--", "{}", "+"],
    )
    for command in policy:
        subprocess.run(command, check=True, capture_output=True, text=True)
    marker.write_text("release receipt\n", encoding="utf-8")
    marker.chmod(0o600)

    directories = [runtime, runtime / "venv", runtime_bin, runtime / "venv" / "lib", site_packages]
    for directory in directories:
        assert stat.S_IMODE(directory.stat().st_mode) == 0o755
        assert stat.S_IMODE(directory.stat().st_mode) & 0o022 == 0
    assert stat.S_IMODE(cli.stat().st_mode) == 0o755
    assert stat.S_IMODE(installed_main.stat().st_mode) == 0o644
    assert stat.S_IMODE(marker.stat().st_mode) == 0o600
    for path in runtime.rglob("*"):
        if path.is_dir():
            assert stat.S_IMODE(path.stat().st_mode) == 0o755
        elif not path.is_symlink() and path != marker:
            mode = stat.S_IMODE(path.stat().st_mode)
            assert mode in {0o644, 0o755}
            assert mode & 0o022 == 0

    result = subprocess.run(
        [str(cli)], cwd=source_checkout,
        env={"PATH": os.defpath, "HOME": str(tmp_path)},
        check=True, capture_output=True, text=True,
    )
    assert Path(result.stdout.strip()).resolve() == installed_main.resolve()

    # Model a non-owner's effective permission bits: root-owned 0755/0644 paths
    # are seen as r-x/r-x and r--/r-- by ordinary users. Remove owner writes as
    # well here so the test process can prove the filesystem denies mutation.
    try:
        for directory in directories:
            directory.chmod(0o555)
        cli.chmod(0o555)
        installed_main.chmod(0o444)
        if os.geteuid() != 0:
            with pytest.raises(PermissionError):
                installed_main.write_text("modified\n", encoding="utf-8")
            with pytest.raises(PermissionError):
                (site_packages / "untrusted.py").write_text("x\n", encoding="utf-8")
        result = subprocess.run(
            [str(cli)], cwd=source_checkout,
            env={"PATH": os.defpath, "HOME": str(tmp_path)},
            check=True, capture_output=True, text=True,
        )
        assert Path(result.stdout.strip()).resolve() == installed_main.resolve()
    finally:
        for directory in directories:
            directory.chmod(0o755)
        cli.chmod(0o755)
        installed_main.chmod(0o644)


def test_pinned_pip_runner_uses_a_private_umask_for_wheel_metadata():
    from scanner.deployment import _ISOLATED_PIP_ENTRYPOINT

    assert "os.umask(0o077)" in _ISOLATED_PIP_ENTRYPOINT


def test_prepare_build_tree_rejects_symlink_inputs(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "pyproject.toml").symlink_to(tmp_path / "outside")
    destination = tmp_path / "build"

    with pytest.raises(ValueError, match="symlink"):
        prepare_build_tree(source, destination)
    assert not destination.exists()


def test_installer_pins_systemd_unit_contents_before_root_staging():
    root = Path(__file__).resolve().parents[1]
    installer = (root / "install.sh").read_text(encoding="utf-8")
    expected = {
        "SERVICE_SHA256": hashlib.sha256(
            (root / "systemd/linuxsecmonitor-signatures.service").read_bytes()
        ).hexdigest(),
        "TIMER_SHA256": hashlib.sha256(
            (root / "systemd/linuxsecmonitor-signatures.timer").read_bytes()
        ).hexdigest(),
    }
    for name, digest in expected.items():
        match = re.search(rf"readonly {name}=([0-9a-f]{{64}})", installer)
        assert match is not None
        assert match.group(1) == digest
    assert '"$stage_dir/$SERVICE_NAME" "/etc/systemd/system/$SERVICE_NAME"' in installer
    assert '"$stage_dir/$TIMER_NAME" "/etc/systemd/system/$TIMER_NAME"' in installer
