"""Tests for safe, unprivileged packaging validation."""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import os
import re
import zipfile
from pathlib import Path

import pytest

from scanner.deployment import WheelValidationError, prepare_build_tree, validate_wheel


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
    for name in ("pyproject.toml", "lsm_build_backend.py", "README.md", "main.py"):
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
