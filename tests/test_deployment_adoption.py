"""Regression coverage for receipt recovery/adoption validation."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
from pathlib import Path

import pytest

from scanner.apt_lifecycle import hook_contents
from scanner import deployment_adoption
from scanner.deployment_adoption import validate_partial_deployment

ROOT = Path(__file__).resolve().parents[1]
SERVICE = ROOT / "systemd/linuxsecmonitor-signatures.service"
TIMER = ROOT / "systemd/linuxsecmonitor-signatures.timer"
SERVICE_HASH = "eb2f00db7a4c218e5fe2ae695d6b88895d20ac46045c6809a98ef4c3690bcf0d"
TIMER_HASH = "ff9d4be398cbc4373abcb730615598508dd133bc7312d497bf170f8c90c4e39e"
LEGACY_SERVICE_HASHES = (
    "20f0e7dc5cf683fb2af05903795bf9c4eac8377300145011a3147b4067b105c0",
    "40aa5f5c8e187e1ac7a81d72cdb8ba355df7653bfba20ad41b87d39e961e9f2f",
)


def _fixture(root: Path) -> dict[str, Path | str | int]:
    uid = os.geteuid()
    runtime = root / "opt/linuxsecmonitor"
    releases = runtime / "releases"
    release_name = (
        "release-0.1.0-"
        "6b24f37adf8f0d5ff9f79b15f7494ce003e86e945d6c072fa8150bc4ddbb989c-"
        "20261203T180654Z-5399"
    )
    release = releases / release_name
    venv_bin = release / "venv/bin"
    venv_bin.mkdir(parents=True)
    os.chmod(runtime, 0o755)
    os.chmod(releases, 0o755)
    os.chmod(release, 0o755)
    os.chmod(release / "venv", 0o700)
    os.chmod(venv_bin, 0o700)
    wheel_hash = release_name.split("-")[2]
    marker = (
        "format=1\nversion=0.1.0\n"
        f"wheel_sha256={wheel_hash}\nrelease={release}\n"
    )
    marker_path = release / ".linuxsecmonitor-release"
    marker_path.write_text(marker, encoding="utf-8")
    marker_path.chmod(0o600)
    current = runtime / "current"
    current.symlink_to(release)

    state_dir = root / "var/lib/linuxsecmonitor"
    apt_dir = root / "etc/apt/apt.conf.d"
    systemd_dir = root / "etc/systemd/system"
    for path in (state_dir, apt_dir, systemd_dir):
        path.mkdir(parents=True, exist_ok=True)
        path.chmod(0o755)
    apt_python = f"{current}/venv/bin/python"
    hook = hook_contents(apt_python)
    hook_path = apt_dir / "00linuxsecmonitor"
    hook_path.write_bytes(hook)
    state_path = state_dir / "apt-integration.json"
    state_path.write_text(json.dumps({
        "format": 1,
        "hook_sha256": hashlib.sha256(hook).hexdigest(),
        "hook_name": "00linuxsecmonitor",
        "python": apt_python,
    }, sort_keys=True) + "\n", encoding="utf-8")
    service_path = systemd_dir / SERVICE.name
    timer_path = systemd_dir / TIMER.name
    service_path.write_bytes(SERVICE.read_bytes())
    timer_path.write_bytes(TIMER.read_bytes())
    for path in (hook_path, state_path, service_path, timer_path):
        path.chmod(0o644)
    return {
        "runtime": runtime,
        "state": state_dir,
        "hook": hook_path,
        "apt_state": state_path,
        "service": service_path,
        "timer": timer_path,
        "release": release,
        "marker": marker_path,
        "current": current,
        "uid": uid,
        "expected_service": SERVICE_HASH,
        "expected_timer": TIMER_HASH,
        "marker_data": marker,
    }


def _verify(state: dict[str, Path | str | int], *, enabled=True, active=True):
    runtime = state["runtime"]
    return validate_partial_deployment(
        runtime_root=runtime,
        state_dir=state["state"],
        apt_hook_path=state["hook"],
        apt_state_path=state["apt_state"],
        service_path=state["service"],
        timer_path=state["timer"],
        expected_service_sha256=state["expected_service"],
        expected_timer_sha256=state["expected_timer"],
        expected_uid=state["uid"],
        timer_enabled=enabled,
        timer_active=active,
    )


def _tree_digest(root: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        info = path.lstat()
        digest.update(f"{rel}\0{stat.S_IFMT(info.st_mode)}:{stat.S_IMODE(info.st_mode)}:{info.st_uid}\0".encode())
        if stat.S_ISLNK(info.st_mode):
            digest.update(os.readlink(path).encode())
        elif stat.S_ISREG(info.st_mode):
            digest.update(path.read_bytes())
    return digest.hexdigest()


def test_exact_debian_partial_state_is_valid_adoption_candidate(tmp_path):
    state = _fixture(tmp_path)

    version, wheel_hash, active = _verify(state)

    assert (version, wheel_hash) == ("0.1.0", "6b24f37adf8f0d5ff9f79b15f7494ce003e86e945d6c072fa8150bc4ddbb989c")
    assert active == state["release"]
    assert stat.S_IMODE((active / "venv").stat().st_mode) == 0o700


@pytest.mark.parametrize("legacy_hash", LEGACY_SERVICE_HASHES)
def test_adoption_validator_recognizes_exact_legacy_service_hash(monkeypatch, legacy_hash):
    real_sha256 = deployment_adoption.hashlib.sha256

    class LegacyDigest:
        def hexdigest(self):
            return legacy_hash

    monkeypatch.setattr(deployment_adoption.hashlib, "sha256", lambda data=b"": LegacyDigest() if data == b"legacy" else real_sha256(data))
    deployment_adoption.validate_systemd_artifacts(b"legacy", TIMER.read_bytes(), SERVICE_HASH, TIMER_HASH)


def test_adoption_validator_rejects_modified_service():
    with pytest.raises(ValueError, match="service hash"):
        deployment_adoption.validate_systemd_artifacts(b"modified", TIMER.read_bytes(), SERVICE_HASH, TIMER_HASH)


@pytest.mark.parametrize("mutation,diagnostic", [
    ("missing_state", "apt-integration.json"),
    ("malformed_state", "malformed JSON"),
    ("duplicate_state", "duplicate JSON key"),
    ("checksum", "checksum"),
    ("interpreter", "interpreter path"),
    ("service", "service hash"),
    ("timer", "timer hash"),
    ("marker", "marker"),
    ("marker_path", "marker format or path mismatch"),
    ("release_path", "outside the expected releases"),
    ("writable_runtime", "writable"),
    ("hook_symlink", "regular file"),
    ("hook_mode", "unsafe permissions"),
    ("unsafe_link_target", "unsafe target"),
    ("unit_symlink", "regular file"),
    ("wrong_owner", "ownership"),
    ("timer_disabled", "timer is not enabled"),
])
def test_invalid_adoption_candidate_is_rejected_without_mutation(tmp_path, mutation, diagnostic):
    state = _fixture(tmp_path)
    if mutation == "missing_state":
        state["apt_state"].unlink()
    elif mutation == "malformed_state":
        state["apt_state"].write_text("{not json", encoding="utf-8")
    elif mutation == "duplicate_state":
        state["apt_state"].write_text(
            '{"format":1,"format":1,"hook_sha256":"x",'
            '"hook_name":"00linuxsecmonitor","python":"x"}',
            encoding="utf-8",
        )
    elif mutation == "checksum":
        data = json.loads(state["apt_state"].read_text())
        data["hook_sha256"] = "0" * 64
        state["apt_state"].write_text(json.dumps(data), encoding="utf-8")
    elif mutation == "interpreter":
        data = json.loads(state["apt_state"].read_text())
        data["python"] = "/tmp/attacker/python"
        state["apt_state"].write_text(json.dumps(data), encoding="utf-8")
    elif mutation in {"service", "timer"}:
        state[mutation].write_text("modified foreign unit\n", encoding="utf-8")
    elif mutation == "marker":
        state["marker"].write_text(state["marker_data"] + "extra=1\n", encoding="utf-8")
    elif mutation == "marker_path":
        state["marker"].write_text(
            state["marker_data"].replace(f"release={state['release']}", "release=/tmp/other"),
            encoding="utf-8",
        )
    elif mutation == "release_path":
        (tmp_path / "outside").mkdir()
        state["current"].unlink()
        state["current"].symlink_to(tmp_path / "outside")
    elif mutation == "writable_runtime":
        (state["release"] / "venv").chmod(0o777)
    elif mutation == "hook_symlink":
        state["hook"].unlink()
        state["hook"].symlink_to(state["apt_state"])
    elif mutation == "hook_mode":
        state["hook"].chmod(0o666)
    elif mutation == "unsafe_link_target":
        target = tmp_path / "writable-target"
        target.write_text("unsafe\n", encoding="utf-8")
        target.chmod(0o666)
        (state["release"] / "venv/bin/unsafe-link").symlink_to(target)
    elif mutation == "unit_symlink":
        state["service"].unlink()
        state["service"].symlink_to(state["timer"])
    elif mutation == "wrong_owner":
        state["uid"] = os.geteuid() + 1

    before = _tree_digest(tmp_path)
    with pytest.raises((ValueError, OSError), match=diagnostic):
        _verify(state, enabled=mutation != "timer_disabled")
    assert _tree_digest(tmp_path) == before


def test_installer_adopts_atomically_and_rollback_restores_all_baseline_artifacts():
    installer = (ROOT / "install.sh").read_text(encoding="utf-8")
    rollback = installer.split("rollback() {", 1)[1].split("\non_exit() {", 1)[0]

    assert "deployment_adoption=1" in installer
    assert "sudo /usr/bin/ln -- \"$adopt_tmp\" \"$RECEIPT\"" in installer
    assert "regular file:0:600" in installer
    assert "sudo /usr/bin/cmp -s -- \"$RECEIPT\" \"$build_root/adopted.receipt\"" in installer
    assert '"$backup_dir/apt-hook" "$APT_HOOK"' in rollback
    assert '"$backup_dir/apt-state" "$APT_STATE"' in rollback
    assert '"$backup_dir/$SERVICE_NAME"' in rollback
    assert '"$backup_dir/$TIMER_NAME"' in rollback
    assert 'systemctl enable "$TIMER_NAME"' in rollback
    assert 'systemctl disable "$TIMER_NAME"' in rollback
    assert 'systemctl start "$TIMER_NAME"' in rollback
    assert 'systemctl stop "$TIMER_NAME"' in rollback
    assert 'restore_wrapper_snapshot' in rollback
    assert 'sudo /usr/bin/rm -rf --one-file-system -- "$release_dir"' in rollback
    assert 'sudo /usr/bin/rm -rf --one-file-system -- "$old_current"' not in rollback
    assert 'An unrelated signature service already occupies' in installer


def test_installer_trusts_receipt_verified_legacy_service_and_updates_receipt_on_success():
    installer = (ROOT / "install.sh").read_text(encoding="utf-8")
    receipt_check = installer.split("if sudo /usr/bin/test -e \"$RECEIPT\"", 1)[1].split("\nfi", 1)[0]
    assert f"readonly LEGACY_SERVICE_SHA256={LEGACY_SERVICE_HASHES[0]}" in installer
    assert f"readonly OLDER_LEGACY_SERVICE_SHA256={LEGACY_SERVICE_HASHES[1]}" in installer
    assert '[[ "$installed_service_hash" == "$existing_service_hash" ]]' in receipt_check
    assert '"$existing_service_hash" == "$SERVICE_SHA256"' in receipt_check
    assert '"$existing_service_hash" == "$LEGACY_SERVICE_SHA256"' in receipt_check
    assert '"$existing_service_hash" == "$OLDER_LEGACY_SERVICE_SHA256"' in receipt_check
    assert '"$adopted_service_hash" == "$LEGACY_SERVICE_SHA256"' in installer
    assert '"$adopted_service_hash" == "$OLDER_LEGACY_SERVICE_SHA256"' in installer
    assert 'service_sha256=%s\\ntimer_sha256=%s\\n' in installer
    assert '"$version" "$wheel_hash" "$release_dir" "$SERVICE_SHA256" "$TIMER_SHA256" >"$build_root/deployment.receipt"' in installer


def test_upgrade_rollback_restores_original_receipt_service_timer_and_release():
    installer = (ROOT / "install.sh").read_text(encoding="utf-8")
    rollback = installer.split("rollback() {", 1)[1].split("\non_exit() {", 1)[0]
    assert 'sudo /usr/bin/install -o root -g root -m 0600 -- "$RECEIPT" "$backup_dir/deployment.receipt"' in installer
    assert 'sudo /usr/bin/install -o root -g root -m 0600 -- "$backup_dir/deployment.receipt" "$RECEIPT"' in rollback
    assert '"$backup_dir/$SERVICE_NAME" "/etc/systemd/system/$SERVICE_NAME"' in rollback
    assert '"$backup_dir/$TIMER_NAME" "/etc/systemd/system/$TIMER_NAME"' in rollback
    assert 'sudo /usr/bin/mv -Tf -- "$swap" "$RUNTIME_ROOT/current"' in rollback
    assert 'sudo /usr/bin/systemctl start "$TIMER_NAME"' in rollback


def test_installer_wrapper_snapshot_restores_invoking_users_prior_state(tmp_path):
    installer = (ROOT / "install.sh").read_text(encoding="utf-8")
    restore_body = installer.split("restore_wrapper_snapshot() {", 1)[1].split(
        "\nsnapshot_wrapper_state() {", 1,
    )[0].rstrip().removesuffix("}")
    snapshot_body = installer.split("snapshot_wrapper_state() {", 1)[1].split(
        "\nrollback() {", 1,
    )[0].rstrip().removesuffix("}")
    home = tmp_path / "user-home"
    wrapper_dir = home / ".local/bin"
    wrapper_dir.mkdir(parents=True)
    shim = wrapper_dir / "lsmonitor-git"
    link = wrapper_dir / "git"
    rc = home / ".bashrc"
    backup = home / ".bashrc.linuxsecmonitor.bak"
    shim.write_text("old wrapper\n", encoding="utf-8")
    shim.chmod(0o755)
    link.symlink_to(shim.name)
    rc.write_text("old shell config\n", encoding="utf-8")
    backup.write_text("old backup\n", encoding="utf-8")
    status = json.dumps({
        "wrapper_dir": str(wrapper_dir),
        "wrappers": [{"shim_path": str(shim), "path_link": str(link)}],
        "rc_file": str(rc),
    })
    env = {
        "PATH": "/usr/bin:/bin",
        "BUILD_ROOT": str(tmp_path),
        "PYTHON_PATH": os.sys.executable,
        "STATUS_JSON": status,
    }
    snapshot_script = f'''set -eu
build_root="$BUILD_ROOT"
wrapper_snapshot="$BUILD_ROOT/wrapper-state"
python_path="$PYTHON_PATH"
wrapper_snapshot_ready=0
snapshot_wrapper_state() {{{snapshot_body}
}}
snapshot_wrapper_state "$STATUS_JSON"
'''
    subprocess.run(["/usr/bin/bash", "-c", snapshot_script], env=env, check=True)

    shim.write_text("new wrapper\n", encoding="utf-8")
    link.unlink()
    rc.write_text("new shell config\n", encoding="utf-8")
    backup.unlink()

    restore_script = f'''set -eu
wrapper_snapshot="$BUILD_ROOT/wrapper-state"
python_path="$PYTHON_PATH"
wrapper_snapshot_ready=1
info() {{ :; }}
restore_wrapper_snapshot() {{{restore_body}
}}
restore_wrapper_snapshot
'''
    subprocess.run(["/usr/bin/bash", "-c", restore_script], env=env, check=True)
    assert shim.read_text(encoding="utf-8") == "old wrapper\n"
    assert shim.stat().st_mode & 0o777 == 0o755
    assert link.is_symlink() and os.readlink(link) == shim.name
    assert rc.read_text(encoding="utf-8") == "old shell config\n"
    assert backup.read_text(encoding="utf-8") == "old backup\n"
