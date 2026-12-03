"""Strict, fail-closed tests for headless policy."""

from __future__ import annotations

import json
import os

import pytest

from scanner.policy import HeadlessPolicy, PolicyError, hash_token, load_policy


HASH = "sha256:" + "a" * 64


def _write(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")
    path.chmod(0o600)
    return path


def test_absent_policy_is_interactive_only(tmp_path):
    policy = load_policy(tmp_path / "missing.json", require_root_owned=False)

    assert policy == HeadlessPolicy()
    assert not policy.approves(HASH, coverage_complete=True, malware_detected=False, scanner_error=False)


def test_exact_hash_preapproves_only_complete_clean_result(tmp_path):
    policy = load_policy(
        _write(tmp_path / "policy.json", {"mode": "fail-closed", "auto_allow_hashes": [HASH], "json_output": True}),
        require_root_owned=False,
    )

    assert policy.approves(HASH, coverage_complete=True, malware_detected=False, scanner_error=False)
    assert not policy.approves(HASH, coverage_complete=False, malware_detected=False, scanner_error=False)
    assert not policy.approves(HASH, coverage_complete=True, malware_detected=True, scanner_error=False)
    assert not policy.approves(HASH, coverage_complete=True, malware_detected=False, scanner_error=True)


@pytest.mark.parametrize("body", [
    b'{"mode":"fail-closed","mode":"allow"}',
    json.dumps({"mode": "allow"}).encode(),
    json.dumps({"auto_allow_hashes": ["sha256:" + "A" * 64]}).encode(),
    json.dumps({"unknown": True}).encode(),
    json.dumps({"json_output": 1}).encode(),
])
def test_malformed_or_unsafe_policy_fails_closed(tmp_path, body):
    path = tmp_path / "policy.json"
    path.write_bytes(body)
    path.chmod(0o600)

    with pytest.raises(PolicyError):
        load_policy(path, require_root_owned=False)


def test_policy_rejects_group_writable_file(tmp_path):
    path = _write(tmp_path / "policy.json", {"auto_allow_hashes": []})
    path.chmod(0o660)

    with pytest.raises(PolicyError, match="writable"):
        load_policy(path, require_root_owned=False)


def test_policy_rejects_symlink(tmp_path):
    target = _write(tmp_path / "real.json", {"auto_allow_hashes": []})
    path = tmp_path / "policy.json"
    path.symlink_to(target)

    with pytest.raises(PolicyError, match="symlink"):
        load_policy(path, require_root_owned=False)


def test_hash_token_validation():
    assert hash_token("a" * 64) == HASH
    with pytest.raises(ValueError):
        hash_token("A" * 64)
