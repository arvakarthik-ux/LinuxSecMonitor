import json
import os
import stat

import pytest

from scanner.allowlist import AllowlistError, add_hash, load_hashes


def test_allowlist_requires_root_before_touching_paths(tmp_path):
    try:
        add_hash("sha256:" + "a" * 64, "reviewed", allowlist_path=tmp_path / "a.json", audit_path=tmp_path / "a.log", uid=1000)
    except AllowlistError as exc:
        assert "root privileges" in str(exc)
    else:
        raise AssertionError("unprivileged allowlist update was accepted")


def test_allowlist_rejects_invalid_hash():
    try:
        add_hash("sha256:ABC", "reviewed", uid=0)
    except AllowlistError as exc:
        assert "lowercase hexadecimal" in str(exc)
    else:
        raise AssertionError("invalid hash was accepted")


def test_cli_exposes_allowlist_add_command():
    import main

    assert main.main(["allowlist", "add", "sha256:ABC", "--reason", "reviewed"]) == 1


def _write_allowlist(path, hashes):
    path.write_text(json.dumps({
        "hashes": hashes,
        "paths": [],
        "reasons": ["reviewed" for _ in hashes],
    }))
    path.chmod(0o644)


def test_load_allowlist_returns_empty_for_missing_file(tmp_path):
    assert load_hashes(tmp_path / "missing.json", require_root_owned=False) == frozenset()


def test_load_allowlist_deduplicates_valid_hashes(tmp_path):
    digest = "sha256:" + "a" * 64
    path = tmp_path / "allowlist.json"
    _write_allowlist(path, [digest, digest])

    assert load_hashes(path, require_root_owned=False) == frozenset({digest})


@pytest.mark.parametrize("contents", [
    '{"hashes":[],"hashes":[],"paths":[],"reasons":[]}',
    '{"hashes":["sha256:ABC"],"paths":[],"reasons":["reviewed"]}',
    '{"hashes":["sha256:' + "a" * 64 + '","paths":[],"reasons":[]}',
])
def test_load_allowlist_rejects_corrupt_or_ambiguous_entries(tmp_path, contents):
    path = tmp_path / "allowlist.json"
    path.write_text(contents)
    path.chmod(0o644)

    with pytest.raises(AllowlistError):
        load_hashes(path, require_root_owned=False)


def test_load_allowlist_rejects_symlinks_and_writable_files(tmp_path):
    target = tmp_path / "target.json"
    _write_allowlist(target, [])
    link = tmp_path / "link.json"
    link.symlink_to(target)
    with pytest.raises(AllowlistError):
        load_hashes(link, require_root_owned=False)

    target.chmod(stat.S_IMODE(target.stat().st_mode) | stat.S_IWOTH)
    with pytest.raises(AllowlistError):
        load_hashes(target, require_root_owned=False)


def test_repository_allowlist_suppresses_only_clean_complete_heuristics(monkeypatch):
    from scanner.allowlist import load_hashes
    from src.wrapper.core import _apply_repository_allowlist
    from src.wrapper.report import render_terminal

    content_hash = "a" * 64
    monkeypatch.setattr("scanner.allowlist.load_hashes", lambda: frozenset({"sha256:" + content_hash}))
    report = {
        "coverage_complete": True,
        "malware_findings": [],
        "security_findings": [{"kind": "security", "path": "setup.sh"}],
        "findings": [{"kind": "security", "path": "setup.sh"}],
    }

    _apply_repository_allowlist(report, content_hash)

    assert report["security_findings"] == []
    assert report["suppressed_security_findings"] == [{"kind": "security", "path": "setup.sh"}]
    assert "✓ Previously reviewed (hash: aaaaaaaaaaaa...)" in render_terminal(report)


@pytest.mark.parametrize("changes", [
    {"coverage_complete": False},
    {"malware_findings": [{"kind": "confirmed_malware"}]},
])
def test_repository_allowlist_never_suppresses_incomplete_or_confirmed_malware(monkeypatch, changes):
    monkeypatch.setattr("scanner.allowlist.load_hashes", lambda: frozenset({"sha256:" + "a" * 64}))
    from src.wrapper.core import _apply_repository_allowlist

    report = {
        "coverage_complete": True,
        "malware_findings": [],
        "security_findings": [{"kind": "security", "path": "setup.sh"}],
        "findings": [{"kind": "security", "path": "setup.sh"}],
        **changes,
    }
    before = list(report["security_findings"])

    _apply_repository_allowlist(report, "a" * 64)

    assert report["security_findings"] == before
    assert report.get("allowlisted") is not True
