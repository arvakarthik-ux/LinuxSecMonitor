"""Offline tests for repository static review heuristics and safe walking."""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from scanner import repository_security_scanner as scanner


def test_kali_os_release_standard_symlink_uses_fixed_target():
    link_info = SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0)

    assert scanner._os_release_symlink_target(
        "../usr/lib/os-release", link_info,
    ) == Path("/usr/lib/os-release")


def test_os_release_rejects_unexpected_link_and_untrusted_metadata():
    trusted_link = SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0)
    for target in ("/etc/passwd", "../../tmp/os-release", "../usr/lib/other"):
        with pytest.raises(OSError):
            scanner._os_release_symlink_target(target, trusted_link)

    with pytest.raises(OSError):
        scanner._os_release_symlink_target(
            "../usr/lib/os-release",
            SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=1000),
        )
    with pytest.raises(OSError):
        scanner._os_release_symlink_target(
            "../usr/lib/os-release",
            SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=0),
        )

    assert scanner._trusted_root_owned(SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o644))
    assert not scanner._trusted_root_owned(SimpleNamespace(st_uid=1000, st_mode=stat.S_IFREG | 0o644))
    assert not scanner._trusted_root_owned(SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o664))


def _analyze(path: str, content: bytes):
    findings = []
    seen = set()
    error = scanner._analyze_file(path, content, findings, seen)
    return findings, error


def scanner_rule_matches(rule_id: str, line: bytes) -> bool:
    # Keep these test oracles separate from the production rule table so a
    # broken or removed production pattern cannot define its own expectation.
    expected_patterns = {
        "encoded-command-decoding": re.compile(
            rb"(?im)(?:^|[|;&])\s*base64\s+(?:--decode|-d)\b"
        ),
        "obfuscation-base64-exec": re.compile(
            rb"(?im)base64\s+(?:--decode|-d)\s*\|\s*"
            rb"(?:python[23]?|perl|ruby|php|node|(?:ba|z|k|da)?sh)\b"
        ),
    }
    pattern = expected_patterns.get(rule_id)
    return pattern is not None and pattern.search(line) is not None


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("docs/security.md", "documentation"),
        ("README.rst", "documentation"),
        ("src/README", "documentation"),
        ("tests/example.py", "test-or-fixture"),
        ("src/test_parser.py", "test-or-fixture"),
        ("fixtures/payload.bin", "test-or-fixture"),
        ("src/module.py", "repository-file"),
    ],
)
def test_finding_context_classification(path, expected):
    assert scanner._finding_context(path) == expected


def test_finding_context_is_serialized_and_appended_for_positional_compatibility():
    finding = scanner.RepositorySecurityFinding(
        "rule", "medium", "docs/README.md", "evidence", "review",
        7, "a" * 64, 1, 2, 3, 4,
    )

    assert finding.end_line == 4
    assert finding.context == "repository-file"
    assert finding.to_dict()["context"] == "repository-file"


def test_analyzed_findings_receive_context():
    fixture = bytes.fromhex("2d2d2d2d2d424547494e2050524956415445204b45592d2d2d2d2d0a")
    findings, error = _analyze("docs/test_fixture.md", fixture)

    assert error is None
    assert findings[0].context == "test-or-fixture"
    assert findings[0].to_dict()["context"] == "test-or-fixture"


def test_destructive_disk_overwrite_detects_command_with_device_target():
    positive_cases = (
        b"dd if=" + b"/dev/zero of=/dev/sda",
        b"sudo /sbin/fdisk " + b"/dev/sda",
        b"parted " + b"/dev/sda mklabel gpt",
        b"mkfs.ext4 " + b"/dev/sda1",
        b"shred -n 3 " + b"/dev/sda",
        b"wipefs --all " + b"/dev/sda",
        b"echo start; fdisk " + b"/dev/sda",
        b"(parted " + b"/dev/sda mklabel gpt)",
    )
    for command in positive_cases:
        findings, error = _analyze("script.sh", command)

        assert error is None
        assert any(item.rule_id == "destructive-disk-overwrite" for item in findings)


@pytest.mark.parametrize(
    "content",
    [
        b"Install fdisk, parted, and gparted to manage partitions.\n",
        b"The fdisk command can edit partition tables.\n",
        b"apt install fdisk parted gparted\n",
        b"Package names: fdisk parted gparted\n",
    ],
)
def test_destructive_disk_overwrite_ignores_package_names_and_prose(content):
    findings, error = _analyze("README.md", content)

    assert error is None
    assert not any(item.rule_id == "destructive-disk-overwrite" for item in findings)


def test_file_metadata_comparison_detects_mode_change_without_ctime_change():
    before = SimpleNamespace(
        st_dev=1, st_ino=2, st_mode=0o100644, st_uid=1000, st_gid=1000,
        st_size=12, st_mtime_ns=100, st_ctime_ns=200,
    )
    after = SimpleNamespace(
        st_dev=1, st_ino=2, st_mode=0o100600, st_uid=1000, st_gid=1000,
        st_size=12, st_mtime_ns=100, st_ctime_ns=200,
    )

    assert not scanner._same_file_metadata(before, after)


def test_add_once_deduplicates_repeated_coverage_limitations():
    limitations = []

    scanner._add_once(limitations, "Generated cache path excluded.")
    scanner._add_once(limitations, "Generated cache path excluded.")

    assert limitations == ["Generated cache path excluded."]


@pytest.mark.parametrize(
    ("config", "expected"),
    [
        (b"[core]\nhooksPath = /tmp/custom-hooks\n", (True, False, False)),
        (b'[includeIf "gitdir:~/work/"]\npath = ../shared-config\n', (False, True, False)),
        (b"[]\n", (False, False, True)),
        (b"core.hooksPath = hooks\n", (False, False, True)),
    ],
)
def test_git_hook_config_parser_reports_redirects_and_malformed_data(config, expected):
    assert scanner._git_hook_config_state(config) == expected


def test_valid_git_config_keys_and_quoted_subsections_remain_assessable(tmp_path, monkeypatch):
    valid = (
        b'[remote "origin"]\n'
        b'url = https://example.invalid/repo.git\n'
        b'fetch = +refs/heads/*:refs/remotes/origin/*\n'
        b'[branch "main\\\"line"]\n'
        b'remote = origin\n'
        b'merge = refs/heads/main\n'
    )
    flags = scanner._git_hook_config_analysis(valid)
    assert flags[:4] == (False, False, False, False)
    assert flags[4] == ()

    malformed = scanner._git_hook_config_analysis(
        b'[remote "unterminated]\nurl = https://example.invalid/repo.git\n'
    )
    assert malformed[2] is True
    assert "unsupported_section_form" in malformed[4]

    repository = tmp_path / "repo"
    local_config = repository / ".git" / "config"
    monkeypatch.setattr(scanner, "_system_git_config_path", lambda: Path("/etc/gitconfig"))
    result = scanner._assess_git_hook_config_coverage_with_reason_impl(
        repository,
        environ={"HOME": str(tmp_path), "GIT_CONFIG_NOSYSTEM": "true"},
        config_reader=lambda path: valid if Path(path) == local_config else None,
        hook_scanner=lambda _root: (True, "f" * 64, []),
    )

    assert result[0] == "complete"
    assert result[3] == "complete"
    assert result[4] == []


def test_git_hook_coverage_complete_requires_original_default_hook_review(tmp_path, monkeypatch):
    repository = tmp_path / "repo"
    git_dir = repository / ".git"
    home = tmp_path / "home"
    git_dir.mkdir(parents=True)
    home.mkdir()
    local_config = git_dir / "config"
    sources = {local_config: b"[core]\nrepositoryformatversion = 0\n"}
    monkeypatch.setattr(scanner, "_system_git_config_path", lambda: Path("/etc/gitconfig"))

    def read_config(path):
        return sources.get(Path(path))

    unreviewed = scanner.assess_git_hook_config_coverage(
        repository,
        environ={"HOME": str(home), "GIT_CONFIG_NOSYSTEM": "true"},
        config_reader=read_config,
        hook_scanner=lambda _root: (False, None, []),
    )
    assert unreviewed[0] == "incomplete"

    calls = []

    def review_original(root):
        calls.append(root)
        return (
            True,
            "f" * 64,
            [{
                "rule_id": "active-git-hook", "path": ".git/hooks/pre-commit",
                "severity": "MEDIUM", "line_number": None,
            }],
        )

    result = scanner.assess_git_hook_config_coverage(
        repository,
        environ={"HOME": str(home), "GIT_CONFIG_NOSYSTEM": "true"},
        config_reader=read_config,
        hook_scanner=review_original,
    )
    assert result[0] == "complete"
    assert calls == [repository.resolve()]
    assert result[1][0]["path"] == ".git/hooks/pre-commit"


def test_git_hook_coverage_linux_checks_established_system_config(tmp_path, monkeypatch):
    repository = tmp_path / "repo"
    git_dir = repository / ".git"
    home = tmp_path / "home"
    git_dir.mkdir(parents=True)
    home.mkdir()
    reads = []

    def read_config(path):
        path = Path(path)
        reads.append(path)
        if path == git_dir / "config":
            return b"[core]\nrepositoryformatversion = 0\n"
        return None

    monkeypatch.setattr(scanner.sys, "platform", "linux")
    monkeypatch.setattr(
        scanner,
        "_read_bounded_os_release",
        lambda: b"ID=kali\n",
    )
    result = scanner.assess_git_hook_config_coverage(
        repository,
        environ={"HOME": str(home)},
        config_reader=read_config,
        hook_scanner=lambda _root: (True, "a" * 64, []),
    )

    assert result[0] == "complete"
    assert Path("/etc/gitconfig") in reads


def test_git_hook_coverage_is_unavailable_on_unrecognized_platform(tmp_path, monkeypatch):
    repository = tmp_path / "repo"
    (repository / ".git").mkdir(parents=True)
    monkeypatch.setattr(scanner.sys, "platform", "freebsd")

    result = scanner.assess_git_hook_config_coverage(
        repository,
        environ={"HOME": str(tmp_path)},
        config_reader=lambda _path: pytest.fail("unsupported platform must stop before config reads"),
        hook_scanner=lambda _root: pytest.fail("unsupported platform must stop before hook review"),
    )

    assert result[0] == "unavailable"


@pytest.mark.parametrize(
    ("host_platform", "release_data"),
    [("freebsd", b"ID=freebsd\n"), ("linux", b"ID=fedora\n")],
)
def test_git_hook_coverage_is_unavailable_on_unsupported_platform(
    tmp_path, monkeypatch, host_platform, release_data,
):
    repository = tmp_path / "repo"
    (repository / ".git").mkdir(parents=True)
    release_reads = []
    monkeypatch.setattr(scanner.sys, "platform", host_platform)

    def read_os_release(path):
        release_reads.append(Path(path))
        return release_data

    monkeypatch.setattr(scanner, "_read_bounded_os_release", lambda: read_os_release(Path("/etc/os-release")))
    result = scanner.assess_git_hook_config_coverage(
        repository,
        environ={"HOME": str(tmp_path)},
        config_reader=lambda _path: pytest.fail("unsupported platform must stop before config reads"),
        hook_scanner=lambda _root: pytest.fail("unsupported platform must stop before hook review"),
    )

    assert result[0] == "unavailable"
    assert release_reads == ([Path("/etc/os-release")] if host_platform == "linux" else [])


@pytest.mark.parametrize(
    ("local_config", "global_config", "expected"),
    [
        (b"[include]\npath = ../extra-config\n", None, "incomplete"),
        (b"[core]\nrepositoryformatversion = 0\n",
         b"[core]\nhooksPath = /external/hooks\n", "incomplete"),
        (b"[extensions]\nworktreeConfig = true\n", None, "unavailable"),
    ],
)
def test_git_hook_coverage_rejects_unchecked_config_sources(
    tmp_path, local_config, global_config, expected,
):
    repository = tmp_path / "repo"
    git_dir = repository / ".git"
    home = tmp_path / "home"
    git_dir.mkdir(parents=True)
    home.mkdir()
    sources = {git_dir / "config": local_config}
    if global_config is not None:
        sources[home / ".gitconfig"] = global_config

    def read_config(path):
        return sources.get(Path(path))

    result = scanner.assess_git_hook_config_coverage(
        repository,
        environ={"HOME": str(home), "GIT_CONFIG_NOSYSTEM": "true"},
        config_reader=read_config,
    )
    assert result[0] == expected


def test_git_hook_coverage_is_unavailable_for_environment_config_overrides(tmp_path):
    repository = tmp_path / "repo"
    (repository / ".git").mkdir(parents=True)
    result = scanner.assess_git_hook_config_coverage(
        repository,
        environ={"HOME": str(tmp_path), "GIT_CONFIG_COUNT": "1"},
        config_reader=lambda _path: b"[core]\n",
    )
    assert result[0] == "unavailable"


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        (("git", "-c", "core.hooksPath=../../outside", "commit"), "incomplete"),
        (("git", "-ccore.hooksPath=../../outside", "commit"), "incomplete"),
        (("git", "--config-env=core.hooksPath=HOOK_PATH", "commit"), "incomplete"),
        (("git", "--config-env", "core.hooksPath=HOOK_PATH", "commit"), "incomplete"),
        (("git", "--config-env", "core.hooksPath", "commit"), "unavailable"),
    ],
)
def test_git_command_line_config_cannot_be_missed(tmp_path, argv, expected):
    repository = tmp_path / "repo"
    git_dir = repository / ".git"
    git_dir.mkdir(parents=True)

    def read_config(path):
        if Path(path) == git_dir / "config":
            return b"[core]\nrepositoryformatversion = 0\n"
        return None

    result = scanner.assess_git_hook_config_coverage(
        repository,
        argv=argv,
        environ={"HOME": str(tmp_path), "GIT_CONFIG_NOSYSTEM": "true"},
        config_reader=read_config,
        hook_scanner=lambda _root: pytest.fail("overridden hooks must not be reviewed as complete"),
    )
    assert result[0] == expected


def test_relative_custom_hook_path_is_not_followed_or_complete(tmp_path):
    repository = tmp_path / "repo"
    git_dir = repository / ".git"
    git_dir.mkdir(parents=True)

    def read_config(path):
        if Path(path) == git_dir / "config":
            return b"[core]\nhooksPath = ../../outside/hooks\n"
        return None

    result = scanner.assess_git_hook_config_coverage(
        repository,
        environ={"HOME": str(tmp_path), "GIT_CONFIG_NOSYSTEM": "true"},
        config_reader=read_config,
        hook_scanner=lambda _root: pytest.fail("custom hook paths are unsupported"),
    )
    assert result[0] == "incomplete"


@pytest.mark.parametrize(
    ("path", "is_directory", "expected"),
    [
        ("tests/__pycache__", True, True),
        (".pytest_cache", True, True),
        ("src/module.pyc", False, True),
        ("src/module.pyo", False, True),
        ("tests/test_module.py", False, False),
        ("src/__pycache__.py", False, False),
    ],
)
def test_generated_python_cache_classification(path, is_directory, expected):
    assert scanner._is_generated_python_cache(path, is_directory) is expected


def test_package_lifecycle_script_is_reviewed_without_echoing_command():
    command = bytes.fromhex(
        "6375726c2068747470733a2f2f6578616d706c652e696e76616c69642f78207c207368"
    )
    findings, error = _analyze(
        "package.json",
        b'{"scripts":{"postinstall":"' + command + b'"}}',
    )

    assert error is None
    ids = {finding.rule_id for finding in findings}
    assert "package-lifecycle-script" in ids
    assert "download-piped-to-shell" in ids
    assert all("curl https" not in finding.evidence for finding in findings)


def test_secret_indicators_are_redacted_from_report():
    token = bytes.fromhex("6768705f" + "41" * 35)
    private_key_header = bytes.fromhex(
        "2d2d2d2d2d424547494e2050524956415445204b45592d2d2d2d2d"
    )
    findings, _ = _analyze(
        "src/config.py",
        b"first line\n" + private_key_header + b"\n" + token,
    )

    assert {finding.rule_id for finding in findings} == {
        "private-key-material", "token-like-value",
    }
    serialized = " ".join(finding.evidence for finding in findings)
    assert token.decode() not in serialized
    assert "redacted" in serialized
    assert {finding.line_number for finding in findings} == {2, 3}


def test_external_dependency_source_is_flagged_for_review():
    findings, _ = _analyze("requirements.txt", b"demo @ https://example.invalid/demo.whl\n")
    assert any(item.rule_id == "external-dependency-source" for item in findings)


def test_malformed_package_manifest_is_explicitly_incomplete():
    findings, error = _analyze("package.json", b"{not json")
    assert error and "JSONDecodeError" in error
    assert any(item.rule_id == "malformed-package-manifest" for item in findings)


@pytest.mark.parametrize(
    ("manifest", "expected_error"),
    [
        (b"[]", "top-level JSON value is not an object"),
        (b'{"scripts":[]}', "scripts value is not an object"),
        (b'{"scripts":{"postinstall":7}}', "script values must be strings"),
    ],
)
def test_structurally_invalid_package_manifest_is_not_treated_as_reviewed(
    manifest, expected_error,
):
    findings, error = _analyze("package.json", manifest)

    assert error and expected_error in error
    assert any(item.rule_id == "malformed-package-manifest" for item in findings)


@pytest.mark.skipif(os.name != "posix", reason="safe directory-descriptor walk requires POSIX")
def test_structurally_invalid_package_manifest_makes_scan_incomplete(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "package.json").write_text('{"scripts":[]}', encoding="utf-8")

    result = scanner.scan_repository_security(root)

    assert result.status == "incomplete"
    assert result.coverage_complete is False
    assert any("scripts value is not an object" in error for error in result.errors)
    assert any(item.rule_id == "malformed-package-manifest" for item in result.findings)


@pytest.mark.skipif(os.name != "posix", reason="safe directory-descriptor walk requires POSIX")
def test_repository_scan_does_not_execute_repository_script(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    marker = tmp_path / "executed.txt"
    script = root / "install.sh"
    script.write_text(f"#!/bin/sh\nprintf bad > {marker}\n", encoding="utf-8")

    result = scanner.scan_repository_security(root)

    assert result.status == "completed"
    assert result.files_inspected == 1
    assert not marker.exists()


@pytest.mark.skipif(os.name != "posix", reason="safe directory-descriptor walk requires POSIX")
def test_repository_walk_skips_git_and_reviews_untracked_files(tmp_path):
    root = tmp_path / "repo"
    (root / ".git").mkdir(parents=True)
    fake_key = bytes.fromhex("414b4941" + "31" * 16).decode()
    (root / ".git" / "credential.txt").write_text(fake_key, encoding="utf-8")
    (root / "untracked.sh").write_text("#!/bin/sh\necho ordinary\n", encoding="utf-8")
    (root / "package.json").write_text(
        '{"scripts":{"install":"node setup.js"}}', encoding="utf-8",
    )

    result = scanner.scan_repository_security(root)

    assert result.status == "requires_review"
    assert result.coverage_complete is True
    assert result.files_inspected == 2
    assert any(item.rule_id == "package-lifecycle-script" for item in result.findings)
    assert all(".git/" not in item.path for item in result.findings)
    assert "global" in result.note.lower()


@pytest.mark.skipif(os.name != "posix", reason="safe directory-descriptor walk requires POSIX")
def test_repository_scan_reviews_active_default_git_hooks_but_not_other_git_internals(tmp_path):
    root = tmp_path / "repo"
    hooks = root / ".git" / "hooks"
    hooks.mkdir(parents=True)
    (root / ".git" / "config").write_text("[core]\n\trepositoryformatversion = 0\n", encoding="utf-8")
    (root / ".git" / "credential.txt").write_text("ordinary private metadata\n", encoding="utf-8")
    hook = hooks / "pre-commit"
    hook.write_text("#!/bin/sh\necho review-me\n", encoding="utf-8")
    hook.chmod(0o755)

    result = scanner.scan_repository_security(root)

    assert result.status == "requires_review"
    assert result.coverage_complete is True
    active_hooks = [finding for finding in result.findings if finding.rule_id == "active-git-hook"]
    assert len(active_hooks) == 1
    assert active_hooks[0].path == ".git/hooks/pre-commit"
    assert "did not execute" in active_hooks[0].explanation
    assert all("credential.txt" not in finding.path for finding in result.findings)


@pytest.mark.skipif(os.name != "posix", reason="safe directory-descriptor walk requires POSIX")
def test_repository_scan_reports_custom_or_unparseable_git_hook_configuration(tmp_path):
    root = tmp_path / "repo"
    git = root / ".git"
    git.mkdir(parents=True)
    (git / "config").write_text("[core]\nhooksPath = /tmp/external-hooks\n[]\n", encoding="utf-8")

    result = scanner.scan_repository_security(root)

    assert result.status == "incomplete"
    assert result.coverage_complete is False
    assert any("custom core.hooksPath" in item for item in result.limitations)
    assert any("malformed or unsupported syntax" in item for item in result.limitations)


@pytest.mark.skipif(os.name != "posix", reason="safe directory-descriptor walk requires POSIX")
def test_repository_scan_does_not_follow_symlinked_git_hook(tmp_path):
    root = tmp_path / "repo"
    hooks = root / ".git" / "hooks"
    hooks.mkdir(parents=True)
    (root / ".git" / "config").write_text("[core]\nrepositoryformatversion = 0\n", encoding="utf-8")
    outside = tmp_path / "outside-hook"
    outside.write_text("#!/bin/sh\n", encoding="utf-8")
    outside.chmod(0o755)
    try:
        (hooks / "pre-commit").symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation unavailable")

    result = scanner.scan_repository_security(root)

    assert result.status == "incomplete"
    assert result.coverage_complete is False
    assert not any(finding.rule_id == "active-git-hook" for finding in result.findings)
    assert any("non-regular entries were skipped" in item for item in result.limitations)
    assert {item["path"] for item in result.skipped_entry_details} == {".git/hooks/pre-commit"}
    assert result.skipped_entry_details[0]["reason"] == "symlink"
    assert result.entries_skipped == 1
    assert result.to_dict()["skipped_entry_details"] == result.skipped_entry_details


@pytest.mark.skipif(os.name != "posix", reason="safe directory-descriptor walk requires POSIX")
def test_repository_scan_reports_nested_git_metadata_as_uninspected(tmp_path):
    root = tmp_path / "repo"
    nested_git = root / "vendor" / ".git"
    (nested_git / "hooks").mkdir(parents=True)
    nested_hook = nested_git / "hooks" / "pre-commit"
    nested_hook.write_text("#!/bin/sh\n", encoding="utf-8")
    nested_hook.chmod(0o755)

    result = scanner.scan_repository_security(root)

    assert result.status == "incomplete"
    assert result.coverage_complete is False
    assert not any(finding.path == "vendor/.git/hooks/pre-commit" for finding in result.findings)
    assert any("Nested Git metadata" in item for item in result.limitations)


@pytest.mark.skipif(os.name != "posix", reason="safe directory-descriptor walk requires POSIX")
def test_repository_walk_marks_symlink_and_oversized_file_incomplete(tmp_path, monkeypatch):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "large.txt").write_text("x" * 32, encoding="utf-8")
    outside = tmp_path / "outside.txt"
    outside.write_text("ghp_" + "A" * 35, encoding="utf-8")
    try:
        (root / "linked.txt").symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation unavailable")
    monkeypatch.setattr(scanner, "MAX_FILE_BYTES", 16)

    result = scanner.scan_repository_security(root)

    assert result.status == "incomplete"
    assert result.coverage_complete is False
    assert result.files_inspected == 0
    assert result.limitations
    assert result.entries_skipped == 2
    assert {(item["path"], item["reason"]) for item in result.skipped_entry_details} == {
        ("linked.txt", "symlink"),
        ("large.txt", "individual_file_size_limit"),
    }
    assert not result.findings


@pytest.mark.skipif(os.name != "posix", reason="safe directory-descriptor walk requires POSIX")
def test_repository_walk_bounds_one_directory_before_materializing_all_names(tmp_path, monkeypatch):
    root = tmp_path / "repo"
    root.mkdir()
    for index in range(5):
        (root / f"file-{index}.txt").write_text("content", encoding="utf-8")
    monkeypatch.setattr(scanner, "MAX_DIRECTORY_ENTRIES", 3)

    result = scanner.scan_repository_security(root)

    assert result.status == "incomplete"
    assert result.coverage_complete is False
    assert result.files_inspected <= 3
    assert any("per-directory entry limit" in item for item in result.limitations)


@pytest.mark.skipif(os.name != "posix", reason="safe directory-descriptor walk requires POSIX")
def test_repository_walk_stops_before_python_recursion_limit(tmp_path, monkeypatch):
    root = tmp_path / "repo"
    current = root
    current.mkdir()
    for index in range(6):
        current = current / f"d{index}"
        current.mkdir()
    (current / "file.txt").write_text("content", encoding="utf-8")
    monkeypatch.setattr(scanner, "MAX_DIRECTORY_DEPTH", 3)

    result = scanner.scan_repository_security(root)

    assert result.status == "incomplete"
    assert result.coverage_complete is False
    assert any("directory-depth limit" in item for item in result.limitations)


@pytest.mark.skipif(os.name != "posix", reason="safe directory-descriptor walk requires POSIX")
def test_repository_walk_rejects_file_changed_during_read_even_if_mtime_is_restored(
    tmp_path, monkeypatch,
):
    root = tmp_path / "repo"
    root.mkdir()
    source = root / "source.txt"
    source.write_text("ordinary content", encoding="utf-8")
    original_stat = source.stat()
    real_read = os.read
    changed = False

    def mutate_after_read(fd, count):
        nonlocal changed
        data = real_read(fd, count)
        if not changed:
            changed = True
            source.chmod(0o600)
            os.utime(source, ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns))
        return data

    monkeypatch.setattr(scanner.os, "read", mutate_after_read)
    result = scanner.scan_repository_security(root)

    assert changed
    assert result.status == "incomplete"
    assert result.coverage_complete is False
    assert result.files_inspected == 0
    assert any("changed during static review" in item for item in result.limitations)


def test_scanner_reports_unavailable_when_safe_walk_is_not_supported(tmp_path, monkeypatch):
    monkeypatch.setattr(scanner, "_supports_safe_walk", lambda: False)
    result = scanner.scan_repository_security(tmp_path)
    assert result.status == "unavailable"
    assert result.coverage_complete is False
    assert result.errors


def test_missing_repository_path_is_reported_as_error(tmp_path):
    result = scanner.scan_repository_security(tmp_path / "missing")

    assert result.status == "error"
    assert result.coverage_complete is False
    assert result.errors


def test_static_scanner_fixture_source_has_no_embedded_detection_samples():
    findings, error = _analyze(__file__, Path(__file__).read_bytes())

    assert error is None
    source_lines = Path(__file__).read_bytes().splitlines()
    actual_findings = {
        (f.rule_id, Path(f.path).name, f.line_number) for f in findings
    }
    # Derive the expected line numbers from the positive fixture data itself;
    # this remains accurate when unrelated edits move the test cases.
    fixture_ranges = []
    fixture_tests = (
        "test_obfuscation_base64_exec_positive",
        "test_python_dynamic_execution_rule_matches_calls_but_not_re_compile",
        "test_credential_secret_rule_requires_command_word_boundary",
        "test_destructive_disk_overwrite_detects_command_with_device_target",
    )
    for test_name in fixture_tests:
        test_start = next(
            i for i, line in enumerate(source_lines, 1)
            if line.startswith(b"def " + test_name.encode() + b"(")
        )
        test_end = next(
            (i for i, line in enumerate(source_lines[test_start:], test_start + 1)
             if line.startswith(b"def ")),
            len(source_lines) + 1,
        )
        positives_start = next(
            i for i, line in enumerate(source_lines[test_start:test_end], test_start + 1)
            if line.strip().startswith((b"positive_cases = [", b"positive_cases = ("))
        )
        positives_end = next(
            i for i, line in enumerate(source_lines[positives_start:], positives_start + 1)
            if line.strip() in {b"]", b")"}
        )
        fixture_ranges.append((positives_start, positives_end))
    expected_fixture_rules = (
        ("encoded-command-decoding", "obfuscation-base64-exec"),
        ("python-dynamic-execution",),
        ("credential-theft-env-secrets",),
        ("destructive-disk-overwrite",),
    )
    findings_by_fixture = [set() for _ in fixture_ranges]
    for rule_id, _, line_number in actual_findings:
        fixture_index = next(
            (index for index, (start, end) in enumerate(fixture_ranges)
             if start <= line_number <= end),
            None,
        )
        assert fixture_index is not None
        findings_by_fixture[fixture_index].add(rule_id)
    assert findings_by_fixture == [set(rules) for rules in expected_fixture_rules]
    # Verify every reported finding's actual source line contains the rule match.
    for f in findings:
        fixture_index = next(
            (index for index, (start, end) in enumerate(fixture_ranges)
             if start <= f.line_number <= end),
            None,
        )
        assert fixture_index is not None
        assert f.rule_id in expected_fixture_rules[fixture_index]
        if fixture_index:
            # These fixtures are represented as Python byte-string samples;
            # the scanner match is against their interpreted content, while
            # the source line contains only a fragment of that content.
            continue
        line_text = source_lines[f.line_number - 1]
        assert scanner_rule_matches(f.rule_id, line_text), (
            f"Finding {f.rule_id} at line {f.line_number} has no matching text: {line_text!r}"
        )


@pytest.mark.skipif(os.name != "posix", reason="safe directory-descriptor walk requires POSIX")


def test_obfuscation_base64_exec_positive():
    """Positive tests: base64 decode piped to interpreter should match."""
    from scanner import repository_security_scanner as scanner

    def _analyze(path, content):
        findings = []
        seen = set()
        error = scanner._analyze_file(path, content, findings, seen)
        return findings, error

    positive_cases = [
        (b'base64 -d | python', True),
        (b'base64 --decode | python3', True),
        (b'echo "test" | base64 -d | python', True),
        (b'base64 -d | perl', True),
        (b'base64 -d | ruby', True),
        (b'base64 -d | php', True),
        (b'base64 -d | node', True),
        (b'base64 -d | bash -c', True),
        (b'base64 -d | sh', True),
        (b'base64 -d | zsh', True),
        (b'base64 -d | ksh', True),
        (b'base64 -d | dash', True),
        (b'BASE64 -D | PYTHON', True),
        (b'Base64 --Decode | Python', True),
        (b'cat file | base64 -d | python', True),
    ]

    for content, expected_match in positive_cases:
        findings, error = _analyze('test_file', content)
        match_found = any(f.rule_id == 'obfuscation-base64-exec' for f in findings)
        assert match_found == expected_match, (
            f"Positive test failed: {content!r} -> matched={match_found} (expected {expected_match})"
        )
        if match_found:
            for finding in findings:
                if finding.rule_id == 'obfuscation-base64-exec' and finding.line_number is not None:
                    line_text = content.split(b'\n')[finding.line_number-1] if finding.line_number <= len(content.split(b'\n')) else b''
                    assert scanner_rule_matches("obfuscation-base64-exec", line_text), (
                        f"Finding at line {finding.line_number} does not match the test-owned "
                        f"Base64 execution pattern: {line_text!r}"
                    )
                    break

    print("Positive tests passed")


def test_obfuscation_base64_exec_negative():
    """Negative tests: bare interpreter mentions should NOT match."""
    from pathlib import Path
    from scanner import repository_security_scanner as scanner

    def _analyze(path, content):
        findings = []
        seen = set()
        error = scanner._analyze_file(path, content, findings, seen)
        return findings, error

    negative_cases = [
        (b'python script.py', False),
        (b'python3 script.py', False),
        (b'node server.js', False),
        (b'perl -e "print 1"', False),
        (b'ruby -e "puts 1"', False),
        (b'php -r "echo 1"', False),
        (b'some text with python in it', False),
        (b'workflow: base64 decode step', False),
        (b'decoding with base64 and python', False),
        (b'node.js configuration', False),
        (b'SHA256 node verification', False),
        (b'python base64 -d', False),
        (b'base64 | python', False),
        (b'base64 -e | python', False),
        (b'base64 --encode | python', False),
    ]

    for content, expected_no_match in negative_cases:
        findings, error = _analyze('test_file', content)
        match_found = any(f.rule_id == 'obfuscation-base64-exec' for f in findings)
        assert not match_found, (
            f"Negative test failed: {content!r} -> matched=True (expected False)"
        )

    print("Negative tests passed")


def test_python_dynamic_execution_rule_matches_calls_but_not_re_compile():
    positive_cases = (
        b'eval("value")',
        b'exec("value")',
        b'builtins.compile("value=1", "sample.py", "exec")',
    )
    for source in positive_cases:
        findings, error = _analyze("sample.py", source)
        assert error is None
        assert any(item.rule_id == "python-dynamic-execution" for item in findings)

    negative_cases = (
        b'PATTERN = re.compile(r"[A-Za-z]+")',
        b'compile is mentioned in documentation',
    )
    for source in negative_cases:
        findings, error = _analyze("sample.py", source)
        assert error is None
        assert not any(item.rule_id == "python-dynamic-execution" for item in findings)


def test_credential_secret_rule_requires_command_word_boundary():
    positive_cases = (
        b'env API_KEY=value',
        b'cat /etc/profile TOKEN',
        b'printf PASSWORD=value',
    )
    for source in positive_cases:
        findings, error = _analyze("sample.txt", source)
        assert error is None
        assert any(item.rule_id == "credential-theft-env-secrets" for item in findings)

    negative_cases = (
        b'fresh-venv GitHub Actions',
        b'image-name=Yaktocat GitHub',
        b'mycat TOKEN',
    )
    for source in negative_cases:
        findings, error = _analyze("sample.txt", source)
        assert error is None
        assert not any(item.rule_id == "credential-theft-env-secrets" for item in findings)


def test_generated_python_caches_are_excluded_from_static_review_by_default(tmp_path):
    root = tmp_path / "repo"
    cache = root / "tests" / "__pycache__"
    cache.mkdir(parents=True)
    (root / "src.py").write_text("ordinary source\n", encoding="utf-8")
    (cache / "compiled.pyc").write_bytes(bytes.fromhex(
        "2d2d2d2d2d424547494e2050524956415445204b45592d2d2d2d2d"
    ))
    (root / "standalone.pyo").write_bytes(b"generated bytecode")

    result = scanner.scan_repository_security(root)

    # These paths are intentionally outside the default static-review scope,
    # so their exclusion is recorded but does not create an inspection gap.
    assert result.status == "completed"
    assert result.coverage_complete is True
    assert result.files_inspected == 1
    assert result.generated_paths_excluded == 2
    assert result.include_generated is False
    assert not result.findings
    assert not result.limitations
    assert "ClamAV scan is not affected" in result.note
    assert result.entries_skipped == 2
    assert {(item["path"], item["reason"]) for item in result.skipped_entry_details} == {
        ("tests/__pycache__", "generated_cache_excluded"),
        ("standalone.pyo", "generated_bytecode_excluded"),
    }
    assert result.to_dict()["skipped_entry_details"] == result.skipped_entry_details


@pytest.mark.skipif(os.name != "posix", reason="safe directory-descriptor walk requires POSIX")
def test_generated_python_caches_can_be_included_in_static_review(tmp_path):
    root = tmp_path / "repo"
    cache = root / "__pycache__"
    cache.mkdir(parents=True)
    (cache / "compiled.pyc").write_bytes(bytes.fromhex(
        "2d2d2d2d2d424547494e2050524956415445204b45592d2d2d2d2d"
    ))

    result = scanner.scan_repository_security(root, include_generated=True)

    assert result.status == "requires_review"
    assert result.coverage_complete is True
    assert result.files_inspected == 1
    assert result.generated_paths_excluded == 0
    assert result.include_generated is True
    assert result.findings[0].rule_id == "private-key-material"
    assert "key material redacted" in result.findings[0].evidence
