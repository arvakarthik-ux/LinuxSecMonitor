"""Offline tests for strict APT Pre-Install-Pkgs v3 handling."""

from __future__ import annotations

from dataclasses import replace
from io import BytesIO, StringIO
import os
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

from scanner import apt_hook
from scanner.review import ReviewDecision


@pytest.fixture(autouse=True)
def _stub_hash_and_shared_menu_for_transaction_unit_tests(monkeypatch):
    monkeypatch.setattr(apt_hook, "_sha256_verified", lambda path, identity: "sha256:" + "a" * 64)
    monkeypatch.setattr(
        "scanner.review.interactive_review",
        lambda **kwargs: ReviewDecision(
            "continue" if kwargs.get("terminal") is not None else "blocked",
            None if kwargs.get("terminal") is not None else "interactive terminal unavailable",
        ),
    )
from scanner.malware_scanner import (
    MalwareAssessment, MalwareDetection, MaintainerScriptFinding, MAX_PACKAGE_BYTES,
)


def _install_record(path: str, name: str = "demo") -> str:
    return f"{name} - - none < 1 amd64 none {path}"


def _protocol(*actions: str, config: str = "APT::Architecture=amd64") -> bytes:
    return ("VERSION 3\n" + config + "\n\n" + "\n".join(actions) + "\n").encode()


def _assessment(
    status: str = "no_detection", *, complete: bool | None = None,
    script_findings=None,
) -> MalwareAssessment:
    if complete is None:
        complete = status in {"detected", "no_detection"}
    return MalwareAssessment(
        status=status,
        scanner="mock ClamAV",
        package={
            "name": "demo", "version": "1", "architecture": "amd64",
            "multi_arch": "no", "source_name": "demo", "source_version": "1",
        },
        detections=(
            [MalwareDetection("Test.Signature", "payload/bin/demo")]
            if status == "detected" else []
        ),
        error="mock provider error" if status == "error" else None,
        limitations=[] if complete else ["mock incomplete coverage"],
        coverage_complete=complete,
        maintainer_script_findings=script_findings or [],
    )


@pytest.fixture(autouse=True)
def _avoid_live_apt_vulnerability_queries(monkeypatch):
    """Keep hook unit tests offline and leave provider behavior to explicit cases."""
    def unsupported(packages, distribution, release):
        return SimpleNamespace(to_dict=lambda: {
            "assessment_status": "unsupported",
            "distribution": distribution,
            "release": release,
            "source": None,
            "error": "Synthetic unit-test provider reports unsupported.",
            "packages": [],
            "advisory_context": {},
        })

    monkeypatch.setattr(apt_hook, "assess_packages", unsupported)


class _Terminal:
    def __init__(self, answer: str):
        self.answer = answer
        self.output = ""

    def write(self, value: str) -> int:
        self.output += value
        return len(value)

    def flush(self) -> None:
        return None

    def readline(self) -> str:
        return self.answer


class _BinaryTerminal:
    """Binary unbuffered terminal double for testing non-seekable I/O."""
    def __init__(self, answer: bytes):
        self.answer = answer
        self.output = b""
        self._closed = False

    def write(self, value: bytes) -> int:
        self.output += value
        return len(value)

    def flush(self) -> None:
        return None

    def readline(self) -> bytes:
        return self.answer

    def close(self) -> None:
        self._closed = True

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def mode(self) -> str:
        return "r+b"


class _SelectableBinaryTerminal(_BinaryTerminal):
    """Binary terminal with a selectable file descriptor for timeout testing."""
    def fileno(self) -> int:
        return 42


def _install_path_validation(monkeypatch, *, changed=False):
    identity = apt_hook._FileIdentity(1, 2, 3, 4, 5)
    identity_checks = 0

    def validate(raw_path):
        assert raw_path.startswith("/")
        return Path("/mock") / raw_path.rsplit("/", 1)[-1], identity

    monkeypatch.setattr(apt_hook, "_safe_archive_path", validate)
    def current_identity(path):
        nonlocal identity_checks
        identity_checks += 1
        if changed and identity_checks > 1:
            return replace(identity, inode=identity.inode + 1)
        return identity

    monkeypatch.setattr(apt_hook, "_identity_at_path", current_identity)


def _run(
    monkeypatch, actions, *, statuses=None, answer=None, changed=False,
    info_fd=None, script_findings_by_name=None,
):
    _install_path_validation(monkeypatch, changed=changed)
    statuses = statuses or {}
    script_findings_by_name = script_findings_by_name or {}
    scanned = []
    transaction = apt_hook.parse_pre_install_v3(_protocol(*actions))
    actions_by_filename = {
        Path(action.archive_path).name: action
        for action in transaction.actions
        if action.archive_path is not None
    }

    def scanner(path):
        scanned.append(path)
        result = _assessment(
            statuses.get(path.name, "no_detection"),
            script_findings=script_findings_by_name.get(path.name),
        )
        action = actions_by_filename[path.name]
        result.package = {
            "name": action.package_name,
            "version": action.target_version or "1",
            "architecture": action.target_architecture or "amd64",
            "multi_arch": "no" if action.target_multiarch == "none" else action.target_multiarch,
            "source_name": action.package_name,
            "source_version": action.target_version or "1",
        }
        return result

    monkeypatch.delenv("APT_HOOK_INFO_FD", raising=False)
    if info_fd is not None:
        monkeypatch.setenv("APT_HOOK_INFO_FD", info_fd)
    terminal = _Terminal(answer) if answer is not None else None
    output = StringIO()
    code = apt_hook.run_apt_preinstall_hook(
        stream=BytesIO(_protocol(*actions)),
        terminal=terminal,
        scanner=scanner,
        output=output,
    )
    return code, output.getvalue(), scanned


def test_parse_v3_transaction_preserves_archive_path_spaces_and_multiarch_fields():
    transaction = apt_hook.parse_pre_install_v3(_protocol(
        _install_record("/var/cache/apt/archives/demo package.deb"),
        "libsame 1 i386 same < 2 amd64 same **CONFIGURE**",
    ))

    assert transaction.actions[0].archive_path == "/var/cache/apt/archives/demo package.deb"
    assert transaction.actions[0].target_version == "1"
    assert transaction.actions[0].target_architecture == "amd64"
    assert transaction.actions[0].target_multiarch == "none"
    assert transaction.actions[1].action == "**CONFIGURE**"
    assert transaction.actions[1].target_version == "2"
    assert transaction.actions[1].target_architecture == "amd64"
    assert transaction.actions[1].target_multiarch == "same"
    assert transaction.configuration == (("APT::Architecture", "amd64"),)


@pytest.mark.parametrize(
    "payload",
    [
        b"VERSION 2\nAPT::Architecture=amd64\n\n",
        b"VERSION 4\nAPT::Architecture=amd64\n\n" + _install_record("/x/a.deb").encode(),
        b"VERSION 3\nAPT::Architecture=amd64\n",
        b"VERSION 3\nAPT::Architecture=amd64\n\nmalformed\n",
        b"VERSION 3\nAPT::Architecture=amd64\n\ndemo - - none < 1 amd64",
        b"VERSION 3\nnot a config record\n\n" + _install_record("/x/a.deb").encode(),
        b"VERSION 3\nAPT::Architecture=%QZ\n\n" + _install_record("/x/a.deb").encode(),
        b"VERSION 3\nAPT::Architecture=amd64\r\n\r\n",
        b"VERSION 3\nAPT::Architecture=amd64\n\n\n",
        b"VERSION 3\nAPT::Architecture=amd64\n\n",
    ],
)
def test_parse_rejects_malformed_or_incomplete_protocol(payload):
    with pytest.raises(apt_hook.AptProtocolError):
        apt_hook.parse_pre_install_v3(payload)


def test_parse_rejects_duplicate_archive_paths():
    record = _install_record("/var/cache/apt/archives/demo.deb")
    with pytest.raises(apt_hook.AptProtocolError, match="duplicate"):
        apt_hook.parse_pre_install_v3(_protocol(record, record))


def test_parse_rejects_traversal_and_unknown_action():
    with pytest.raises(apt_hook.AptProtocolError, match="unsafe"):
        apt_hook.parse_pre_install_v3(_protocol(_install_record("/var/../tmp/demo.deb")))
    with pytest.raises(apt_hook.AptProtocolError, match="neither a known"):
        apt_hook.parse_pre_install_v3(_protocol(
            "demo - - none < 1 amd64 none **PURGE**",
        ))


def test_parse_accepts_configuration_and_removal_records_but_no_install_archives():
    records = [
        "confpkg - - none < 1 amd64 none **CONFIGURE**",
        "oldpkg 1 amd64 none > - - none **REMOVE**",
    ]
    transaction = apt_hook.parse_pre_install_v3(_protocol(*records))
    assert [item.action for item in transaction.actions] == ["**CONFIGURE**", "**REMOVE**"]


def test_clean_transaction_scans_every_archive_but_cancels_without_terminal(monkeypatch):
    code, output, scanned = _run(
        monkeypatch,
        [_install_record("/cache/first package.deb"), _install_record("/cache/second.deb", "other")],
    )
    assert code == 1
    assert [path.name for path in scanned] == ["first package.deb", "second.deb"]
    assert output.count("Status: no_detection") == 2
    assert "protocol version 3 accepted" in output
    assert "Planned package: demo — target 1 amd64; archive inspection required" in output
    assert "Planned package: other — target 1 amd64; archive inspection required" in output
    assert "does not guarantee" in output
    assert "no controlling terminal" in output


def test_headless_policy_allows_only_matching_complete_clean_archives(monkeypatch, tmp_path):
    from scanner.policy import HeadlessPolicy

    monkeypatch.setattr(
        apt_hook, "load_policy",
        lambda _path: HeadlessPolicy(
            auto_allow_hashes=frozenset({"sha256:" + "a" * 64}), configured=True,
        ),
    )
    code, output, scanned = _run(
        monkeypatch, [_install_record("/cache/headless.deb")],
    )
    assert code == 0
    assert len(scanned) == 1
    assert '"status": "approved"' in output


def test_apt_package_cache_reuses_complete_scan_for_exact_hash(monkeypatch, tmp_path):
    from scanner.content_cache import ContentScanCache

    _install_path_validation(monkeypatch)
    cache_dir = tmp_path / "shared-cache"
    cache_dir.mkdir()
    cache_dir.chmod(0o1777)
    monkeypatch.setattr(
        apt_hook, "ContentScanCache",
        lambda path: ContentScanCache(path, require_root_owned=False),
    )
    monkeypatch.delenv("APT_HOOK_INFO_FD", raising=False)
    calls = []

    def scanner(_path):
        calls.append(True)
        return _assessment()

    first = StringIO()
    second = StringIO()
    for output in (first, second):
        assert apt_hook.run_apt_preinstall_hook(
            stream=BytesIO(_protocol(_install_record("/cache/cacheable.deb"))),
            terminal=None,
            scanner=scanner,
            output=output,
            cache_dir=cache_dir,
        ) == 1  # no TTY or headless approval policy
    assert len(calls) == 1, first.getvalue()
    assert "cache_hits=0" in first.getvalue()
    assert "cache_hits=1" in second.getvalue()


def test_clean_transaction_requires_exact_terminal_approval(monkeypatch):
    code, output, scanned = _run(
        monkeypatch,
        [_install_record("/cache/clean.deb")],
        answer="INSTALL\n",
    )
    assert code == 0
    assert [path.name for path in scanned] == ["clean.deb"]
    assert "no known detection" in output
    assert "Explicit INSTALL approval received" in output


def test_shared_apt_menu_contains_aggregate_stats_and_signature_freshness(
    monkeypatch,
):
    captured = {}
    monkeypatch.setattr(
        "scanner.review.interactive_review",
        lambda **kwargs: captured.update(kwargs) or ReviewDecision("continue"),
    )
    monkeypatch.setattr(
        "scanner.signature_info.signature_info",
        lambda: {
            "signature_version": "123",
            "signature_date": "2025-01-01",
            "engine_version": "ClamAV test",
            "age_days": 600,
        },
    )
    code, _output, _scanned = _run(
        monkeypatch,
        [_install_record("/cache/clean.deb")],
        answer="INSTALL\n",
    )
    assert code == 0
    report = captured["report"]
    assert "LinuxSecMonitor security review" in report
    assert "Operation: APT install" in report
    assert "Packages discovered: 1" in report
    assert "Packages scanned: 1" in report
    assert "Packages skipped or incomplete: 0" in report
    assert "Malware detections: 0" in report
    assert "Signature version: 123" in report
    assert "Signature date: 2025-01-01" in report
    assert "Engine version: ClamAV test" in report
    assert "600 days old (over seven days)" in report


def test_vulnerability_assessment_aggregates_all_archives_before_approval(monkeypatch):
    queries = []

    def assess(packages, distribution, release):
        queries.append((packages, distribution, release))
        return SimpleNamespace(to_dict=lambda: {
            "assessment_status": "no_known_match",
            "distribution": distribution,
            "release": release,
            "source": "test assessor",
            "error": None,
            "packages": [
                {
                    "package_name": item.name,
                    "installed_version": item.version,
                    "assessment_status": "no_known_match",
                    "explanation": "Synthetic no-match test result.",
                    "findings": [],
                }
                for item in packages
            ],
            "advisory_context": {},
        })

    monkeypatch.setattr(apt_hook, "assess_packages", assess)
    code, output, scanned = _run(
        monkeypatch,
        [
            _install_record("/cache/first.deb", "first"),
            _install_record("/cache/second.deb", "second"),
        ],
        answer="INSTALL\n",
    )

    assert code == 0
    assert [path.name for path in scanned] == ["first.deb", "second.deb"]
    assert len(queries) == 1
    packages, _, _ = queries[0]
    assert [(item.name, item.version, item.source_name, item.source_version)
            for item in packages] == [
        ("first", "1", "first", "1"),
        ("second", "1", "second", "1"),
    ]
    assert "Transaction vulnerability assessment:" in output
    assert output.count("Assessment: Synthetic no-match test result.") == 2
    assert "Explicit INSTALL approval received" in output


@pytest.mark.parametrize("status", ["error", "requires_review"])
def test_vulnerability_assessment_gap_blocks_before_prompt(monkeypatch, status):
    monkeypatch.setattr(
        apt_hook,
        "assess_packages",
        lambda packages, distribution, release: SimpleNamespace(to_dict=lambda: {
            "assessment_status": status,
            "distribution": distribution,
            "release": release,
            "source": None,
            "error": f"Synthetic {status} state.",
            "packages": [],
            "advisory_context": {},
        }),
    )
    monkeypatch.setattr(
        apt_hook,
        "_prompt_for_detection",
        lambda terminal=None: pytest.fail("incomplete vulnerability evidence must block before prompt"),
    )

    code, output, _ = _run(
        monkeypatch, [_install_record("/cache/review.deb")], answer="INSTALL\n",
    )

    assert code == 1
    assert f"Status: {status}" in output
    assert "vulnerability assessment failed or requires review" in output


@pytest.mark.parametrize(
    ("answer", "expected_code"),
    [(None, 1), ("install\n", 1), ("INSTALL \n", 1), ("INSTALL\n", 0)],
)
def test_maintainer_script_review_lead_requires_exact_approval(
    monkeypatch, answer, expected_code,
):
    finding = MaintainerScriptFinding(
        rule_id="download-piped-to-shell",
        severity="high",
        path="control/postinst",
        line_number=4,
        evidence="A selected risky-command pattern matched; command text is omitted.",
        explanation="Inspect this package script.",
    )
    code, output, scanned = _run(
        monkeypatch,
        [_install_record("/cache/review.deb")],
        answer=answer,
        script_findings_by_name={"review.deb": [finding]},
    )

    assert code == expected_code
    assert [path.name for path in scanned] == ["review.deb"]
    assert "Status: no_detection" in output
    assert "Coverage complete: yes" in output
    assert "Coverage complete: yes" in output
    assert "Maintainer-script static review (heuristic" in output
    assert "download-piped-to-shell" in output
    assert "not confirmed malware detections" in output
    if expected_code == 1:
        assert "transaction blocked" in output
    else:
        assert "Explicit INSTALL approval" in output


def test_allowlisted_apt_archive_suppresses_heuristic_only_after_complete_clean_scan(monkeypatch):
    finding = MaintainerScriptFinding(
        rule_id="download-piped-to-shell", severity="high",
        path="control/postinst", line_number=4,
        evidence="A selected risky-command pattern matched; command text is omitted.",
        explanation="Inspect this package script.",
    )
    monkeypatch.setattr(
        "scanner.allowlist.load_hashes",
        lambda: frozenset({"sha256:" + "b" * 64}),
    )
    monkeypatch.setattr(
        apt_hook, "_sha256_verified",
        lambda path, identity: "sha256:" + "b" * 64,
    )

    code, output, _ = _run(
        monkeypatch, [_install_record("/cache/review.deb")], answer="INSTALL\n",
        script_findings_by_name={"review.deb": [finding]},
    )

    assert code == 0
    assert "✓ Previously reviewed (hash: bbbbbbbbbbbb...)" in output
    assert "download-piped-to-shell" not in output
    assert "Explicit INSTALL approval" in output


def test_apt_allowlist_never_suppresses_confirmed_malware(monkeypatch):
    finding = MaintainerScriptFinding(
        rule_id="heuristic-review", severity="high", path="control/postinst",
        line_number=1, evidence="review lead", explanation="review",
    )
    monkeypatch.setattr(
        "scanner.allowlist.load_hashes",
        lambda: frozenset({"sha256:" + "a" * 64}),
    )

    code, output, _ = _run(
        monkeypatch, [_install_record("/cache/detected.deb")],
        statuses={"detected.deb": "detected"}, answer="INSTALL\n",
        script_findings_by_name={"detected.deb": [finding]},
    )

    assert code == 1
    assert "CONFIRMED MALWARE" in output
    assert "heuristic-review" in output
    assert "Previously reviewed (hash:" not in output
    assert "CONTINUE is disabled" in output


def test_apt_allowlist_never_suppresses_incomplete_heuristic_scan(monkeypatch):
    finding = MaintainerScriptFinding(
        rule_id="heuristic-review", severity="high", path="control/postinst",
        line_number=1, evidence="review lead", explanation="review",
    )
    monkeypatch.setattr(
        "scanner.allowlist.load_hashes",
        lambda: frozenset({"sha256:" + "a" * 64}),
    )
    code, output, _ = _run(
        monkeypatch, [_install_record("/cache/incomplete-review.deb")],
        statuses={"incomplete-review.deb": "incomplete"},
        script_findings_by_name={"incomplete-review.deb": [finding]},
    )
    assert code == 1
    assert "heuristic-review" in output
    assert "Previously reviewed (hash:" not in output
    assert "incomplete coverage" in output


def test_apt_remember_request_prints_command_only_after_install_approval(monkeypatch):
    finding = MaintainerScriptFinding(
        rule_id="heuristic-review", severity="high", path="control/postinst",
        line_number=1, evidence="review lead", explanation="review",
    )
    monkeypatch.setattr(
        "scanner.review.interactive_review",
        lambda **kwargs: ReviewDecision("continue", remember=True),
    )
    code, output, _ = _run(
        monkeypatch, [_install_record("/cache/remind-me.deb")], answer="INSTALL\n",
        script_findings_by_name={"remind-me.deb": [finding]},
    )
    assert code == 0
    assert "To remember this review" in output
    assert "sudo linuxsecmonitor allowlist add sha256:" in output


def test_apt_remember_request_is_not_emitted_when_install_is_cancelled(monkeypatch):
    finding = MaintainerScriptFinding(
        rule_id="heuristic-review", severity="high", path="control/postinst",
        line_number=1, evidence="review lead", explanation="review",
    )
    monkeypatch.setattr(
        "scanner.review.interactive_review",
        lambda **kwargs: ReviewDecision("continue", remember=True),
    )
    code, output, _ = _run(
        monkeypatch, [_install_record("/cache/remind-cancel.deb")], answer="CANCEL\n",
        script_findings_by_name={"remind-cancel.deb": [finding]},
    )
    assert code == 1
    assert "To remember this review" not in output


def test_apt_report_explicitly_shows_incomplete_coverage():
    rendered = apt_hook._render_assessment("/cache/package.deb", {
        "status": "incomplete", "scanner": "ClamAV clamscan",
        "coverage_complete": False, "package": {}, "detections": [],
        "limitations": ["timed out"],
    })
    assert "Status: incomplete" in rendered
    assert "Coverage complete: no" in rendered
    assert "Coverage limitation: timed out" in rendered


def test_blocked_apt_menu_shows_removal_commands_for_successfully_scanned_archives(monkeypatch):
    captured = {}
    monkeypatch.setattr(
        "scanner.review.interactive_review",
        lambda **kwargs: captured.update(kwargs),
    )
    results = [
        ("/cache/demo package.deb", {
            "status": "detected", "coverage_complete": True,
        }, True),
        ("/cache/skipped.deb", {
            "status": "incomplete", "coverage_complete": False,
        }, False),
    ]

    apt_hook._show_blocked_menu(
        StringIO(), report="Review details", reason="malware detected", results=results,
    )

    assert "Review details" in captured["report"]
    assert "sudo rm -f -- '/var/cache/apt/archives/demo package.deb'" in captured["report"]
    assert "/var/cache/apt/archives/skipped.deb" not in captured["report"]
    assert captured["continue_enabled"] is False


def test_apt_cache_removal_commands_are_valid_for_multiple_archive_names():
    results = [
        (f"/cache/{name}", {"status": "no_detection", "coverage_complete": True}, True)
        for name in ("first.deb", "second package.deb")
    ]

    rendered = apt_hook._render_delete_commands(results)

    assert "sudo rm -f -- /var/cache/apt/archives/first.deb \\\n  '/var/cache/apt/archives/second package.deb'" in rendered
    assert "+  '/var/cache" not in rendered


def test_apt_report_explicitly_shows_incomplete_coverage():
    rendered = apt_hook._render_assessment("/cache/package.deb", {
        "status": "incomplete", "scanner": "ClamAV clamscan",
        "coverage_complete": False, "package": {}, "detections": [],
        "limitations": ["timed out"],
    })
    assert "Status: incomplete" in rendered
    assert "Coverage complete: no" in rendered
    assert "Coverage limitation: timed out" in rendered


def test_detection_blocks_even_with_exact_terminal_approval(monkeypatch):
    monkeypatch.setattr(
        apt_hook, "_prompt_for_detection",
        lambda terminal=None: pytest.fail("malware detection must never reach approval"),
    )
    code, output, scanned = _run(
        monkeypatch, [_install_record("/cache/detected.deb")],
        statuses={"detected.deb": "detected"}, answer="INSTALL\n",
    )
    assert code == 1
    assert len(scanned) == 1
    assert "Test.Signature" in output
    assert "CONTINUE is disabled" in output
    assert "Explicit INSTALL approval" not in output


def test_mixed_clean_and_detected_archives_are_all_scanned_before_approval(monkeypatch):
    code, output, scanned = _run(
        monkeypatch,
        [_install_record("/cache/clean.deb"), _install_record("/cache/detected.deb", "other")],
        statuses={"detected.deb": "detected"},
        answer="INSTALL\n",
    )
    assert code == 1
    assert [path.name for path in scanned] == ["clean.deb", "detected.deb"]
    assert output.count("Status:") == 3
    assert "Transaction vulnerability assessment:" in output
    assert "Test.Signature" in output
    assert "CONTINUE is disabled" in output
    assert "Explicit INSTALL approval" not in output


@pytest.mark.parametrize("answer", ["install\n", "INSTALL \n", "no\n", ""])
def test_detection_cancels_for_any_nonexact_confirmation(monkeypatch, answer):
    code, output, _ = _run(
        monkeypatch, [_install_record("/cache/detected.deb")],
        statuses={"detected.deb": "detected"}, answer=answer,
    )
    assert code == 1
    assert "transaction blocked" in output


def test_detection_without_tty_is_blocked(monkeypatch):
    monkeypatch.setattr(apt_hook, "_prompt_for_detection", lambda terminal=None: False)
    code, output, _ = _run(
        monkeypatch, [_install_record("/cache/detected.deb")],
        statuses={"detected.deb": "detected"},
    )
    assert code == 1
    assert "CONTINUE is disabled" in output


def test_prompt_requires_explicit_terminal_and_never_opens_one_implicitly(monkeypatch):
    monkeypatch.setattr(
        apt_hook, "open",
        lambda *args, **kwargs: pytest.fail(
            "the prompt must not acquire /dev/tty from terminal=None"
        ),
        raising=False,
    )
    assert apt_hook._prompt_for_detection(None) is False


def test_prompt_fails_closed_when_approval_terminal_is_unavailable(monkeypatch):
    monkeypatch.setattr(
        apt_hook, "open",
        lambda *args, **kwargs: pytest.fail("must not reopen the terminal after privilege drop"),
        raising=False,
    )
    assert apt_hook._prompt_for_detection(apt_hook._NO_APPROVAL_TERMINAL) is False


def test_prompt_fails_closed_when_terminal_approval_times_out(monkeypatch):
    class SelectableTerminal(_Terminal):
        def fileno(self):
            return 42

    calls = []
    monkeypatch.setattr(
        apt_hook.select, "select",
        lambda readers, writers, errors, timeout: (calls.append(timeout) or ([], [], [])),
    )
    assert apt_hook._prompt_for_detection(SelectableTerminal("INSTALL\n")) is False
    assert calls == [apt_hook.APPROVAL_TIMEOUT_SECONDS]


def test_hook_opens_terminal_after_dropping_privileges(monkeypatch):
    _install_path_validation(monkeypatch)
    monkeypatch.delenv("APT_HOOK_INFO_FD", raising=False)
    events = []
    terminal = _Terminal("INSTALL\n")
    monkeypatch.setattr(
        apt_hook, "open",
        lambda *args, **kwargs: (events.append("open") or terminal),
        raising=False,
    )
    monkeypatch.setattr(apt_hook, "_drop_to_apt_sandbox_user", lambda: events.append("drop"))
    monkeypatch.setattr(
        apt_hook, "_prompt_for_detection",
        lambda selected: (events.append("prompt") or selected is terminal),
    )
    output = StringIO()
    result = apt_hook.run_apt_preinstall_hook(
        stream=BytesIO(_protocol(_install_record("/cache/demo.deb"))),
        scanner=lambda _path: (events.append("scan") or _assessment()),
        output=output,
    )
    assert result == 0
    assert events == ["drop", "scan", "open", "prompt"]


def test_prompt_cancels_when_user_interrupts():
    class InterruptedTerminal:
        def write(self, value):
            return len(value)

        def flush(self):
            return None

        def readline(self):
            raise KeyboardInterrupt

    assert apt_hook._prompt_for_detection(InterruptedTerminal()) is False


def test_prompt_for_detection_binary_terminal_success():
    """Test successful INSTALL approval with binary unbuffered terminal."""
    terminal = _BinaryTerminal(b"INSTALL\n")
    assert apt_hook._prompt_for_detection(terminal) is True
    assert b"INSTALL to continue" in terminal.output


def test_prompt_for_detection_binary_terminal_rejects_lowercase():
    """Test that lowercase 'install' is rejected with binary terminal."""
    terminal = _BinaryTerminal(b"install\n")
    assert apt_hook._prompt_for_detection(terminal) is False


def test_prompt_for_detection_binary_terminal_rejects_trailing_space():
    """Test that 'INSTALL ' with trailing space is rejected with binary terminal."""
    terminal = _BinaryTerminal(b"INSTALL \n")
    assert apt_hook._prompt_for_detection(terminal) is False


def test_prompt_for_detection_binary_terminal_rejects_empty():
    """Test that empty input is rejected with binary terminal."""
    terminal = _BinaryTerminal(b"\n")
    assert apt_hook._prompt_for_detection(terminal) is False


def test_prompt_for_detection_binary_terminal_eof():
    """Test that EOF is rejected with binary terminal."""
    terminal = _BinaryTerminal(b"")
    assert apt_hook._prompt_for_detection(terminal) is False


def test_prompt_for_detection_binary_terminal_timeout(monkeypatch):
    """Test that binary terminal times out correctly."""
    terminal = _SelectableBinaryTerminal(b"INSTALL\n")
    calls = []
    monkeypatch.setattr(
        apt_hook.select, "select",
        lambda readers, writers, errors, timeout: (calls.append(timeout) or ([], [], [])),
    )
    assert apt_hook._prompt_for_detection(terminal) is False
    assert calls == [apt_hook.APPROVAL_TIMEOUT_SECONDS]


def test_prompt_for_detection_binary_terminal_no_fileno():
    """Test binary terminal without fileno falls back to synchronous read."""
    class NoFilenoBinaryTerminal(_BinaryTerminal):
        def fileno(self):
            raise OSError("no fileno")

    terminal = NoFilenoBinaryTerminal(b"INSTALL\n")
    assert apt_hook._prompt_for_detection(terminal) is True


def test_prompt_for_detection_binary_terminal_keyboard_interrupt():
    """Test that KeyboardInterrupt is handled with binary terminal."""
    class InterruptedBinaryTerminal(_BinaryTerminal):
        def readline(self):
            raise KeyboardInterrupt

    assert apt_hook._prompt_for_detection(InterruptedBinaryTerminal(b"")) is False


def test_prompt_for_detection_binary_terminal_cleanup_on_error(monkeypatch):
    """Test terminal cleanup when an error occurs during prompt."""
    class ErrorBinaryTerminal(_BinaryTerminal):
        def write(self, value):
            raise OSError("write failed")

    terminal = ErrorBinaryTerminal(b"INSTALL\n")
    assert apt_hook._prompt_for_detection(terminal) is False


def test_run_hook_with_binary_terminal_success(monkeypatch):
    """Test full hook run with binary terminal approval."""
    _install_path_validation(monkeypatch)
    monkeypatch.delenv("APT_HOOK_INFO_FD", raising=False)
    terminal = _BinaryTerminal(b"INSTALL\n")
    output = StringIO()
    code = apt_hook.run_apt_preinstall_hook(
        stream=BytesIO(_protocol(_install_record("/cache/demo.deb"))),
        terminal=terminal,
        scanner=lambda _path: _assessment(),
        output=output,
    )
    assert code == 0
    assert "Explicit INSTALL approval received" in output.getvalue()
    assert terminal.closed is False  # hook doesn't close passed-in terminal


def test_run_hook_with_binary_terminal_rejection(monkeypatch):
    """Test full hook run with binary terminal rejection."""
    _install_path_validation(monkeypatch)
    monkeypatch.delenv("APT_HOOK_INFO_FD", raising=False)
    terminal = _BinaryTerminal(b"no\n")
    output = StringIO()
    code = apt_hook.run_apt_preinstall_hook(
        stream=BytesIO(_protocol(_install_record("/cache/demo.deb"))),
        terminal=terminal,
        scanner=lambda _path: _assessment(),
        output=output,
    )
    assert code == 1
    assert "explicit terminal approval was not received" in output.getvalue()


def test_run_hook_opens_binary_terminal_after_privilege_drop(monkeypatch):
    """Test that hook opens binary terminal after dropping privileges."""
    _install_path_validation(monkeypatch)
    monkeypatch.delenv("APT_HOOK_INFO_FD", raising=False)
    events = []
    opened_terminals = []

    def mock_open(path, mode, buffering=None, **kwargs):
        events.append(f"open:{path}:{mode}:{buffering}")
        terminal = _BinaryTerminal(b"INSTALL\n")
        opened_terminals.append(terminal)
        return terminal

    monkeypatch.setattr(apt_hook, "open", mock_open, raising=False)
    monkeypatch.setattr(apt_hook, "_drop_to_apt_sandbox_user", lambda: events.append("drop"))
    monkeypatch.setattr(
        apt_hook, "_prompt_for_detection",
        lambda selected: (events.append("prompt") or True),
    )
    output = StringIO()
    result = apt_hook.run_apt_preinstall_hook(
        stream=BytesIO(_protocol(_install_record("/cache/demo.deb"))),
        scanner=lambda _path: (events.append("scan") or _assessment()),
        output=output,
    )
    assert result == 0
    assert events[0] == "drop"
    assert events[1] == "scan"
    assert any(e.startswith("open:/dev/tty:r+b:0") for e in events)
    assert "prompt" in events
    # Verify the opened terminal was closed
    assert opened_terminals[0].closed is True


def test_run_hook_binary_terminal_cleanup_on_prompt_failure(monkeypatch):
    """Test that binary terminal is closed even when prompt fails."""
    _install_path_validation(monkeypatch)
    monkeypatch.delenv("APT_HOOK_INFO_FD", raising=False)
    events = []
    opened_terminals = []

    def mock_open(path, mode, buffering=None, **kwargs):
        events.append(f"open:{path}:{mode}:{buffering}")
        terminal = _BinaryTerminal(b"no\n")
        opened_terminals.append(terminal)
        return terminal

    monkeypatch.setattr(apt_hook, "open", mock_open, raising=False)
    monkeypatch.setattr(apt_hook, "_drop_to_apt_sandbox_user", lambda: events.append("drop"))
    output = StringIO()
    result = apt_hook.run_apt_preinstall_hook(
        stream=BytesIO(_protocol(_install_record("/cache/demo.deb"))),
        scanner=lambda _path: (events.append("scan") or _assessment()),
        output=output,
    )
    assert result == 1
    assert opened_terminals[0].closed is True


def test_privilege_drop_before_terminal_open(monkeypatch):
    """Test that privilege drop occurs before terminal is opened."""
    _install_path_validation(monkeypatch)
    monkeypatch.delenv("APT_HOOK_INFO_FD", raising=False)
    events = []

    def mock_open(path, mode, buffering=None, **kwargs):
        events.append(f"open:{path}")
        return _BinaryTerminal(b"INSTALL\n")

    monkeypatch.setattr(apt_hook, "open", mock_open, raising=False)
    monkeypatch.setattr(
        apt_hook, "_drop_to_apt_sandbox_user",
        lambda: events.append("drop"),
    )
    output = StringIO()
    apt_hook.run_apt_preinstall_hook(
        stream=BytesIO(_protocol(_install_record("/cache/demo.deb"))),
        scanner=lambda _path: (events.append("scan") or _assessment()),
        output=output,
    )
    # drop should happen before open
    drop_idx = events.index("drop")
    open_idx = next(i for i, e in enumerate(events) if e.startswith("open:"))
    assert drop_idx < open_idx


@pytest.mark.parametrize("status", ["incomplete", "error", "unavailable"])
def test_incomplete_error_and_unavailable_results_abort(monkeypatch, status):
    code, output, _ = _run(
        monkeypatch, [_install_record("/cache/bad.deb")],
        statuses={"bad.deb": status},
    )
    assert code == 1
    assert f"Status: {status}" in output
    assert "transaction blocked" in output


def test_detection_with_incomplete_coverage_cannot_be_approved(monkeypatch):
    monkeypatch.setattr(apt_hook, "_safe_archive_path", lambda path: (
        Path("/mock/detected.deb"), apt_hook._FileIdentity(1, 2, 3, 4, 5),
    ))
    identity = apt_hook._FileIdentity(1, 2, 3, 4, 5)
    monkeypatch.setattr(apt_hook, "_identity_at_path", lambda path: identity)
    monkeypatch.setattr(apt_hook, "_prompt_for_detection", lambda terminal=None: pytest.fail("must not prompt"))
    output = StringIO()
    code = apt_hook.run_apt_preinstall_hook(
        stream=BytesIO(_protocol(_install_record("/cache/detected.deb"))),
        scanner=lambda path: _assessment("detected", complete=False),
        output=output,
    )
    assert code == 1
    assert "transaction blocked" in output.getvalue()


def test_changed_archive_after_scan_aborts_transaction(monkeypatch):
    code, output, _ = _run(
        monkeypatch, [_install_record("/cache/changed.deb")], changed=True,
    )
    assert code == 1
    assert "changed while it was being scanned" in output
    assert "transaction blocked" in output


@pytest.mark.parametrize(
    ("actual_name", "actual_version", "actual_arch", "actual_multiarch"),
    [
        ("different-package", "1", "amd64", "no"),
        ("demo", "2", "amd64", "no"),
        ("demo", "1", "arm64", "no"),
        ("demo", "1", "amd64", "same"),
    ],
)
def test_archive_identity_mismatch_with_apt_transaction_blocks_clean_result(
    monkeypatch, actual_name, actual_version, actual_arch, actual_multiarch,
):
    _install_path_validation(monkeypatch)
    monkeypatch.delenv("APT_HOOK_INFO_FD", raising=False)
    assessment = MalwareAssessment(
        status="no_detection",
        scanner="mock ClamAV",
        package={
            "name": actual_name, "version": actual_version,
            "architecture": actual_arch, "multi_arch": actual_multiarch,
        },
        coverage_complete=True,
    )
    output = StringIO()
    code = apt_hook.run_apt_preinstall_hook(
        stream=BytesIO(_protocol(_install_record("/cache/demo.deb"))),
        scanner=lambda path: assessment,
        output=output,
    )

    report = output.getvalue()
    assert code == 1
    assert "Status: error" in report
    assert "Scanned archive identity does not match APT's transaction record" in report
    assert "Status: no_detection" not in report
    assert "APT transaction blocked" in report


def test_archive_identity_mismatch_preserves_detection_and_blocks_without_prompt(monkeypatch):
    _install_path_validation(monkeypatch)
    monkeypatch.delenv("APT_HOOK_INFO_FD", raising=False)
    assessment = MalwareAssessment(
        status="detected",
        scanner="mock ClamAV",
        package={"name": "unexpected-package", "version": "9"},
        detections=[MalwareDetection("Test.Signature", "payload/file")],
        coverage_complete=True,
    )
    monkeypatch.setattr(
        apt_hook, "_prompt_for_detection",
        lambda terminal=None: pytest.fail("mismatched identity must block without an override prompt"),
    )
    output = StringIO()
    code = apt_hook.run_apt_preinstall_hook(
        stream=BytesIO(_protocol(_install_record("/cache/demo.deb"))),
        scanner=lambda path: assessment,
        output=output,
    )

    report = output.getvalue()
    assert code == 1
    assert "Status: detected" in report
    assert "Test.Signature" in report
    assert "Scanned archive identity does not match APT's transaction record" in report
    assert "transaction blocked" in report


def test_scanner_uses_trusted_system_path_and_restores_caller_environment(monkeypatch):
    _install_path_validation(monkeypatch)
    monkeypatch.delenv("APT_HOOK_INFO_FD", raising=False)
    monkeypatch.setenv("PATH", "untrusted-bin")
    observed_paths = []

    def scanner(path):
        observed_paths.append(os.environ.get("PATH"))
        result = _assessment()
        result.package = {
            "name": "demo", "version": "1", "architecture": "amd64",
            "multi_arch": "no",
        }
        return result

    code = apt_hook.run_apt_preinstall_hook(
        stream=BytesIO(_protocol(_install_record("/cache/demo.deb"))),
        terminal=_Terminal("INSTALL\n"),
        scanner=scanner,
        output=StringIO(),
    )

    assert code == 0
    assert observed_paths == [apt_hook._TRUSTED_SCANNER_PATH]
    assert os.environ["PATH"] == "untrusted-bin"


@pytest.mark.parametrize(
    "action",
    [
        "configpkg - - none < 1 amd64 none **CONFIGURE**",
        "oldpkg 1 amd64 none > - - none **REMOVE**",
    ],
)
def test_archive_less_maintainer_script_actions_block_transaction(monkeypatch, action):
    monkeypatch.delenv("APT_HOOK_INFO_FD", raising=False)
    output = StringIO()
    code = apt_hook.run_apt_preinstall_hook(
        stream=BytesIO(_protocol(action)),
        scanner=lambda path: pytest.fail("no archive is scheduled"),
        output=output,
    )
    assert code == 1
    assert "maintainer-script-capable action(s) have no matching archive" in output.getvalue()


def test_missing_archive_report_keeps_expected_package_identity(monkeypatch):
    monkeypatch.delenv("APT_HOOK_INFO_FD", raising=False)
    monkeypatch.setattr(
        apt_hook, "_safe_archive_path",
        lambda _path: (_ for _ in ()).throw(FileNotFoundError("archive missing")),
    )
    output = StringIO()
    result = apt_hook.run_apt_preinstall_hook(
        stream=BytesIO(_protocol(_install_record("/cache/demo_1_amd64.deb", "demo"))),
        scanner=lambda _path: pytest.fail("missing archive must not be scanned"),
        output=output,
    )
    assert result == 1
    assert "Planned package: demo — target 1 amd64; archive inspection required" in output.getvalue()
    assert "Status: error" in output.getvalue()
    assert "archive missing" in output.getvalue()
    assert "transaction blocked" in output.getvalue()


def test_configure_action_without_matching_archive_blocks_scanned_transaction(monkeypatch):
    actions = [
        _install_record("/cache/other.deb", "otherpkg"),
        "configpkg - - none < 1 amd64 none **CONFIGURE**",
    ]
    monkeypatch.delenv("APT_HOOK_INFO_FD", raising=False)
    output = StringIO()
    code = apt_hook.run_apt_preinstall_hook(
        stream=BytesIO(_protocol(*actions)),
        scanner=lambda path: pytest.fail("transaction must fail before scanning"),
        output=output,
    )
    assert code == 1
    assert "configpkg **CONFIGURE**" in output.getvalue()


def test_configure_action_with_matching_archive_is_scanned(monkeypatch):
    actions = [
        _install_record("/cache/configpkg.deb", "configpkg"),
        "configpkg - - none < 1 amd64 none **CONFIGURE**",
    ]
    code, output, scanned = _run(monkeypatch, actions, answer="INSTALL\n")
    assert code == 0
    assert [path.name for path in scanned] == ["configpkg.deb"]
    assert "does not guarantee" in output


def test_unexpected_info_fd_and_oversized_protocol_fail_closed(monkeypatch):
    monkeypatch.setenv("APT_HOOK_INFO_FD", "9")
    output = StringIO()
    assert apt_hook.run_apt_preinstall_hook(
        stream=BytesIO(_protocol(_install_record("/cache/a.deb"))), output=output,
    ) == 1
    assert "Unexpected APT_HOOK_INFO_FD" in output.getvalue()

    monkeypatch.delenv("APT_HOOK_INFO_FD")
    output = StringIO()
    assert apt_hook.run_apt_preinstall_hook(
        stream=BytesIO(b"x" * (apt_hook.MAX_PROTOCOL_BYTES + 1)), output=output,
    ) == 1
    assert "Invalid or incomplete APT protocol" in output.getvalue()


@pytest.mark.parametrize(
    "payload",
    [
        b"VERSION 2\nAPT::Architecture=amd64\n\n" + _install_record("/cache/a.deb").encode(),
        _protocol("malformed action record"),
        b"VERSION 3\nAPT::Architecture=amd64\n\n",
    ],
)
def test_malformed_transactions_abort_runner_before_scanning(monkeypatch, payload):
    monkeypatch.delenv("APT_HOOK_INFO_FD", raising=False)
    output = StringIO()

    code = apt_hook.run_apt_preinstall_hook(
        stream=BytesIO(payload),
        scanner=lambda path: pytest.fail("malformed transaction must not reach scanning"),
        output=output,
    )

    assert code == 1
    assert "Invalid or incomplete APT protocol" in output.getvalue()
    assert "transaction blocked" in output.getvalue()


def test_safe_archive_validation_rejects_missing_oversized_directory_and_traversal(
    tmp_path, monkeypatch,
):
    missing = tmp_path / "missing.deb"
    with pytest.raises(OSError, match="does not exist"):
        apt_hook._safe_archive_path(str(missing))

    directory = tmp_path / "directory.deb"
    directory.mkdir()
    with pytest.raises(OSError, match="regular file"):
        apt_hook._safe_archive_path(str(directory))

    oversized = tmp_path / "oversized.deb"
    oversized.write_bytes(b"123456789")
    monkeypatch.setattr(apt_hook, "MAX_PACKAGE_BYTES", 8)
    with pytest.raises(OSError, match="size limit"):
        apt_hook._safe_archive_path(str(oversized))

    with pytest.raises(OSError, match="parent traversal"):
        apt_hook._safe_archive_path(str(tmp_path / ".." / "escape.deb"))


def test_safe_archive_validation_rejects_symlinks(tmp_path):
    target = tmp_path / "target.deb"
    target.write_bytes(b"harmless")
    link = tmp_path / "link.deb"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is unavailable in this test environment")
    with pytest.raises(OSError, match="symlink"):
        apt_hook._safe_archive_path(str(link))


def test_safe_archive_validation_rejects_inaccessible_file(tmp_path, monkeypatch):
    package = tmp_path / "unreadable.deb"
    package.write_bytes(b"harmless")

    def deny_open(*args, **kwargs):
        raise PermissionError("mock access denied")

    monkeypatch.setattr(apt_hook.os, "open", deny_open)
    with pytest.raises(OSError, match="cannot be opened safely"):
        apt_hook._safe_archive_path(str(package))


def test_safe_archive_validation_rejects_non_deb_and_relative_paths(tmp_path):
    text_file = tmp_path / "package.txt"
    text_file.write_text("not a package", encoding="utf-8")
    with pytest.raises(OSError, match="suffix"):
        apt_hook._safe_archive_path(str(text_file))
    with pytest.raises(OSError, match="absolute"):
        apt_hook._safe_archive_path("relative/package.deb")


def test_missing_transaction_archive_aborts_without_scanning(monkeypatch):
    monkeypatch.setattr(
        apt_hook, "_safe_archive_path",
        lambda path: (_ for _ in ()).throw(OSError("archive missing")),
    )
    output = StringIO()
    code = apt_hook.run_apt_preinstall_hook(
        stream=BytesIO(_protocol(_install_record("/cache/missing.deb"))),
        scanner=lambda path: pytest.fail("missing archive must not be scanned"),
        output=output,
    )
    assert code == 1
    assert "archive missing" in output.getvalue()
    assert "transaction blocked" in output.getvalue()


def test_terminal_safe_escapes_ansi_and_newlines():
    assert apt_hook._terminal_safe("bad\x1b[31m\r\nname") == "bad\\u001b[31m\\u000d\\u000aname"


@pytest.mark.parametrize(
    "record",
    [
        "BadName - - none < 1 amd64 none /x/a.deb",
        "demo - amd64 none < 1 amd64 none /x/a.deb",
        "demo - - none < 1 amd64 none",
        "demo - - none ? 1 amd64 none /x/a.deb",
        "demo - - none < 1 amd64 invalid /x/a.deb",
        "demo - - none < - - none /x/a.deb",
        "demo 1 amd64 none < - - none **REMOVE**",
        "demo - - none < - - none **CONFIGURE**",
    ],
)
def test_parse_rejects_invalid_package_action_fields(record):
    with pytest.raises(apt_hook.AptProtocolError):
        apt_hook.parse_pre_install_v3(_protocol(record))


@pytest.mark.parametrize(
    "result",
    [
        None,
        [],
        {"status": "surprise", "scanner": "mock", "coverage_complete": True,
         "detections": [], "error": None, "limitations": []},
        {"status": "no_detection", "scanner": "mock", "coverage_complete": False,
         "detections": [], "error": None, "limitations": []},
        {"status": "no_detection", "scanner": "mock", "coverage_complete": True,
         "detections": [{"name": "unexpected", "path": "payload/file"}],
         "error": None, "limitations": []},
        {"status": "detected", "scanner": "mock", "coverage_complete": True,
         "detections": [], "error": None, "limitations": []},
        {"status": "detected", "scanner": "mock", "coverage_complete": True,
         "detections": [{"name": "signature"}], "error": None, "limitations": []},
        {"status": "no_detection", "scanner": "mock", "coverage_complete": True,
         "detections": [], "error": None, "limitations": ["unscanned file"]},
        {"status": "no_detection", "scanner": "mock", "coverage_complete": True,
         "detections": [], "error": None, "limitations": [], "package": None},
    ],
)
def test_malformed_scanner_results_are_reported_as_errors_and_block(monkeypatch, result):
    _install_path_validation(monkeypatch)
    monkeypatch.delenv("APT_HOOK_INFO_FD", raising=False)

    class ScannerResult:
        def to_dict(self):
            if isinstance(result, dict):
                return {"package": {"name": "demo", "version": "1"}, **result}
            return result

    output = StringIO()
    code = apt_hook.run_apt_preinstall_hook(
        stream=BytesIO(_protocol(_install_record("/cache/result.deb"))),
        scanner=lambda path: ScannerResult(),
        output=output,
    )
    assert code == 1
    assert "Status: error" in output.getvalue()
    assert "transaction blocked" in output.getvalue()
    assert "no known detection" not in output.getvalue()


def test_detection_with_inconsistent_complete_metadata_is_preserved_but_blocked(monkeypatch):
    _install_path_validation(monkeypatch)
    monkeypatch.delenv("APT_HOOK_INFO_FD", raising=False)
    assessment = MalwareAssessment(
        status="detected",
        scanner="mock ClamAV",
        package={"name": "demo", "version": "1"},
        detections=[MalwareDetection("Test.Signature", "payload/file")],
        error="mock scanner warning",
        coverage_complete=True,
    )
    output = StringIO()
    code = apt_hook.run_apt_preinstall_hook(
        stream=BytesIO(_protocol(_install_record("/cache/detected.deb"))),
        scanner=lambda path: assessment,
        output=output,
    )
    assert code == 1
    assert "Status: detected" in output.getvalue()
    assert "Test.Signature" in output.getvalue()
    assert "mock scanner warning" in output.getvalue()
    assert "transaction blocked" in output.getvalue()


def test_root_scanner_privileges_are_irreversibly_dropped(monkeypatch):
    user_ids = [0, 0, 0]
    group_ids = [0, 0, 0]
    calls = []
    monkeypatch.setattr(apt_hook.os, "name", "posix")
    monkeypatch.setattr(apt_hook.os, "geteuid", lambda: user_ids[1], raising=False)
    monkeypatch.setattr(apt_hook.os, "getresuid", lambda: tuple(user_ids), raising=False)
    monkeypatch.setattr(apt_hook.os, "getresgid", lambda: tuple(group_ids), raising=False)

    def setgroups(groups):
        calls.append(("setgroups", groups))

    def setgid(gid):
        calls.append(("setgid", gid))
        group_ids[:] = [gid, gid, gid]

    def setuid(uid):
        calls.append(("setuid", uid))
        user_ids[:] = [uid, uid, uid]

    monkeypatch.setattr(apt_hook.os, "setgroups", setgroups, raising=False)
    monkeypatch.setattr(apt_hook.os, "setgid", setgid, raising=False)
    monkeypatch.setattr(apt_hook.os, "setuid", setuid, raising=False)
    monkeypatch.setitem(
        sys.modules, "pwd", SimpleNamespace(getpwnam=lambda name: SimpleNamespace(pw_uid=42, pw_gid=43)),
    )

    apt_hook._drop_to_apt_sandbox_user()

    assert calls == [("setgroups", [43]), ("setgid", 43), ("setuid", 42)]
    assert user_ids == [42, 42, 42]
    assert group_ids == [43, 43, 43]


def test_privilege_drop_failure_blocks_without_scanning(monkeypatch):
    _install_path_validation(monkeypatch)
    monkeypatch.setattr(
        apt_hook, "_drop_to_apt_sandbox_user",
        lambda: (_ for _ in ()).throw(PermissionError("drop denied")),
    )
    monkeypatch.delenv("APT_HOOK_INFO_FD", raising=False)
    output = StringIO()
    code = apt_hook.run_apt_preinstall_hook(
        stream=BytesIO(_protocol(_install_record("/cache/a.deb"))),
        scanner=lambda path: pytest.fail("must not scan while still privileged"),
        output=output,
    )
    assert code == 1
    assert "Could not drop privileges" in output.getvalue()
    assert "transaction blocked" in output.getvalue()
