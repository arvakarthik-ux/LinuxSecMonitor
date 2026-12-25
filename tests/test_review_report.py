from src.wrapper.report import render_terminal


def test_terminal_report_is_boxed_aligned_and_has_required_fields():
    report = {
        "repository": "/tmp/example-repo",
        "coverage_complete": True,
        "malware_findings": [],
        "security_findings": [],
        "scanner_errors": {},
        "coverage_limitations": [],
        "inventory_summary": {
            "files_observed": 4, "files_scanned": 4, "files_skipped": 0,
        },
        "malware_summary": {"files_scanned": 4, "entries_skipped": 0},
    }

    rendered = render_terminal(report)
    lines = rendered.splitlines()

    assert lines[0].startswith("+") and lines[0].endswith("+")
    assert lines[-1] == lines[0]
    assert len({len(line) for line in lines}) == 1
    assert "LinuxSecMonitor - Repository Scan Report" in rendered
    for field in (
        "Repository:", "Files discovered: 4", "Files scanned: inventory 4; ClamAV 4",
        "Files skipped: inventory 0; ClamAV entries 0", "Malware detected: 0",
        "Security findings: 0", "Security details: none", "Scan coverage: complete",
        "Scanner errors: none", "Limitations: none", "Overall result:",
    ):
        assert field in rendered


def test_terminal_report_uses_requested_fixed_width():
    rendered = render_terminal({
        "repository": "/tmp/example-repository-with-a-long-name",
        "coverage_complete": True,
        "malware_findings": [],
        "security_findings": [],
        "scanner_errors": {},
        "coverage_limitations": [],
        "inventory_summary": {"files_observed": 1, "files_scanned": 1, "files_skipped": 0},
        "malware_summary": {"files_scanned": 1, "entries_skipped": 0},
    }, width=52)

    assert {len(line) for line in rendered.splitlines()} == {52}
    assert all(line.startswith("+") and line.endswith("+") for line in (rendered.splitlines()[0], rendered.splitlines()[-1]))


def test_malware_explanation_states_unknown_behavior_without_inventing():
    report = {
        "repository": "/tmp/repo",
        "repository_content_hash": "abc",
        "coverage_complete": True,
        "scan_duration_seconds": 1,
        "findings": [],
        "scanner_errors": {},
        "malware_findings": [{"name": "Test.Signature", "path": "scripts/update.sh"}],
        "inventory_summary": {"files_observed": 8, "files_scanned": 6, "files_skipped": 2},
        "malware_summary": {"files_scanned": 5, "entries_skipped": 1},
    }
    rendered = render_terminal(report)
    assert "CONFIRMED MALWARE: Test.Signature" in rendered
    assert "What is it?" in rendered
    assert "What can it do? The scanner does not establish this sample's behavior." in rendered
    assert "How is it harmful? Unknown" in rendered
    assert "Affected file: scripts/update.sh" in rendered
    assert "Severity: Critical" in rendered
    assert "Recommended action:" in rendered
    assert "RECOMMENDATION: STOP AND DELETE THE CLONED REPOSITORY." in rendered
    assert "likely steals" not in rendered
    assert "Files discovered: 8" in rendered
    assert "Files scanned: inventory 6; ClamAV 5" in rendered
    assert "Malware detected: 1" in rendered


def test_security_findings_include_severity():
    rendered = render_terminal({
        "repository": "/tmp/reviewed",
        "coverage_complete": True,
        "malware_findings": [],
        "security_findings": [{
            "severity": "HIGH", "kind": "unsafe-shell-pattern", "path": "build.sh",
        }],
        "scanner_errors": {},
        "coverage_limitations": [],
        "inventory_summary": {"files_observed": 1, "files_scanned": 1, "files_skipped": 0},
        "malware_summary": {"files_scanned": 1, "entries_skipped": 0},
    })

    assert "Security findings: 1" in rendered
    assert "[HIGH] unsafe-shell-pattern: build.sh" in rendered


def test_incomplete_report_never_displays_a_clean_result():
    rendered = render_terminal({
        "repository": "/tmp/incomplete",
        "coverage_complete": False,
        "malware_findings": [],
        "security_findings": [],
        "scanner_errors": {"inventory": ["timeout"]},
        "coverage_limitations": ["inventory timed out"],
        "inventory_summary": {"files_observed": 3, "files_scanned": 1, "files_skipped": 2},
        "malware_summary": {"files_scanned": 1, "entries_skipped": 2},
    })

    assert "Scan coverage: incomplete" in rendered
    assert "Scanner errors: inventory: timeout" in rendered
    assert "Limitations: inventory timed out" in rendered
    assert "Overall result: INCOMPLETE — no safety conclusion" in rendered
    assert "Overall result: SAFE" not in rendered
