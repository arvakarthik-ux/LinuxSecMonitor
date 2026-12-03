from src.wrapper.report import render_terminal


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
    assert "likely steals" not in rendered
    assert "Files discovered: 8" in rendered
    assert "Files inventoried: 6" in rendered
    assert "Files malware-scanned: 5" in rendered
