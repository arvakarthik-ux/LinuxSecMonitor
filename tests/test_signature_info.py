from types import SimpleNamespace

from scanner import signature_info as signature_module
from scanner.signature_info import freshness_warning


def test_signature_freshness_matches_scanner_seven_day_limit():
    assert freshness_warning({"age_days": 8}) == (
        "WARNING: ClamAV signatures are 8 days old (over seven days)."
    )
    assert freshness_warning({"age_days": 7}) is None


def test_signature_freshness_warns_when_unknown():
    assert "unavailable" in freshness_warning({"age_days": None})


def test_signature_info_parses_engine_and_database(monkeypatch):
    monkeypatch.setattr(
        signature_module.subprocess, "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0, stdout="ClamAV 1.4.6/28185/Mon Nov 16 11:54:29 2026\n", stderr="",
        ),
    )
    info = signature_module.signature_info.__wrapped__()
    assert info["engine_version"] == "ClamAV 1.4.6"
    assert info["signature_version"] == "28185"
    assert info["signature_date"] == "2026-11-16"
