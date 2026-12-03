from __future__ import annotations

import os
import time

import pytest

from scanner.content_cache import ContentCacheError, ContentScanCache


def _cache(tmp_path, *, clock=lambda: 1000.0):
    base = tmp_path / "cache"
    base.mkdir(mode=0o1777)
    base.chmod(0o1777)
    return ContentScanCache(
        base, uid=os.getuid(), clock=clock, require_root_owned=False,
    )


def test_content_cache_hits_exact_content_and_engine_key(tmp_path):
    cache = _cache(tmp_path)
    digest, engine = "a" * 64, "b" * 64
    result = {
        "status": "no_detection", "coverage_complete": True,
        "scanner": "ClamAV", "package": {"name": "demo", "version": "1"},
        "detections": [], "error": None, "limitations": [],
        "maintainer_script_findings": [],
    }
    cache.set(digest, engine, result)
    assert cache.get(digest, engine) == result
    assert cache.get("c" * 64, engine) is None
    assert cache.get(digest, "d" * 64) is None


def test_content_cache_ttl_and_incomplete_results(tmp_path):
    now = [1000.0]
    cache = _cache(tmp_path, clock=lambda: now[0])
    digest, engine = "a" * 64, "b" * 64
    cache.set(digest, engine, {"status": "no_detection", "coverage_complete": False})
    assert cache.get(digest, engine) is None
    cache.set(digest, engine, {
        "status": "no_detection", "coverage_complete": True,
        "scanner": "ClamAV", "package": {"name": "demo", "version": "1"},
        "detections": [], "error": None, "limitations": [],
        "maintainer_script_findings": [],
    })
    now[0] += 7 * 24 * 60 * 60 + 1
    assert cache.get(digest, engine) is None


def test_warm_cache_lookup_completes_under_one_second(tmp_path):
    cache = _cache(tmp_path)
    digest, engine = "e" * 64, "f" * 64
    result = {
        "status": "no_detection", "coverage_complete": True,
        "scanner": "ClamAV", "package": {"name": "demo", "version": "1"},
        "detections": [], "error": None, "limitations": [],
        "maintainer_script_findings": [],
    }
    cache.set(digest, engine, result)
    started = time.perf_counter()
    for _ in range(20):
        assert cache.get(digest, engine) == result
    assert time.perf_counter() - started < 1


def test_content_cache_rejects_unprotected_parent(tmp_path):
    base = tmp_path / "cache"
    base.mkdir()
    with pytest.raises(ContentCacheError):
        ContentScanCache(base, require_root_owned=False)


def test_shared_cache_accepts_only_complete_hash_bound_repository_reports(tmp_path):
    cache = _cache(tmp_path)
    digest, engine = "1" * 64, "2" * 64
    report = {
        "repository_content_hash": digest,
        "coverage_complete": True,
        "repository_changed_during_scan": False,
        "scanner_status": {
            "inventory": {"coverage_complete": True},
            "malware": {"coverage_complete": True},
            "security": {"coverage_complete": True},
        },
        "malware_findings": [],
    }
    cache.set_complete_report(digest, engine, report)
    assert cache.get_complete_report(digest, engine) == report
    assert cache.get(digest, engine) is None

    incomplete = dict(report, coverage_complete=False)
    other_digest = "3" * 64
    cache.set_complete_report(other_digest, engine, incomplete)
    assert cache.get_complete_report(other_digest, engine) is None
    wrong_hash = dict(report, repository_content_hash=digest)
    cache.set_complete_report(other_digest, engine, wrong_hash)
    assert cache.get_complete_report(other_digest, engine) is None
