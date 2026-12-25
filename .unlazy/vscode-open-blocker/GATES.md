# Gates: VS Code folder-open repository scan blocker

OWNS: scanner/repository_scanner.py, scanner/repository_malware_scanner.py, scanner/repository_security_scanner.py, src/wrapper/scanners.py, tests/test_repository_scanner.py, tests/test_repository_malware_scanner.py, tests/test_repository_security_scanner.py, tests/test_wrapper_scanner_integration.py

Scope: Identify why wrapper scanning reports incomplete coverage when VS Code opens this checkout, fix the repository-specific cause while preserving fail-closed behavior for actual uninspected source files, and verify the result.

- [x] G1: Reproduce the incomplete stage and identify the exact skipped entries or limit causing it.
  MANUAL: The pre-fix reproduction is historical and cannot be re-run after the scanner correction without reverting the code.
  EVIDENCE: Before the fix, inventory and malware reported complete; security reported incomplete solely because its configured default exclusion of Python bytecode/cache paths was also appended to `limitations` and forced `coverage_complete=False`. The report listed `.venv/**/__pycache__`, `.pytest_cache`, and project `__pycache__` paths. This is policy-excluded generated data, not an uninspected eligible source file.

- [x] G2: Scanner changes avoid treating routine development artifacts as source while still reporting incomplete coverage for uninspected eligible files.
  CHECK: /usr/bin/zsh -lc '.venv/bin/python -B -m pytest -q -p no:cacheprovider tests/test_repository_security_scanner.py::test_generated_python_caches_are_excluded_from_static_review_by_default tests/test_repository_security_scanner.py::test_structurally_invalid_package_manifest_makes_scan_incomplete tests/test_wrapper_scanner_integration.py::test_generated_python_cache_exclusions_do_not_block_wrapper_scan >/dev/null 2>&1'
  EXPECT: /^$/
  CWD: ../..
  EVIDENCE: automatic-evidence=v1; definition-sha256=d2e0d5687f946bcf343a1fd0c668b11908aa2327e875bc75e3a5993521009493; exit=0; EXPECT=matched; output-sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855; output-bytes=0; shell=/bin/sh; cwd=/home/kali/LinuxSecMonitor-fresh; path=ee9875d8e59a/22 entries

- [x] G3: Full wrapper scan of this checkout reports complete scanner coverage after routine generated artifacts are excluded.
  CHECK: PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 -c 'from src.wrapper.scanners import ScannerOrchestrator; r=ScannerOrchestrator(timeout_seconds=120).scan("."); assert r.get("coverage_complete") is True' >/dev/null 2>&1
  EXPECT: /^$/
  CWD: ../..
  EVIDENCE: automatic-evidence=v1; definition-sha256=073b99c51ca4fb8e5de6ffbae194e7b95eb230ae30427f97c08141e81bcda0b6; exit=0; EXPECT=matched; output-sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855; output-bytes=0; shell=/bin/sh; cwd=/home/kali/LinuxSecMonitor-fresh; path=ee9875d8e59a/22 entries

- [x] G4: The active installed wrapper used by VS Code contains the fix and allows its `git status --short` request to proceed after review.
  MANUAL: The active shim at `/home/kali/.local/bin/git` runs `/home/kali/LinuxSecMonitor-release/.venv/bin/python`, outside the writable workspace. Apply the same narrow coverage-accounting change to its installed scanner module only after explicit filesystem escalation approval, then verify through the actual shim.
  EVIDENCE: After explicit escalation approval, updated the release scanner source, its regression test, and the scanner module loaded by the active shim. Re-ran `git status --short` through `/home/kali/.local/bin/git`; the wrapper completed its TIER 2 scan and Git returned exit code 0 with the current worktree changes. The sandboxed run could not validate system-owned PATH directories because UID ownership is remapped there; the approved host-context run succeeded.
