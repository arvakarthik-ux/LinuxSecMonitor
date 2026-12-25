# Gates: LinuxSecMonitor release-candidate continuation

OWNS: scanner/**, src/wrapper/**, main.py, tests/**, README.md, THREAT_MODEL.md, PROJECT_PROGRESS.md, PROJECT_COMPLETION_CHECKLIST.md, .unlazy/release-candidate/**

Scope: implement and verify remaining local release-candidate work while preserving the pre-existing working tree and keeping host installation out of scope.

- [x] G1: focused allowlist, APT, review, diagnostics, and Git workflow regressions pass
  CHECK: LINUXSECMONITOR_LIVE_OSV=0 LINUXSECMONITOR_LIVE_DEBIAN_OSV=0 .venv/bin/python -B -m pytest -q -p no:cacheprovider tests/test_allowlist.py tests/test_apt_hook.py tests/test_review.py tests/test_review_report.py tests/test_wrapper_core.py tests/test_git_integration.py tests/test_diagnostics.py
  EXPECT: passed
  CWD: /home/kali/LinuxSecMonitor-fresh
  EVIDENCE: 270 passed, 1 skipped in 58.48s (2026-12-03).

- [x] G2: complete offline test suite passes after all fixes
  CHECK: LINUXSECMONITOR_LIVE_OSV=0 LINUXSECMONITOR_LIVE_DEBIAN_OSV=0 .venv/bin/python -B -m pytest -q -p no:cacheprovider
  EXPECT: passed
  CWD: /home/kali/LinuxSecMonitor-fresh
  EVIDENCE: 1,203 passed, 11 skipped, 0 failed in 219.77s (2026-12-03).

- [x] G3: installer and uninstaller shell syntax is valid
  CHECK: bash -n install.sh && bash -n uninstall.sh && echo SHELL_SYNTAX_OK
  EXPECT: SHELL_SYNTAX_OK
  CWD: /home/kali/LinuxSecMonitor-fresh
  EVIDENCE: `/usr/bin/bash -n install.sh` and `/usr/bin/bash -n uninstall.sh` exited 0 (2026-12-03).

- [x] G4: dependency set is internally consistent
  CHECK: .venv/bin/python -m pip check
  EXPECT: No broken requirements found
  CWD: /home/kali/LinuxSecMonitor-fresh
  EVIDENCE: `.venv/bin/python -m pip check` — `No broken requirements found` (2026-12-03).

- [ ] G5: local performance measurements use the actual scanner and record environment details
  EVIDENCE: 100 MiB synthetic `.deb` cold scan 35.640s; incomplete due ClamAV
  database older than 7 days. Target missed; no eligible cache hit, repository,
  or concurrency timings. Environment/results in README and PROJECT_PROGRESS.md.

- [x] G6: documentation, security review, and final diff are reconciled with the current request and observed behavior
  EVIDENCE: README and threat model checked against actual behavior; manual source
  scan found no shell=True/os.system/eval/exec/pickle/yaml.load/mktemp patterns;
  subprocess sites reviewed for argv lists/shell=False; `git diff --check` and
  `git diff --cached --check` pass. This does not substitute for Strix or a guest.

- [ ] G7: clean supported-host installation and uninstall pass inside a snapshotted disposable guest
  EVIDENCE: BLOCKED; no guest disk image or `/dev/kvm`; host installation is prohibited

- [ ] G8: exploit-validated Strix source audit is reviewed
  EVIDENCE: BLOCKED; Strix installed and Docker available, but STRIX_LLM and
  LLM_API_KEY are not configured. Manual source review only; no exploit-validated
  result is claimed.
