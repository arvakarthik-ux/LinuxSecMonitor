# Gates: Terminal Approval and Uninstall Regressions

OWNS: scanner/execution_guard.py, scanner/apt_hook.py, src/wrapper/approval.py, src/wrapper/core.py, main.py, tests/integration/test_repo_preexec.py, tests/test_apt_hook.py, tests/test_execution_safety.py, tests/test_wrapper_installed_wheel.py

Scope: Make no-terminal approval fail closed, preserve exact approval tokens through explicit controlling terminals, and diagnose the interactive Bash uninstall timeout.

- [x] G1: Explicit terminal=None cannot create RUN approval or execute a safe-run command.
  CHECK: /usr/bin/python3 -m pytest -q tests/integration/test_repo_preexec.py::test_cli_safe_run_blocked_incomplete tests/integration/test_repo_preexec.py::test_cli_safe_run_cancellation tests/integration/test_repo_preexec.py::test_cli_safe_run_json_output tests/test_execution_safety.py::TestApprovalIntegrity::test_approval_revalidated_before_exec
  EXPECT: /4 passed in/
  EVIDENCE: automatic-evidence=v1; definition-sha256=2e3634604b1042e5e5a39500fcfab8c6b31e132b4a3745928910a2eb6809a9d3; exit=0; EXPECT=matched; output-sha256=0223a167e5ca2933e2efab94a04c88f8f0be7f432b91bfd6a72d0fdfe438875a; output-bytes=99; shell=/bin/sh; cwd=/home/kali/LinuxSecMonitor-fresh; path=ee9875d8e59a/22 entries

- [x] G2: APT cancellation without an explicit approval terminal blocks, while exact INSTALL on a terminal works after privilege drop.
  CHECK: /usr/bin/python3 -m pytest -q tests/test_apt_hook.py::test_clean_transaction_scans_every_archive_but_cancels_without_terminal 'tests/test_apt_hook.py::test_maintainer_script_review_lead_requires_exact_approval[None-1]' tests/test_apt_hook.py::test_hook_opens_terminal_after_dropping_privileges
  EXPECT: /3 passed in/
  EVIDENCE: automatic-evidence=v1; definition-sha256=f0ce6a915584826c86c3a90998055a6f9dfae88e3337229fa2c9a7352a65c1ba; exit=0; EXPECT=matched; output-sha256=c2d64d41edcb4d9a0b7a81fcc964ceb8d2b7d73d7d92491bb17f24d0bbaea6d3; output-bytes=98; shell=/bin/sh; cwd=/home/kali/LinuxSecMonitor-fresh; path=ee9875d8e59a/22 entries

- [x] G3: Uninstall retains foreign files, restores Git resolution, and its interactive Bash check completes within the test timeout.
  CHECK: /usr/bin/python3 -m pytest -q tests/test_wrapper_installed_wheel.py::TestUninstallLifecycle::test_uninstall_removes_owned_files_retains_foreign_and_restores_git
  EXPECT: /1 passed in/
  EVIDENCE: automatic-evidence=v1; definition-sha256=81b572cd2ca602ecabe4bed47c6a2702d7bf412a686769ad2488d3594cb4ad03; exit=0; EXPECT=matched; output-sha256=aac9ed2c72fb278360783b8bc46b60d93bbd3148fb52ad37fb74f1487df8ed96; output-bytes=98; shell=/bin/sh; cwd=/home/kali/LinuxSecMonitor-fresh; path=ee9875d8e59a/22 entries

- [x] G4: Full project test suite passes in the actual Kali environment.
  CHECK: /usr/bin/python3 -m pytest -q -rs tests/
  EXPECT: /1129 passed, 9 skipped in/
  EVIDENCE: automatic-evidence=v1; definition-sha256=f4ab9a83dfa1d8243af638b8ecff09b9941f0cf7e7518a0fdb6f0b67a034fea0; exit=0; EXPECT=matched; output-sha256=a803a96105fb28aa2daccb526145d26eb9b9d5c3b3222ae609cb58473f75af19; output-bytes=2555; shell=/bin/sh; cwd=/home/kali/LinuxSecMonitor-fresh; path=ee9875d8e59a/22 entries
