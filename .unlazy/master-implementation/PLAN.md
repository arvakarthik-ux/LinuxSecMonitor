# Plan: LinuxSecMonitor master implementation

Scope: implement the approved master prompt in the existing repository, without committing, pushing, using sudo, or changing files outside the repository.
Depth: seven sequential phase leaves
Mode: sequential fallback

## Contract

- Interfaces: preserve scanner backends; add common report/menu and policy abstractions used by Git and APT. System installation is implemented but not activated in this workspace.
- Ownership: each phase may edit only paths under this repository; no agent concurrency.
- Dependencies: phases 2–7 depend on earlier required contracts; Phase 7 verifies the integrated result.
- Host launch mode: sequential Codex execution; no subagent launch.
- Wave policy: one phase at a time.
- Toolchain: existing Python >=3.11 project, pytest, shell scripts; repository root is the working directory.
- Conventions: preserve fail-closed behavior; no real malware; privileged installer actions must validate protected runtime before registration.
- Manual review: root performs source review and checks any guest/system integration claims against actual evidence.

## Current contract inventory

Contract revision: 1.

| ID | Required outcome or constraint | Owner | Observing gate or manual review | Disposition | Revision |
|---|---|---|---|---|---|
| C1 | Phase 1 audit plus root threat model | leaf-1 | G1 | ACTIVE | 1 |
| C2 | User-built wheel installer, protected runtime, rollback/update/uninstall, weekly signature timer | leaf-2 | G2 | ACTIVE | 1 |
| C3 | APT integration, common report/menu, fail-closed headless policy and transaction integrity | leaf-3 | G3 | ACTIVE | 1 |
| C4 | Git and GitHub CLI clone review, snapshot-bound approval and headless policy | leaf-4 | G4 | ACTIVE | 1 |
| C5 | Shared two-action interface, malware explanations, keyboard/terminal handling, signature display | leaf-5 | G5 | ACTIVE | 1 |
| C6 | Safe operation-scoped deletion and constrained allowlist/audit functionality | leaf-6 | G6 | ACTIVE | 1 |
| C7 | Full tests, integration evidence, docs, final status | leaf-7 | G7 | ACTIVE | 1 |
| C8 | No commit/push, no sudo, no edits outside repository, preserve existing security behavior | all | G7/manual | ACTIVE | 1 |

## Tree

- 1 Master implementation ........ GATES.md
  - 1.1 Phase 1 ........ gates/leaf-1.md
  - 1.2 Phase 2 ........ gates/leaf-2.md
  - 1.3 Phase 3 ........ gates/leaf-3.md
  - 1.4 Phase 4 ........ gates/leaf-4.md
  - 1.5 Phase 5 ........ gates/leaf-5.md
  - 1.6 Phase 6 ........ gates/leaf-6.md
  - 1.7 Phase 7 ........ gates/leaf-7.md

## Leaf dispatch table

| Leaf | Owns | Needs | Tier | Planned wave | State |
|---|---|---|---|---|---|
| 1 | THREAT_MODEL.md, PROJECT_PROGRESS.md | - | judgment | 1 | VERIFIED |
| 2 | install.sh, uninstall.sh, deployment modules, systemd assets, related tests/docs | 1 | judgment | 2 | IN-FLIGHT |
| 3 | policy, shared reporting/menu foundations, APT code and tests | 2 | judgment | 3 | IN-FLIGHT |
| 4 | Git/gh routing and tests | 3 | judgment | 4 | IN-FLIGHT |
| 5 | shared review UI, malware explanations, signature reporting, tests | 3,4 | judgment | 5 | IN-FLIGHT |
| 6 | deletion, allowlist/audit, tests | 5 | judgment | 6 | IN-FLIGHT |
| 7 | README, progress record, regression/integration evidence | 2,3,4,5,6 | judgment | 7 | IN-FLIGHT |

The menu/allowlist interaction has a prompt conflict: the main menu is limited to two choices while an additional “Remember this decision” action is requested. Confirmed malware remains blocking; hash allowlisting must not relabel it safe. No implementation may make a confirmed detection auto-continue.

## Status log

Sequential execution only; append phase transitions and evidence here.

- 2026-12-02: Completed unprivileged wheel staging/build/validation and shell syntax checks. Added APT clean-hash headless preapproval, Git `-c` clone classification, top-level `gh repo clone` interception, common terminal menu, signature metadata, root allowlist recording, and inode/mount-checked Git-tree deletion. APT cache now keys complete package results by archive digest and ClamAV engine/signature identity with a seven-day TTL; cache ownership is isolated by UID.
- 2026-12-02: Focused regression set after APT cache integration passed 271 tests. Full suite completed with 982 passed, 186 failed, and 9 skipped in 176.99s; failures are largely blocked by sandbox system PATH ownership (root-only trust validation) and read-only `/home/kali/.bashrc`. The APT cache is implemented and tested, but Git cache sharing, safe APT archive deletion, allowlist decision integration, fresh-host install/rollback, and guest-level integration evidence remain outstanding. No privileged deployment or actual APT hook invocation was run. Phases 2–7 remain IN-FLIGHT.
- 2026-12-02: Added no-checkout Git clone staging and a shared filter-disabled checkout for `git clone` and `gh repo clone`. External Git filter attributes fail closed before scanning. Four safe-checkout/GitHub CLI focused tests and eight direct clone workflow tests passed (12 total), including a marker fixture proving smudge code did not run. GitHub CLI executable integration and supported-guest verification remain outstanding.
- 2026-12-02: Hardened deployment/uninstall preflight after source review found the normal-user uninstaller tested readability of a root-only receipt before `sudo`. It now reads via privileged validation, checks the active runtime and unit hashes before removing integrations, requires typed `UNINSTALL`, and both scripts reject symlinked or writable system parent paths. Installer/uninstaller execution remains unverified and was not run on the host.
- 2026-12-02: Bound wheel validation, RECORD checks, and SHA-256 to one no-follow descriptor and added path/inode/metadata revalidation; a replacement-race regression test passes. Root runtime venv and pip operations now run with isolated Python mode and a clean environment. `tests/test_deployment.py`: 6 passed.
- 2026-12-02: Added root-only backups for the prior deployment receipt and systemd units so reinstall rollback restores prior state until the new receipt commits. Post-commit temp cleanup failures are reported as cleanup warnings rather than triggering a false rollback claim.
- 2026-12-02: Built and structurally validated the current staged source wheel as a normal user with `umask 022`: version 0.1.0, 42 members, SHA-256 `42fc1d19bfd293541b4a7e70da327cc182af2c6f719d26e64819cba8e7cf31f2`; confirmed the safe Git checkout module is packaged. Removed an obsolete README procedure that hard-coded a wheel filename and bypassed `install.sh`.
- 2026-12-02: Updated stale GitHub CLI wrapper status and PTY expectations for the shared menu; a broad focused regression set passed 291 tests. A current full-suite run completed with 1,001 passed, 164 failed, 11 skipped, and 7 setup errors in 114.26s. Failures/errors are dominated by the environment's non-root-owned system PATH and home/shell integration restrictions; trusted-path security checks were preserved. Git headless mode now emits structured JSON with the report when configured. Safe APT archive deletion, interactive allowlist integration, shared Git/APT cache, protected-runtime host install/uninstall, and guest-level integration remain incomplete/unverified.
- 2026-12-02: Hardened shared menu terminal-disconnect and deletion-callback exception handling; terminal state is restored and the operation returns blocked/stopped. Review/report tests: 8 passed.
- 2026-12-02: Closed a privileged systemd configuration staging gap: installer checks source units against pinned SHA-256 values, root-stages them with the wheel, verifies staged and installed bytes, and records only pinned unit hashes. Deployment/review tests: 14 passed.
- 2026-12-02: Extended the shared seven-day content-addressed cache to complete Git repository reports, bound to repository SHA-256 and scanner/config/signature identity; hook configuration is revalidated on reuse. Focused cache, wrapper, and clone-review tests: 20 passed.
- 2026-12-02: Full suite rerun after shared-cache integration: 1,006 passed, 164 failed, 11 skipped, 7 errors in 117.63s. Failure and setup-error counts remained unchanged from the prior full run; the additional passing tests cover the cache additions.
- 2026-12-02: Extended read-only `--doctor` to verify the APT lifecycle receipt, effective first-hook ordering, and protocol-v3 setting; human output now includes the registration result. Diagnostics/doctor tests: 9 passed.
- 2026-12-02: Combined focused regression after cache and doctor changes: 163 passed in 2.03s across deployment, APT, cache, policy, review, signatures, allowlist recording, and diagnostics.
- 2026-12-02: Completed the transaction-level report inside APT's shared menu, including exact aggregate scan counts, coverage, signature freshness, package findings, and vulnerability context. APT and menu tests: 107 passed.
- 2026-12-02: Expanded focused regression covering installer, APT, shared cache, headless policy, shared menu, signatures, allowlist administration, doctor, safe deletion, Git/GitHub clone flow, and wrapper lifecycle: 305 passed in 2.78s.
- 2026-12-02: Extended the same seven-day content-addressed cache layer to complete Git repository reports, bound to repository SHA-256 and scanner/config/signature identity. Hook configuration is revalidated before reusing a report; incomplete or changed results are not stored. Focused cache/wrapper/clone tests: 20 passed.
