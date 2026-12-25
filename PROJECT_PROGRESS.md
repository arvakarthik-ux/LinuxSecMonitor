# Master Implementation Progress

This document tracks the approved master prompt. It is updated as phases finish; incomplete or unverified work is not marked complete.

## Current limited-core release status — 2026-12-25

Kali Linux is the only officially supported operating system. The limited core
release includes read-only host assessment and package inventory, local `.deb`
inspection, repository inventory and malware/static review, and explicit
`--safe-run`. Kali vulnerability assessment is explicitly unsupported.
Debian/Ubuntu provider paths and recorded scans are compatibility/history
only, not support commitments.

The actual Kali 2026.3 host JSON inventory succeeded with 4,240 packages and
reported vulnerability assessment `unsupported`. The focused suite passed
**672 tests in 54.32s**; the full
non-live suite passed **1,364 passed, 3 skipped, 9 deselected in 131.94s**;
the standalone diagnostic runner passed **61 in 0.37s**. Host/doctor text and
JSON CLI checks exited 0. A temporary benign `.deb` had complete ClamAV
coverage/no detection, with CLI exit 1 because Kali vulnerability assessment
is unsupported. A minimal repository scan and exact-token safe-run completed;
the full worktree scan correctly remained incomplete due skipped entries.

APT integration is experimental; Git/GitHub wrappers are optional. Debian-only
G7 is NOT APPLICABLE to this Kali-only release and remains unchecked/not
passed, with its historical evidence preserved. Fresh protected Kali
installation/lifecycle is not verified and is outside the limited core CLI
claim. The limited core CLI is ready for final sign-off; this is not a
protected-deployment readiness claim. Historical entries below describe the
state at their recorded dates and do not override this current scope/status.

## Baseline

- Development repository: `/home/kali/LinuxSecMonitor-fresh`
- Branch: `codex/linuxsecmonitor-completion`
- Initial working tree: clean.
- Current host APT integration: not installed; no LinuxSecMonitor hook or `/opt/linuxsecmonitor` protected runtime was present.
- Current user Git wrapper: active in the inspected shell, but points to `/home/kali/LinuxSecMonitor-release`, not this development tree or a protected runtime.
- Host installation has not been run; no system configuration has been changed.
- No `sudo`, commit, or push has been used.

## Phase status

| Phase | Status | Evidence / next work |
|---|---|---|
| 1. Audit and threat model | COMPLETE | Read-only audit captured branch/worktree, active Git wrapper target, CLI mismatch, and absent APT integration; `THREAT_MODEL.md` added. |
| 2. Secure packaging and protected runtime installer | IN PROGRESS | Added wheel/source validation, normal-user build staging, protected release install, receipt-based rollback/uninstall, and weekly signature timer. Lifecycle scripts validate system parent paths; uninstall preflights receipts before mutation and requires typed confirmation. Shell syntax and real wheel build pass; privileged install/rollback/uninstall remain unverified. |
| 3. APT, headless policy, and cache | IN PROGRESS | Added exact-hash headless policy and one seven-day content-cache implementation for APT package assessments and Git repository reports, plus shared menu invocation and confirmed-malware hard block. The full-scan performance target remains unmeasured. |
| 4. Git and GitHub CLI | IN PROGRESS | Added global Git option parsing, gh wrapper classification/interception, content policy checks, shared menu, operation-identity-bound Git deletion, and no-checkout/filter-disabled tree materialization. External Git filter attributes block review as incomplete. Offline tests pass; live GitHub CLI and supported-guest deployment remain unverified. |
| 5. Shared review UI and malware explanations | IN PROGRESS | Added common TTY menu, arrow-key navigation, terminal restoration, disabled Continue, unknown-behavior-safe malware explanations, and signature metadata/freshness warnings. |
| 6. Safe deletion and allowlist | IN PROGRESS | Git tree removal uses captured inode/parent/mount identities and explicit confirmation. APT deletion refuses and prints exact, shell-quoted cache removal commands. Added root-only hash allowlist integration for eligible heuristics in APT and Git; confirmed malware and incomplete scans remain blocking. |
| 7. Full verification and documentation | LIMITED CORE VERIFIED | Kali-only scope and release evidence are reconciled; current non-live and focused suites pass. Fresh protected Kali lifecycle remains unverified and outside the limited core CLI claim. |

## Decisions and conflicts

- Confirmed malware remains a blocker. Hash allowlisting cannot convert a confirmed detection into a clean result or headless auto-approval.
- The two main menu actions remain STOP & DELETE and CONTINUE. “Remember this decision” must be handled as a clearly bounded nested exception flow, not a third main choice.
- System deployment is not performed during development. The installer and lifecycle code must be validated without writing to `/opt`, `/etc`, `/var`, or systemd directories in this workspace.
- Existing project instructions call automatic signature updates a non-goal; the approved prompt changes this scope by requesting a weekly timer. Timer installation remains opt-in and root-controlled.

## Continuation verification (2026-12-03)

- Preserved the pre-existing modified and untracked worktree; no commit, push,
  host install, or host uninstall was performed.
- APT blocked-menu deletion commands now list only identity-verified archives,
  quote filenames, and use `sudo rm -f -- ...`; the hook never runs sudo.
- SHA-256 allowlist matches are read by APT after dropping privileges and by
  Git wrapper reviews. Matching entries suppress eligible static heuristic
  leads only for complete, unchanged scans with no ClamAV malware. Separate
  root authorization is required to add entries; scanner workflows only print
  the requested command. A corrupt or unsafe allowlist suppresses nothing.
- The shared menu retains two primary choices. The optional Remember question
  has bounded input and uses the existing review deadline. The user then has
  to complete the normal exact operation approval before receiving the sudo
  command.
- Focused allowlist/APT/review/Git/doctor run: 269 passed, 1 failed, 1 skipped
  in 112.33s. The single failure was a timing-sensitive PTY fixture; it now
  waits for the nested prompt before sending input. Review menu rerun: 9 passed.
  Re-run the complete focused gate and full offline suite before final status.
- The first full offline run after the continuation changes completed with
  1,198 passed, 11 skipped, and five failures in 249.02s. All five were the
  same stale installed-wrapper assertion expecting the previous rejection
  message, and are updated to assert the current explicit `unaccepted` status.
- Source review also found that diagnostic freshness warned only after 30 days
  while ClamAV rejects databases older than seven days. The warning now uses
  the same seven-day threshold; boundary tests cover ages 7 and 8.
- Performance: synthetic 100 MiB `.deb` cold scan took 35.640s on a Kali
  7.2.15-1kali1 KVM guest with 2 visible CPUs (i5-12450HX host), Python
  3.14.10 and ClamAV 1.4.6. ClamAV marked it incomplete because its database
  exceeded the scanner's seven-day freshness limit. The <30s target was
  missed; no valid warm cache result was available. Repository/concurrency
  timings are unverified.
- Live install/APT/Git/gh/doctor/uninstall remains blocked: no clean Debian or
  Kali guest image and no `/dev/kvm` were available. Existing unrelated
  containers were not repurposed. Strix exploit validation is blocked because
  `STRIX_LLM` and `LLM_API_KEY` are not configured.
- Final offline suite after fixes: **1,203 passed, 11 skipped, 0 failed** in
  219.77s. Skips are live/privileged integration tests. The focused gate passed
  **270 passed, 1 skipped** in 58.48s; the separately rerun review/signature/
  installed-wrapper cases passed 9/9.
- `bash -n` for both shell scripts, `.venv/bin/python -m pip check`, unstaged
  and staged `git diff --check` all passed. Pip warned that its user cache
  directory is not writable; it disabled the cache and reported no broken
  requirements.
- Manual source query found no `shell=True`, `os.system`, `eval`, `exec`,
  pickle loading, unsafe `yaml.load`, or `mktemp` use in project Python. The
  subprocess call sites use argument vectors; relevant scanner/checkout calls
  set `shell=False`. This is source review, not an exploit-validated audit.
- Final tree remains on `codex/linuxsecmonitor-completion` with the same
  modified and untracked project work already present at continuation start,
  plus this turn's changes. No commit or push was made.

## Verification log

- `bash -n install.sh` and `bash -n uninstall.sh`: passed.
- Real user-mode source staging, wheel build (`pip wheel --no-deps --no-build-isolation --no-index`), and strict wheel/RECORD validation: passed; version `0.1.0`, 42 wheel members, SHA-256 `42fc1d19bfd293541b4a7e70da327cc182af2c6f719d26e64819cba8e7cf31f2`. The new safe Git checkout module was confirmed inside the wheel.
- Focused APT, policy, deployment, menu, safe-delete, signature, allowlist, Git clone parser, wrapper-command, CLI, and cache tests: 271 passed in the latest combined run.
- Final focused cache, APT, policy, review, safe-delete, signature and allowlist subset: 125 passed in 1.05s.
- APT content cache test: identical validated archive hash and ClamAV identity reuse the first complete scan; 20 warm cache lookups completed in under one second in the local test run.
- A broader selected suite: 309 passed, 1 failed because a pre-existing wrapper uninstall test attempted to write `/home/kali/.bashrc`, which is read-only in this sandbox.
- Current full suite after shared-cache integration: 1,006 passed, 164 failed, 11 skipped, 7 errors in 117.63s. This adds five passing tests without increasing the failure/error count. The setup errors and most failures come from subprocesses refusing system directories because this sandbox exposes `/usr/bin` as uid 65534, plus shell/home integration constraints; no trusted-PATH or ownership checks were relaxed. A fresh supported root-owned guest is needed for a meaningful full integration result.
- Real APT hook invocation, host deployment, systemd activation, and runtime rollback: not run; do not claim current host integration.
- Final repository checks: `bash -n` for both installer scripts and `git diff --check` passed; no files outside the repository were changed.
- Allowlist audit hardening: audit destination and all parent directories are checked without following symlinks; a durable audit intent is written before the allowlist replacement. `tests/test_allowlist.py`: 3 passed; `scanner/allowlist.py` compiles.
- Git checkout hardening: clone invocations now append `--no-checkout`; a shared materializer disables hooks, fsmonitor, system/global attributes and configured smudge/process filters. Any tracked Git attribute file declaring a filter blocks before scanning. Git and GitHub CLI focused offline workflow set: 12 passed, including a marker-command fixture proving the smudge filter was not executed. External GitHub CLI binary behavior remains unverified.
- Installer lifecycle audit: fixed the uninstaller's root-only receipt precheck, moved runtime/systemd ownership validation before integration removal, added explicit `UNINSTALL` confirmation, and reject symlinked or writable system parent paths. Installer and uninstaller host execution remains untested by design.
- Wheel TOCTOU hardening: wheel ZIP/RECORD validation and SHA-256 hashing now use one no-follow file descriptor with inode, size, mtime, ctime, and path identity rechecks. Root-side venv/pip commands now run with isolated Python mode and a clean environment. A replacement-race fixture is covered; deployment tests pass 6/6.
- Update rollback: installer now keeps root-only backups of the previous deployment receipt and systemd units until the new deployment commits, restoring them on pre-commit failure. Cleanup failures after commit are reported without misrepresenting the deployment as rolled back.
- Documentation cleanup: removed the stale hard-coded wheel filename and manual root pip recipe; README points new installs to the validated `./install.sh` path and keeps APT lifecycle actions as management commands.
- Wrapper subprocess/clone integration in this sandbox is constrained because `/usr`, `/usr/bin`, and `/usr/sbin` are uid 65534 rather than root-owned, so the existing trusted-PATH guard correctly rejects execution.
- Updated PTY inputs to navigate the shared menu before entering the exact `RUN` token; disabled-Continue cases explicitly select STOP & DELETE and decline deletion. Updated wrapper status expectations for the installed `gh` shim and no-TTY clone behavior. Focused regression set (`TestCloneReviewFailClosed`, wrapper status, safe Git checkout, GitHub clone, clone parser, wrapper command classification): 114 passed in 0.78s.
- Headless Git clone review now emits one structured JSON result with the scan report when `json_output` is enabled; interactive runs still display the human report and common menu. Focused headless policy/review tests: 29 passed in 0.92s.
- Shared review menu now converts terminal write/disconnect and deletion-callback failures into a stopped/blocked result while restoring terminal settings. `tests/test_review.py` and `tests/test_review_report.py`: 8 passed.
- Installer now pins the exact reviewed systemd unit contents, stages them alongside the validated wheel, verifies hashes after root staging and after installation, and writes receipt hashes from constants. This closes a source-to-root configuration replacement path. `tests/test_deployment.py` and review tests: 14 passed.
- Git repository reviews now use the same `/var/cache/linuxsecmonitor` content-cache implementation as APT, keyed by repository SHA-256 and scanner/config/signature identity. Only complete reports are cached; reuse rechecks mutable Git hook configuration. README cache description updated. Focused cache/wrapper/clone tests: 20 passed.
- `--doctor` now compares the receipt-backed APT hook against the effective `apt-config` order and protocol-v3 option, and text output reports registration/order/version. Diagnostics and doctor-format tests: 9 passed.
- Focused regression after shared-cache and doctor changes across deployment, APT, cache, policy, review, signature, allowlist recording, and diagnostics: 163 passed in 2.03s.
- APT shared-menu report now contains transaction-level package/scanned/skipped/detection totals, coverage state, signature version/date/engine and freshness warning, per-package scanner details, and vulnerability assessment. Malware remains prominent when detections coexist with incomplete coverage. APT hook and shared-menu tests: 107 passed.
- Expanded regression across installer validation, APT, shared cache, headless policy, menu, signatures, allowlist administration, doctor, safe deletion, Git/GitHub clone flow, and wrapper lifecycle: 305 passed in 2.78s.
- Full suite rerun after the shared-cache change: 1,006 passed, 164 failed, 11 skipped, 7 errors in 117.63s. Failure and setup-error counts remained the same as the previous run, with five additional passing assertions/tests; system PATH ownership remains the dominant blocker.
- Comprehensive focused regression across deployment, APT, policy, cache, review/menu, allowlist recording, safe deletion, GitHub/Git clone parsing, and wrapper lifecycle: 291 passed in 2.46s.
