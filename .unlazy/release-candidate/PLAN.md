# LinuxSecMonitor release-candidate continuation plan

Revision 1, 2026-12-03. Work is sequential in the primary session; no agent
dispatch is authorized by the applicable multi-agent instructions.

## Contract inventory

| ID | Required outcome | Owner | Observation | State |
|---|---|---|---|---|
| RC0 | Re-audit repository, preserve existing changes, verify prior APT menu work, establish this checklist | Root session | G1, G6 | COMPLETE (source/worktree audit; no install) |
| RC1 | Integrate exact-hash allowlist reads into APT and Git; suppress only eligible heuristic findings; keep malware and incomplete scans blocking | allowlist, APT, wrapper, reporting and review modules | G1, G2 | IMPLEMENTED; G1 PASS, G2 pending |
| RC2 | APT registration, protocol, privilege, integrity, recovery and blocked-cache UX are correct | APT hook/lifecycle/deployment sources and tests | G1, G2, G7 | LOCAL TESTS PASS; LIVE GUEST BLOCKED |
| RC3 | Git and GitHub CLI workflows preserve no-checkout/filter-disabled materialization, scan identity, and safe cancellation | wrapper and safe-checkout sources/tests | G1, G2, G7 | LOCAL TESTS PASS; LIVE GUEST BLOCKED |
| RC4 | Shared interactive/headless review behavior is consistent and fail-closed | review/report modules and tests | G1, G2 | COMPLETE FOR LOCAL COVERAGE |
| RC5 | Scanner/cache/signature behavior and known detection limits are verified | scanner modules and related tests | G1, G2, G5 | CORE SIGNATURE/FALSE-CLEAN FIX VERIFIED LOCALLY; PERFORMANCE TARGET MISSED AND OTHER BENCHMARKS POSTPONED |
| RC6 | Doctor reports allowlist integrity and accurately surfaces required integrations | diagnostics, CLI and tests | G1, G2 | COMPLETE FOR LOCAL COVERAGE |
| RC7 | Installer/uninstaller and protected runtime are validated without touching the normal host | deployment sources/tests; disposable environment | G1, G2, G7 | SOURCE, WHEEL, AND MOCKED ROLLBACK VERIFIED; FRESH KALI PROTECTED DEPLOYMENT AND LIFECYCLE UNVERIFIED, OUTSIDE LIMITED CORE CLI CLAIM |
| RC8 | Clean disposable supported-host integration completes install, APT, Git, doctor and uninstall scenarios | isolated Kali guest only | G7 (manual) | FULL PROTECTED-DEPLOYMENT WORK POSTPONED; NOT REQUIRED FOR LIMITED CORE CLI RELEASE. Historical Kali APT scenarios are recorded separately. |
| RC9 | 100 MB cold/warm, repository and bounded concurrency performance are measured and recorded | benchmark record and README | G5 (manual) | POSTPONED OPTIONAL PERFORMANCE WORK: cold 100 MiB took 35.640s and was incomplete; target missed; other timings unavailable |
| RC10 | Documentation and progress record match measured behavior | README, threat model, progress and checklist | G6 | UPDATED; G6 PASS |
| RC11 | Focused and full automated suites pass; every failure is triaged | test suite | G1, G2 | COMPLETE: 270 passed/1 skipped focused; 1,203 passed/11 skipped full |
| RC12 | Security audit covers requested source risks; proven findings are fixed or documented | source review and tool output | G6, G8 (manual) | MANUAL SOURCE REVIEW COMPLETE; EXPLOIT-VALIDATED STRIX BLOCKED AND NOT A LIMITED CORE GATE |
| RC13 | Investigate reported `host_config_unavailable` and intermittent `malware=size_limit`; establish whether either is an implementation defect using approved diagnostics and bounded reproduction | Git hook coverage and malware staging/scanner paths | leaf-rc-blockers G1-G2 | PARTIAL; direct supported-host assessment and malware scan do not reproduce; wrapper-mediated command invocation reproduced `host_config_unavailable` and `scanner_limit`; exact execution-context cause remains unresolved |
| RC14 | Run the requested trusted-PATH non-live regression suite and verify the working diff | test suite and existing worktree | leaf-rc-blockers G3-G4 | COMPLETE; suite passed configured expectation, diff check passed |
| RC15 | Determine availability of isolated guest and review protected installation procedure without installing on the host | deployment scripts/docs and VM availability | leaf-rc-blockers G5-G6 (manual) | SOURCE REVIEW COMPLETE; no guest image or `/dev/kvm`; live lifecycle remains unverified |
| RC16 | Compare the installed command shim's interpreter and scan-time environment with direct execution; reproduce the discrepancy with harmless commands | installed user shim, editable environment mapping, wrapper launch path | leaf-rc-blockers G2 (manual) | PARTIAL; current wrapper probes pass and same shim interpreter reports complete directly; prior transient blocker not reproduced |
| RC17 | Reproduce wrapper hook/scanner reason codes through `ScannerOrchestrator`, trace every malware size/scanner limit producer, fix only demonstrated causes, and add focused tests | wrapper orchestrator, Git hook coverage, malware scan staging and reporting | leaf-wrapper-failures G1-G4 | INVESTIGATION COMPLETE; no defect demonstrated; historical `host_config_unavailable`, `scanner_limit`, and `size_limit` events remain unattributed |
| RC18 | Re-verify focused security/wrapper tests, fresh-wheel installation, deployment/rollback, combined integration, non-live suite, and static checks without changing the host | `.unlazy/final-release/GATES.md` G1-G6, G9-G10 | COMPLETE; all runnable gates passed with current automatic evidence; G5 used a 600-second timeout after the initial 120-second timeout |
| RC19 | Establish whether Debian-only guest lifecycle evidence is a release requirement and avoid unsupported deployment claims | `.unlazy/final-release/GATES.md` G7-G8 | G8 COMPLETE; G7 is NOT APPLICABLE to Kali-only release and remains unchecked/not passed. Historical Debian installation was not modified. Kali protected lifecycle remains unverified and outside the limited core CLI claim. Strix validation remains unavailable. |
| RC20 | Enforce the documented stale-signature cutoff for repository malware scans, reproduce the clean-result gap against the live ClamAV database, and verify stale, unknown, and boundary-age behavior | `scanner/repository_malware_scanner.py`, malware and safe-run regression tests, `.unlazy/final-release/GATES.md` G12-G13 | FIX VERIFIED; focused regression and full non-live suite pass; fresh-wheel and deployment/rollback gates pass. Deployment tests are mocked and do not establish a fresh Kali installation. |
| RC22 | Reconcile release documentation and gate evidence to the approved limited core scope without changing product behavior | README, progress/completion docs, root and final-release gates, this plan and status log | root G3, final-release G14 | VERIFIED; exact root G3 rerun passed 61 tests; docs reconciled; G7 remains unmet for full deployment; final G10/G11 later passed under Unlazy |
| RC23 | Run current non-live/focused tests and safe read-only CLI smoke checks, then reconcile exact evidence without touching the Debian deployment | tests, README, progress/completion docs, final-release gate and status log | final-release G5, G10-G11, G14 | VERIFIED; non-live (1,364/3/9, 131.94s), focused (736, 58.30s), runner (61, 0.37s) passed; host/doctor smoke passed; repo scan incomplete due skipped symlinks; no valid `.deb` input available; G7 later dispositioned N/A to Kali-only scope, not passed |
| RC24 | Re-scope release support to Kali only; reconcile Debian-specific gates; verify Kali host, scanners, safe-run, wrapper and experimental APT evidence; investigate wrapper blockers | README, AGENTS.md, THREAT_MODEL.md, project status/checklist, final gates and Kali test evidence | final-release G8, G14 | DOCUMENTATION RECONCILED; actual Kali-focused suite 672 passed; sandbox-only run had 53 failures because sandbox reports `/etc` uid 65534 and trusted root-owned configuration check correctly failed; actual host has root-owned `/etc`. CLI host/doctor pass; repo scan correctly incomplete for skipped symlinks; no pre-existing valid `.deb` was available; synthetic package and additional CLI evidence completed in RC25. Historical wrapper causes remain unattributed. |
| RC25 | Complete Kali CLI fixture checks and reconcile the limited-core sign-off decision | README, project progress/checklist, final-release G14 | COMPLETE; actual-host host/doctor text+JSON exited 0; temporary benign `.deb` ClamAV coverage complete/no-detection, exit 1 due explicit Kali vulnerability `unsupported`; minimal repository scan exit 0 complete; exact `RUN` safe-run completed `/usr/bin/true`; full worktree scan exit 1 incomplete for skipped entries. No APT operation was run. |

## Shared decisions and constraints

- Existing working-tree edits are user work and must be preserved.
- Exact SHA-256 matches may suppress heuristic findings only after complete,
  unchanged, clean malware coverage. ClamAV detections, vulnerability results,
  scanner errors and incomplete coverage remain visible and blocking.
- The APT hook runs as _apt for scanning. It must not use sudo or write the
  protected allowlist; it may print a separate administrator command after
  the user explicitly chooses Remember and approves the operation.
- The review menu retains two primary options. Remember is a nested decision.
- No install/uninstall test may run on the normal host. No commit or push.
- Live guest verification requires a clean disposable supported guest and a
  pre-test snapshot. No existing unrelated Docker service may be repurposed.
- A clean scan is not a guarantee of safety.

## Execution order

1. Complete RC0 and record the current source/test baseline.
2. Complete RC1 and RC6 with focused regressions.
3. Re-audit RC2-RC5 and RC7; fix only verified defects.
4. Run the full offline suite, investigate each failure, then rerun it.
5. Perform safe local benchmarks and record actual measurements.
6. Complete docs, static review, final diff review, and current Git status.
7. Leave RC8 and exploit-validated RC12 blocked if their external prerequisites
   remain unavailable; do not claim release readiness.
