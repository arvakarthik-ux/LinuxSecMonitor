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
| RC5 | Scanner/cache/signature behavior and known detection limits are verified | scanner modules and related tests | G1, G2, G5 | PARTIAL; PERFORMANCE TARGET MISSED AND CACHE/REPO BENCHMARKS UNVERIFIED |
| RC6 | Doctor reports allowlist integrity and accurately surfaces required integrations | diagnostics, CLI and tests | G1, G2 | COMPLETE FOR LOCAL COVERAGE |
| RC7 | Installer/uninstaller and protected runtime are validated without touching the normal host | deployment sources/tests; disposable environment | G1, G2, G7 | SOURCE/UNIT VERIFIED; PROTECTED HOST RUN BLOCKED |
| RC8 | Clean disposable supported-host integration completes install, APT, Git, doctor and uninstall scenarios | isolated VM only | G7 (manual) | BLOCKED: no guest disk image or /dev/kvm |
| RC9 | 100 MB cold/warm, repository and bounded concurrency performance are measured and recorded | benchmark record and README | G5 (manual) | PARTIAL: cold 100 MiB took 35.640s and was incomplete; target missed; other timings unavailable |
| RC10 | Documentation and progress record match measured behavior | README, threat model, progress and checklist | G6 | UPDATED; G6 PASS |
| RC11 | Focused and full automated suites pass; every failure is triaged | test suite | G1, G2 | COMPLETE: 270 passed/1 skipped focused; 1,203 passed/11 skipped full |
| RC12 | Security audit covers requested source risks; proven findings are fixed or documented | source review and tool output | G6, G8 (manual) | MANUAL SOURCE REVIEW COMPLETE; EXPLOIT-VALIDATED STRIX BLOCKED |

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
