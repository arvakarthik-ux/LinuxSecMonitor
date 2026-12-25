# LinuxSecMonitor Threat Model

## Purpose

LinuxSecMonitor is developed and officially supported only on Kali Linux. It reviews local `.deb` packages and repository contents before selected installation or command-execution decisions. Debian and Ubuntu provider code is compatibility code, not a support commitment. The tool combines scanner evidence, explicit user approval, and fail-closed handling of incomplete results. It is not a sandbox or a guarantee that software is safe.

## In scope

- Malicious or tampered `.deb` contents, including payload files and package metadata.
- Cloned repositories containing malware, backdoors, suspicious scripts, secrets, or risky dependency declarations.
- Supply-chain compromise in packages or repositories that reaches the scanned artifacts.
- Suspicious package maintainer scripts, which are statically inspected and never executed by the scanner.
- Malformed inputs, archive path traversal, resource exhaustion, concurrent replacement, scanner failure, and approval misuse.

## Out of scope

- Kernel exploits, runtime zero-days, firmware/hardware attacks, or a compromised operating system.
- Code that downloads additional payloads after installation or when users later run commands such as `npm install` or `pip install`.
- Execution of package `postinst` or other maintainer scripts after the user approves APT; review does not sandbox their execution.
- A compromised `install.sh` obtained and run without independently verifying its source (TOFU).
- Complete detection of all malware, vulnerabilities, or malicious behavior.
- Preventing a privileged administrator from changing or disabling LinuxSecMonitor.

## Assumptions

- Kali users trust their configured APT repositories and the operating system's APT keyring and signature-verification chain.
- Transport is protected by HTTPS where remote sources use HTTPS; HTTPS alone does not establish publisher identity without trusted signatures or keys.
- ClamAV signatures are fetched through the configured trusted update service over HTTPS; the project timer schedules updates weekly but does not prove successful delivery or signature authenticity beyond that service's trust chain.
- ClamAV engine and signature databases are installed and updated through a trusted distribution or ClamAV update path. The requested deployment may schedule weekly updates; that schedule does not prove every update succeeds.
- Scanner results are only as complete as the files, signatures, rules, and supported formats actually examined.
- Privileged deployment files and runtime paths are root-owned and not writable by ordinary users.
- Approval is valid only for the exact reviewed transaction or content snapshot and expires or is invalidated when that identity changes.

## Security properties

- Scanner failures, malformed configuration, unavailable terminals, incomplete coverage, identity mismatch, and timeouts block approval.
- The scanner does not execute repository scripts or package maintainer scripts.
- Git clone requests no checkout, then uses a filter-disabled checkout; repositories declaring external Git filters are blocked because their complete materialized content cannot be established safely.
- Git transport, user-requested credential helpers, and remote-helper programs remain part of the user's explicit clone operation and are not sandboxed by this project.
- ClamAV `no_detection` and vulnerability `no_known_match` are not safety claims.
- Heuristic findings are review leads, not confirmed malware.
- Confirmed malware remains blocking. A hash allowlist may record a reviewed exception only under an explicit, auditable policy and must not relabel a confirmed detection as safe or silently authorize its installation.
- The interactive allowlist match uses the SHA-256 hash of the exact scanned APT archive or Git repository snapshot. It suppresses only static heuristic findings after complete coverage and a clean malware result. Confirmed malware, vulnerability evidence, scanner errors, incomplete coverage, and changed content are never suppressed.
- The root-owned allowlist is read-only to scanner users; its JSON is readable so the dropped `_apt` process and user Git wrapper can check entries. A separate root CLI update validates protected paths and records a write-ahead audit event. The review flow only prints the explicit `sudo linuxsecmonitor allowlist add` command after the user chooses Remember and completes the normal operation approval; the scanner does not invoke sudo or write protected state.
- Corrupt, oversized, writable, symlinked, or non-root-owned allowlist storage is treated as unavailable. In that case no heuristic finding is suppressed, and diagnostics report the problem.

## Operational limitations

- **A clean scan does not guarantee that a file or package is safe.** Detection
  depends on scanner signatures, supported formats, heuristics, file coverage,
  and the quality of available rules. False negatives and false positives are
  possible; reports describe observed coverage and known limitations.
- Git wrappers are user-mediated and can be bypassed by direct executable paths or other tools unless those paths are separately integrated.
- APT hook coverage depends on correct registration, ordering, protocol behavior, and actual invocation by the target APT version.
- The APT hook scans as `_apt`, which cannot safely remove root-owned package
  archives from APT's cache. On a blocked transaction it prints exact
  `sudo rm -f -- ...` commands for the identity-verified archives; deletion is
  a separate administrator action and the hook never invokes sudo.
- ClamAV considers its database stale after seven days for scan coverage.
  Stale signatures produce an incomplete result and block approval; the weekly
  update timer does not prove that an update succeeded.
- Kali Linux is the only supported target for opt-in package integrations.
  Vulnerability matching is unavailable on Kali and must not apply Debian or
  Ubuntu advisory results to Kali packages. Debian and Ubuntu deployment
  behavior is not release-validated.
- A scan cannot prevent later execution or network activity after installation or approval.
- Safe deletion is permitted only for operation-owned files whose identity and containment can still be proven; uncertainty means deletion is refused.
