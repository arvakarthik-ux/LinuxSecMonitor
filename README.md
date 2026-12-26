# LinuxSecMonitor

## Limited core release

The supported release is the limited Kali-only core CLI: read-only host
assessment and package inventory, local `.deb` inspection, repository
inventory and malware/static review, and explicit `--safe-run`. Kali
vulnerability assessment is unsupported. Debian and Ubuntu provider paths are
compatibility code only; Debian/Ubuntu deployment is not supported. Unavailable
scanners, stale signatures, and incomplete coverage are not clean results.

Fresh Kali protected system installation and lifecycle are not validated for
this release and are outside the core CLI claim. The APT pre-install hook is
experimental. Git/GitHub wrappers are optional experimental, user-mediated
integrations and can be bypassed. G7 remains unchecked and NOT PASSED. Detailed
integration procedures and limitations are in
[Experimental integrations](docs/experimental-integrations.md); dated validation
records are in [Validation history](docs/validation-history.md).


## Key features

- Collects operating system, distribution and version when available, kernel version, CPU architecture, Python version, and hostname.
- Kali package inventory with `dpkg-query`, local `.deb` inspection, and ClamAV coverage reporting. The APT hook is experimental. Its six automated scenarios and one manual multi-package transaction have historical isolated Kali guest evidence from 2026-11-09; this is not Debian installation or lifecycle evidence.
- Inventories Kali packages with `dpkg-query`. Debian and Ubuntu parsing/provider paths remain compatibility code and are not release-supported.
- Keeps conservative Debian/Ubuntu OSV provider code for compatibility tests; Kali vulnerability matching is explicitly unsupported and does not consume those records.
- Adds available OSV summaries, details, references, and Debian urgency as advisory context. Urgency is kept separate from severity.
- Writes human-readable text or structured JSON reports.
- Provides optional progress and timing diagnostics on standard error.
- Provides read-only `--doctor` checks for supported-host status, tool availability, and effective APT hook counts without displaying hook contents.
- Caches validated full Debian OSV advisory records on disk for 24 hours by default.
- Inventories local repository files and can separately scan a bounded snapshot with ClamAV; repository code is never executed.
- Runs bounded static heuristics over repository files to produce review leads for selected secrets, dependency sources, lifecycle scripts, and risky command patterns. These heuristics are not a malware verdict or a complete code audit.
- Offers `--safe-run` to review a repository and require exact interactive approval before one explicit command; this is a user-mediated wrapper, not automatic execution interception or a sandbox. The installed Git and GitHub CLI wrappers are optional integrations and can be bypassed.
- Inspects a local `.deb` without installing it. Separate manual pre-install and experimental APT-hook workflows are documented in [Experimental integrations](docs/experimental-integrations.md).

## How a scan works

```text
main.py
  |-- collect_system_info()          scanner/system_info.py
  |-- scan_installed_packages()      scanner/package_scanner.py
  |-- assess_packages()              scanner/vulnerability_assessment.py
  |   |-- Select the distribution-specific assessment path
  |   |-- Query OSV and retrieve full advisory records when needed
  |   |-- Match supported release/package/version evidence
  |   `-- Build assessment and advisory-context results
  `-- Render text or JSON
```

The opt-in `--scan-repo` mode runs repository inventory, ClamAV malware
assessment, and a separate bounded static review. ClamAV scans eligible files
copied into private temporary storage; static checks read files using
no-follow POSIX directory descriptors. Neither stage runs scripts, hooks,
builds, package managers, Git commands, or other repository content. The
static stage reports heuristic review leads; it does not establish that a
repository is malicious or safe. These are separate passes over the supplied
path, not one atomic snapshot; do not allow an untrusted concurrent writer to
change the repository during a scan.

The assessment runs only after package inventory succeeds. Eligible Debian assessments query OSV on each run; package-to-advisory query results are not cached. Full advisory records are read from the persistent cache when valid and unexpired; otherwise, they are retrieved from OSV. Package inventory and assessment are read-only.

OSV query responses are limited to 16 MiB per batch and full advisory responses
to 8 MiB each. JSON nesting deeper than 128 levels is rejected. Oversized or
excessively nested responses produce an assessment error; they are not treated
as an empty advisory result.

## Requirements and installation

Python 3.11 or newer is required. Python 3.10 reached end of life on 2026-10-01 and no longer receives security fixes ([final Python 3.10 security release](https://www.python.org/downloads/release/python-31022/)). Kali installations must provide Python 3.11+ and `dpkg-query`; Debian and Ubuntu are not supported release targets. On Windows, system information and mocked tests can run, but package inventory reports that the operating system is unsupported.

The canonical core CLI installation uses a Python virtual environment and
does not change system APT configuration:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/linuxsecmonitor --help
```

The installed command exposes the core CLI. This virtual-environment
installation does not enable a system APT hook or service. Protected system
installation and optional integrations are documented separately in
[Experimental integrations](docs/experimental-integrations.md). Use
`python -m pip install '.[test]'` in the virtual environment to add pytest.

Repository malware assessment additionally requires the `clamscan` executable
and an available ClamAV signature database. Safe repository scanning requires
POSIX no-follow directory-descriptor support; Windows can run the mocked tests,
but repository malware assessment and static repository review report
`unavailable` there. The development virtual-environment install does not
install ClamAV; provide `clamscan` and usable signatures separately for
repository malware assessment. Historical APT guest evidence and its limits
are in [Validation history](docs/validation-history.md).

WSL is not a separate package-inventory target. Kali under WSL is not currently release-validated; use a Kali Linux host for supported operation.

### Kali Linux

For direct-checkout development and tests, without installing the package
distribution, from the project directory:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

The dependency file lists `pytest` for development and testing. The scanner itself uses Python's standard library.

### Windows PowerShell

For development and mocked tests from a checkout:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m pip install -r requirements.txt
```

Windows is useful for development and running the mocked tests; it is not a supported package-inventory target.

## Run the scanner

Run these commands from the project directory:

```bash
# Human-readable report
python main.py

# JSON to standard output
python main.py --json

# JSON written to a file
python main.py --json --output scan.json

# Progress and timing details to standard error, JSON report to a file
python main.py --diagnostics --json --output scan.json
```

The same CLI forms work in PowerShell when `python` resolves to the intended interpreter, or with the Windows launcher, for example `py main.py --json`. The implemented report options include `--json`, `-o`/`--output`, and `--diagnostics`. `--output` requires `--json`. Diagnostics go to standard error so JSON written to standard output remains parseable. A completed package scan returns exit code `0`; a package-inventory failure returns `1`; a JSON output-file write failure returns `2`.

For an opt-in repository inventory and ClamAV scan:

```bash
python main.py --scan-repo /path/to/repository
python main.py --scan-repo /path/to/repository --json
python main.py --scan-repo /path/to/repository --json --output repository-report.json
python main.py --scan-repo /path/to/repository --include-generated
```

Repository JSON keeps the inventory fields at the top level and adds separate
`malware_assessment` and `repository_security_assessment` objects. Text output
labels the inventory, ClamAV assessment, and static review separately. The
static result includes heuristic findings, inspected file/byte counts, errors,
limitations, and coverage state. Its bounded checks include private-key and
token-like material (matched values are redacted), direct URL/VCS dependencies,
package lifecycle scripts, selected command patterns, and common build/CI
files. It is not a full secret scanner, malware detector, dependency
vulnerability scanner, or code audit. It examines regular files below the
supplied directory, including ignored and untracked files, and does not follow
links. It skips Git object/index data but reviews the repository's default
`.git/hooks` directory for active standard hook names. Executable hooks are
reported as review leads; their contents are never run. `.git/config` is read
with a size limit to identify a local custom `core.hooksPath` or include
directives. The scanner does not resolve included configuration or
system/global Git configuration, so alternate hook locations may remain
uninspected and are reported as a coverage limitation.

Static heuristics exclude Python bytecode (`.pyc` and `.pyo`) and common Python
cache directories (`__pycache__`, `.pytest_cache`, `.mypy_cache`, and
`.ruff_cache`) by default. The result reports `generated_paths_excluded` and
the text report displays that count. Use `--include-generated` to include
those paths in static review. This option affects only static heuristics:
the separate ClamAV pass still stages regular generated files when they fit
its limits. It does not follow links or inspect files ClamAV cannot scan, and
any such gaps remain reflected in that assessment's limitations/status.
An excluded generated path makes the static assessment `incomplete`; the
option is available when you need static heuristics to inspect those paths.

Static findings include a one-based source line when the matched byte pattern
has an exact offset. Reports include paths and rule evidence but never include
matched secret values. A finding can still be a test fixture or other benign
match; inspect the location and surrounding source locally.

Exit code `0` requires complete inventory, complete ClamAV coverage with
`no_detection`, and completed static review with no heuristic findings. Any
detection, review lead, unavailable scanner, error, or incomplete coverage
returns `1`. A report-file write failure returns `2`. A static finding is a
reason to inspect its evidence, not proof of malicious behavior. `--scan-repo`
does not run host package inventory or OSV assessment. It is a manual review
command: it does not intercept or block `git clone`, `pip install`, `npm
install`, `make`, or arbitrary shell commands. Review the report before you
choose to execute code or install dependencies.

For read-only operation, choose an `--output` path outside the repository being
scanned; the CLI rejects an output path inside that tree.

Static-review statuses are `completed` (the bounded pass completed without a
heuristic finding), `requires_review` (one or more review leads were found),
`incomplete` (an exclusion, limit, unreadable/changing file, or parse problem left a gap),
`error` (the requested path could not be safely inspected), and `unavailable`
(the platform lacks the required safe POSIX walk support). A completed static
pass is not a safety certification.
Finding severity labels are heuristic triage priorities; they are not CVSS
scores or a probability that the repository is malicious.

The static pass reviews only directly present, executable files with standard
Git hook names under the root `.git/hooks`; standard sample hooks are ignored.
Nested repositories, linked worktree metadata, custom hook directories, Git
configuration includes, and global or system Git configuration can redirect
hook execution and are not followed or executed by the scanner. Such cases are
reported as incomplete coverage. Before using Git with an untrusted
repository, inspect effective hook configuration
and origins yourself. This read-only inspection does not execute repository
hooks:

```bash
git -C /path/to/repository config --includes --show-origin --show-scope --get-all core.hooksPath
```

Repository review remains advisory and does not intercept subsequent Git
operations.

#### Guarded manual repository workflow

Run the review before deciding whether to run code or install dependencies:

```bash
python main.py --scan-repo /path/to/cloned-repository --json --output ../repository-review.json
python -m json.tool ../repository-review.json
```

Read all three result sections and investigate findings, errors, and
limitations. The standalone `--scan-repo` mode does not execute the repository
and cannot prevent a later command from doing so. It does not wrap Git, pip,
npm, Cargo, Go, Make, or a shell; the user must choose whether to proceed after
reviewing the report.

#### Explicit command review wrapper

`--safe-run` scans a repository before launching one command that the user
supplies explicitly:

```bash
python main.py --safe-run /path/to/repository -- python -m pip install .
python main.py --safe-run /path/to/repository --json --output ../review.json -- make build
```

The wrapper runs repository inventory, ClamAV assessment, and static review.
It blocks if any stage is incomplete or unavailable, and blocks a ClamAV
detection. If coverage is complete and static heuristics report review leads,
the user can inspect them and type exactly `RUN` to continue. It also requires
that confirmation when no findings were reported. Without an interactive
terminal, the command is not started. JSON mode sends the human preview to
standard error and writes the final review and command outcome as JSON; command
arguments are deliberately omitted from the report. In JSON mode, child stdout
and stderr are routed to standard error so standard output remains valid JSON.
In text mode, child output uses the current terminal. The command's exit status
is returned (signals map to 128 plus the signal number); cancellation returns
3 and incomplete review or launch failure returns 1. Keep output reports
outside the repository being scanned.

This is an explicit user-mediated wrapper, not a sandbox or an enforcement
boundary. It runs the command with an argument vector and without a shell, but
the selected program can itself start shells or child processes. Direct Git,
shell, build, and package-manager commands still bypass the wrapper. A
concurrent writer can also change repository contents after review. Do not
describe `--safe-run` as automatic protection for normal APT or repository
operations.

### Inspect a downloaded `.deb` without installing it

Use `--scan-deb` for a report without the optional installation step:

```bash
python main.py --scan-deb ./downloaded-package.deb
python main.py --scan-deb ./downloaded-package.deb --json --output package-report.json
```

The report contains separate malware and vulnerability assessment results.
The vulnerability query uses the current host's distribution and release, and
the package's binary and source identity when available. If source identity is
missing or malformed, Debian matching requires review rather than substituting
the binary version. Kali is explicitly unsupported for automated OSV matching.
OSV network errors and incomplete or unsupported results remain visible and
produce a nonzero exit status. Exit status zero requires complete malware
coverage with no detection and a conclusive vulnerability result (`no_known_match`,
`fixed`, `not_affected`, or `mixed`); `no_known_match` is not a safety claim.
This operation does not install the archive or execute package scripts.

### Threat model and coverage limits

The APT hook is intended to provide a user-visible review point for supported
APT `Pre-Install-Pkgs` v3 archive transactions, with failure on incomplete
inspection and exact interactive approval before APT proceeds. The managed
`00linuxsecmonitor` filename puts it first among ordinary `apt.conf.d` drop-ins;
Debian documents that these files load in alphanumeric order and that
`Pre-Install-Pkgs` commands run in order before dpkg, aborting when one fails.
This ordering is necessary because `dpkg-preconfigure --apt` may execute
package `config` scripts. A `Pre-Install-Pkgs` hook supplied earlier through
the `APT_CONFIG` environment variable, an explicit `-c` file, or command-line
configuration can still run first or replace the list. Direct `dpkg`, other
package managers, APT invocations that bypass or override the hook, and
commands run before this hook are outside coverage. Removing or editing the
hook, replacing its executable or interpreter, or changing root-owned APT
configuration defeats it. A malicious privileged user can bypass or disable
the tool.

Repository scanning is opt-in and advisory. `--safe-run` gates only the one
command explicitly passed through that wrapper. It does not intercept cloned
repositories or act as a sandbox; direct shells, editors, build tools,
dependency managers, subprocesses launched elsewhere, and concurrent repository
changes are outside its enforcement. Vulnerability matching is limited to
compatibility-tested Debian/Ubuntu OSV data and package mappings; these are not
supported deployment targets. ClamAV detects known
signatures and selected limits; heuristic script checks are review leads.
Neither no-match nor no-detection proves a package or repository safe, and the
tool does not provide comprehensive malware detection or system protection.

### Example report shape

This is a format template, not a recorded scan result. Values in angle brackets are filled from the current host and data sources.

```text
LinuxSecMonitor
System information:
  Operating system: <detected operating system>
  Distribution: <distribution or Unavailable>
Package inventory:
  Total packages found: <count>
Vulnerability assessment:
  Status: <assessment status>
  Distribution: <detected distribution>
  Release: <detected release>
  Source: <assessment provider, when available>
  Total assessed package entries: <count>
```

The text report previews up to ten package entries and ten findings. JSON includes the full package inventory and assessment entries, plus an `advisory_context` map keyed by advisory ID. The map is empty when no usable OSV context is available.

## Assessment states and interpretation

Assessment status is shown for the overall assessment and for individual package entries. It describes the evidence available from the configured source; it is not a guarantee of system security.

| Status | Meaning |
| --- | --- |
| `vulnerable` | A matching source record marks the installed version as affected. |
| `no_known_match` | No matching record was found in the queried data. This is **not** evidence that the package is safe. |
| `requires_review` | Distribution, package metadata, or advisory/version evidence is missing, incomplete, or ambiguous. No safe conclusion was made. |
| `unsupported` | Automated vulnerability assessment is explicitly unsupported for the detected distribution, including Kali. |
| `fixed` | Matching source data provides fixed-version evidence for the assessed package. |
| `not_affected` | Matching range data places the version outside the affected interval; this is not a fixed-version claim. |
| `error` | The assessment could not complete, for example because required OSV data retrieval failed. |
| `mixed` | Overall result used when fixed evidence coexists with other package entries, such as `no_known_match` or `not_affected`. |

Successful empty inventory results are distinct from scan failures. A successful query with no matching advisory still produces `no_known_match`, not a statement that the package is secure.

Repository malware status is reported separately under `malware_assessment`:

| Status | Meaning |
| --- | --- |
| `detected` | ClamAV reported one or more signature findings. This is scanner evidence, not an assessment of exploitability. |
| `no_detection` | ClamAV completed the staged scan without a known detection. This does **not** prove the repository is safe. |
| `unavailable` | ClamAV or the safe filesystem capabilities/signature database were unavailable. |
| `incomplete` | Some files or nested content could not be scanned, or a configured limit was reached. |
| `error` | The scan could not be completed, for example because ClamAV timed out or failed unexpectedly. |

Inventory `status` and `coverage_complete` describe the inventory stage. The
separate `malware_assessment.status` and `malware_assessment.coverage_complete`
describe ClamAV scanning; success in one stage does not imply success in the
other.

## Distribution support and limitations

| Distribution | Package inventory | Vulnerability assessment |
| --- | --- | --- |
| Kali Linux | **Only officially supported OS**; package inventory uses `dpkg-query` | Explicitly unsupported. No Kali-specific advisory provider or validated package/version mapping exists; Debian or Ubuntu records are not treated as authoritative for Kali. |
| Debian | Not officially supported; compatibility behavior is not release-validated | Debian OSV compatibility code only; no support or deployment claim. |
| Ubuntu | Not officially supported; compatibility behavior is not release-validated | Ubuntu OSV compatibility code only; no support or deployment claim. |
| Other distributions | Unsupported | Requires review; no distribution-specific provider is configured. |
| Windows | Unsupported | System information and tests can run, but package inventory and Linux vulnerability assessment are not supported. |

Distribution detection reads `/etc/os-release` on Linux. The package scanner checks the primary distribution ID and invokes `dpkg-query` without a shell. The scanner does not detect Ubuntu Pro/ESM entitlement. Some advisories lack severity or complete version evidence, and Debian OSV coverage can be incomplete. Debian Security Tracker references are retained, but Tracker page notes are not fetched during normal scans. `no_known_match` only describes queried data and never proves safety.

Kali is the sole supported implementation target for system information, `dpkg-query`
inventory, Debian archive parsing, ClamAV scanning, diagnostics, and the
optional APT integration. These code paths have unit coverage. APT transaction
scenarios and APT hook lifecycle operations were verified in an isolated Docker
Kali guest on 2026-11-09 (see [Validation history](docs/validation-history.md#kali-guest-verification-update-2026-11-09-cleanup-completed-2026-11-13)).
This evidence does not validate the protected system installer, fresh protected
installation, upgrade, rollback, or uninstall. Fresh Kali protected installation
and lifecycle remain unverified. Vulnerability assessment on Kali deliberately
reports `unsupported`;
`--scan-deb` therefore does not return a conclusive vulnerability result, and
APT displays the unsupported limitation before any explicit approval. This is
not Kali vulnerability coverage and is not a `no_known_match` result.

## Persistent Debian OSV cache

The Debian provider caches validated full OSV advisory records, keyed by a SHA-256 digest of the advisory ID. Its default TTL is 24 hours. Package-to-advisory querybatch results are not cached, so eligible Debian scans query OSV each time. The cache reduces repeated full-record downloads, but it does not eliminate inventory collection, querybatch requests, or local matching.

Default locations:

- Linux: `$XDG_CACHE_HOME/linuxsecmonitor/osv`, or `~/.cache/linuxsecmonitor/osv` when `XDG_CACHE_HOME` is unset or not absolute.
- Windows: `%LOCALAPPDATA%\LinuxSecMonitor\osv` when `%LOCALAPPDATA%` is absolute; otherwise a per-user `AppData\Local\LinuxSecMonitor\osv` directory.

Code that constructs `OSVDebianProvider` can configure `cache_dir` and `cache_ttl_seconds`. Expired, malformed, unreadable, or invalid cache records are fetched again. Cache read/write failures are reported in diagnostics and do not replace network retrieval or turn missing data into a safe result.

Historical observed Debian scan timings are preserved in [Validation history](docs/validation-history.md#historical-debian-cache-timing); they are measured examples, not performance guarantees.

## Diagnostics

Add `--diagnostics` to report stage progress and elapsed time to standard error. Diagnostics include OSV batch and hydration progress, persistent cache hit/miss/expiry/write/failure counts, matching progress, and report-writing times. For `--scan-deb`, they also report metadata and extraction timings, ClamAV wall and child CPU time, the Python process's completed-child RSS high-water mark, exit status, timeout, and a bounded stderr excerpt on scanner failure. The RSS figure is a high-water mark, not a per-process memory trace. Diagnostic output is opt-in and does not change scan decisions. It avoids printing advisory descriptions.

```bash
python main.py --diagnostics --json --output scan.json
python main.py --diagnostics --scan-deb /path/to/package.deb --json
```

Kali's [relationship documentation](https://www.kali.org/docs/policy/kali-linux-relationship-with-debian/)
says most packages are imported as-is from Debian Testing, with some packages
forked or imported from other Debian suites. The installed `dpkg-query`
inventory provides source package/version but not authoritative repository
provenance. The official [Kali Package Tracker](https://pkg.kali.org/) tracks
package evolution rather than vulnerability status, and its
[rolling-versus-Debian comparison](https://pkg.kali.org/derivative/kali-roll/)
shows substantial per-package divergence. The [Debian Security Tracker](https://security-tracker.debian.org/tracker/)
records Debian suite status; it does not establish that a given installed
Kali package has the same source and patches. The current providers also
require a numeric Debian release for OSV ecosystem matching. Without a
validated per-package provenance and advisory mapping, Kali reports use
`unsupported` rather than `no_known_match`.

Use `--doctor` for a read-only prerequisite check:

```bash
python main.py --doctor
python main.py --doctor --json
```

It reports the detected distro, Python support, package/deb scanning
prerequisites, tool version lines, and counts of effective `DPkg::Pre-Install-Pkgs`
and `DPkg::Pre-Invoke` entries. It intentionally omits hook command contents
because APT settings can contain credentials. It makes no configuration
changes. Exit status 0 means the host is recognized and inventory, `.deb`
inspection, and ClamAV executables are available; status 1 means unsupported
host or missing prerequisite. A ClamAV version line does not prove that a real
scan succeeds or that signatures are current. Hook counts do not prove v3
protocol compatibility, safe hook order, or cancellation timing.

## Tests

For the limited Kali-only core CLI, the recorded complete non-live suite on
2026-12-25 exited 0: **1,364 passed, 3 skipped, and 9 deselected in 131.94
seconds**. It excluded live OSV and privileged real-APT tests. The exact
recorded command was:

```bash
PATH=/usr/sbin:/usr/bin:/sbin:/bin .venv/bin/python -B -m pytest -q \
  -p no:cacheprovider \
  -m "not live_osv and not live_debian_osv and not real_apt"
```

This automated result does not validate fresh Kali protected installation or
lifecycle. Historical Debian/Ubuntu compatibility tests do not establish
deployment support. G7 remains unchecked and NOT PASSED; Debian 12 lifecycle
validation is outside the limited Kali-only release scope. Fresh Kali protected
installation and lifecycle remain unverified. Dated host checks, focused test
counts, APT guest scenarios, procedures, and their limitations are in
[Validation history](docs/validation-history.md).

## Disposable guest validation

Historical guest procedures and results have moved to
[Validation history](docs/validation-history.md#disposable-guest-validation).
This heading remains as a link target for references from the experimental
integration documentation.

## Security and safety

### Threat model and boundaries

The scanner treats package archives and repository contents as untrusted data
and avoids executing them during inspection. It assumes the running OS, Python
interpreter, LinuxSecMonitor source, and trusted system tools have not already
been compromised. It is not a sandbox against a kernel flaw, a privileged local
attacker, a malicious/compromised ClamAV or `dpkg-deb`, or every parser/resource
exhaustion attack. The APT hook drops to `_apt` before package parsing/scanning,
but it must import and run its own Python code as root first; that installation
path and its parents must therefore be root-controlled. The managed `00`
drop-in precedes ordinary later `apt.conf.d` pre-install hooks, but an earlier
`APT_CONFIG` file or explicit APT configuration override can change that order
or bypass the hook. The system configuration must be reviewed before enabling
it. Repository scanning is an advisory manual workflow and does not intercept
future execution or dependency installation.

- Host collection, package inventory, OSV assessment, `--scan-deb`, and repository
  inventory/scanning are read-only. The separately documented, non-core
  `--preinstall-deb` workflow can install the specified local package after
  confirmation; it never installs automatically.
- Scanning does not require root privileges. The pre-install workflow requests
  administrator authorization only after a complete `no_detection` result and
  the exact `INSTALL` confirmation. It does not run a privileged background
  service.
- It does not automatically remediate findings.
- A `vulnerable` result is limited to the evidence matched from the configured advisory source. The scanner does not detect every vulnerability or configuration weakness.
- `no_known_match` means only that no matching record was found in the queried data; it does **not** mean safe.
- Network failures, unsupported distributions, and uncertain package/version evidence are represented as errors, unsupported states, or items requiring review rather than silently treated as safe.
- Repository malware assessment stages regular files using no-follow directory descriptors, skips `.git`, links, junctions and non-regular entries, and applies limits of 100,000 files, 20,000 directories, 50 MiB per file, 512 MiB total staged data, 30 seconds for staging, and 120 seconds for ClamAV scanning. Limit alerts and skipped content make coverage incomplete. Time checks are cooperative for filesystem operations; they are not a hard bound on a blocked filesystem call.
- Repository inventory reports a bounded list of skipped entry paths and reason codes (`symlink_or_junction`, `non_regular_entry`, `invalid_file_size`, `individual_file_size_limit`, `total_size_limit`, `file_count_limit`, or `inventory_error`) so expected exclusions can be distinguished from read failures. At most 100 path details are included; further omissions are counted. Because paths can reveal repository layout, treat reports as potentially sensitive. Older reports without these additive fields remain supported.
- Repository ClamAV and static-review sections separately report known skipped entries and bounded path/reason details, including encrypted or scan-limit alerts, symlinks/special files, generated paths excluded from static review, and observed read or size failures. Each section counts distinct affected paths; `skipped_entry_details_omitted` counts additional reason records beyond the 100-detail cap. Entries not reached after a traversal limit are not assigned invented paths or counts; the incomplete status and limitation remain authoritative. `.git` internals excluded by scope are not counted as scan skips. Text renderers omit these additive fields when reading older reports that lack them.
- Repository static review uses no-follow POSIX directory descriptors, skips Git object/index data, and does not follow links. It reviews direct standard executable hooks in `.git/hooks` and limited local Git configuration, while reporting external configuration and hook paths as coverage limitations. It excludes `.pyc`/`.pyo` files and common Python cache directories by default; `--include-generated` opts them into the static heuristic pass. The excluded-path count is reported. Its current limits are 50,000 files, 10,000 directories, 20,000 entries per directory, depth 128, 2 MiB per file, 64 MiB total read, and a cooperative 20-second deadline. These limits bound ordinary traversal and reading but are not an OS-enforced CPU/memory sandbox or a hard deadline for a blocked filesystem call.
- ClamAV scans only the temporary staged snapshot and may inspect supported nested archives. Unsupported or encrypted content, ClamAV errors, missing signatures, and timeouts do not produce a clean result. A `no_detection` result means only that this ClamAV run reported no known detection in the fully staged input; it does not guarantee that the repository is safe.
- Malware findings are separate from OSV vulnerability findings. A ClamAV signature match is evidence reported by the scanner, not a complete assessment of repository security or a claim about exploitability.

### Optional ClamAV EICAR check

The EICAR test string is a harmless antivirus test signature, not actual
malware. On a disposable Kali VM with `clamscan` and its signature database
already available, this creates a temporary test directory and scans it. It
does not download malware, install a package, or execute the test file:

```bash
eicar_dir="$(mktemp -d)"
trap 'rm -rf "$eicar_dir"' EXIT
printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > "$eicar_dir/eicar.txt"
python main.py --scan-repo "$eicar_dir"
```

ClamAV signature names can vary. The expected behavior is a `detected` malware
assessment with a path relative to that temporary repository. Do not interpret
an unavailable, error, or incomplete result as a clean scan.

## Project structure

```text
LinuxSecMonitor/
+-- main.py
|-- requirements.txt
|-- pytest.ini
|-- README.md
|-- scanner/
|   |-- __init__.py
|   |-- diagnostics.py
|   |-- execution_guard.py
|   |-- apt_hook.py
|   |-- apt_lifecycle.py
|   |-- system_info.py
|   |-- package_scanner.py
|   |-- repository_scanner.py
|   |-- repository_malware_scanner.py
|   |-- repository_security_scanner.py
|   `-- vulnerability_assessment.py
`-- tests/
    |-- test_system_info.py
    |-- test_diagnostics.py
    |-- test_execution_guard.py
    |-- test_apt_lifecycle.py
    |-- integration/test_apt_preinstall_guest.py
    |-- test_package_scanner.py
    |-- test_repository_scanner.py
    |-- test_repository_malware_scanner.py
    |-- test_repository_security_scanner.py
    |-- test_vulnerability_assessment.py
    |-- test_debian_assessment.py
    |-- test_main.py
    `-- integration/
        |-- test_ubuntu_osv_live.py
        `-- test_debian_osv_live.py
```

## Potential future improvements (planned, not implemented)

- Add more distribution-specific vulnerability sources after their data and matching quality are validated.
- Add security-configuration auditing and change monitoring.
- Add a web dashboard and background monitoring in a later project sprint.
- Improve historical reporting and alert workflows without automatic remediation.
