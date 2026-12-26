# Experimental and optional integrations

This document describes integrations outside the supported limited Kali-only
core CLI. Fresh Kali protected installation and lifecycle are unverified for
this release. APT integration is experimental; Git/GitHub wrappers are
optional, user-mediated integrations. Debian/Ubuntu deployment is not
supported. Mocked or source-level tests do not establish successful protected
installation or lifecycle validation. G7 remains unchecked and NOT PASSED.

The core CLI installation and supported workflows remain in the
[README](../README.md). Historical guest validation is preserved in the
[Validation history](validation-history.md#disposable-guest-validation).

## Protected system installation (not validated for this release)

The project includes a protected-system installer. Kali is the only supported
target; the installer has not been validated on Kali as a fresh deployment.
It builds and validates the wheel as the normal user, then requests
administrator authorization to install the protected runtime and integrations.
That deployment path is not validated for this limited core release. The
command is documented for review and future isolated validation:

```bash
./install.sh
```

The installer requires Python 3.11+, the system `venv`/`ensurepip` support,
access to PyPI for pinned build tools, Git, `apt-get`, `dpkg-deb`, ClamAV
(`clamscan` and `freshclam`), systemd, and `sudo`. It does not require system
pip or setuptools. It creates a disposable unprivileged build environment with
`pip==25.3` and `setuptools==80.9.0`, builds and validates the wheel there,
then discards the build environment before protected installation. It installs
the runtime under `/opt/linuxsecmonitor`, configures the APT hook and user Git
wrappers (including `gh repo clone`), and enables the weekly signature timer.
The source checkout remains separate. Source-level, wheel, and mocked
deployment/rollback tests pass, but fresh Kali protected installation,
upgrade/adoption, APT ordering, systemd state, and uninstall have not been
validated for this release. Use the virtual-environment install in the
[README](../README.md#requirements-and-installation) for the limited core CLI. This command is provided for future isolated Kali validation,
not as a verified deployment procedure.

Check the installation with:

```bash
/opt/linuxsecmonitor/current/venv/bin/linuxsecmonitor --doctor
/opt/linuxsecmonitor/current/venv/bin/linuxsecmonitor --apt-integration status
/opt/linuxsecmonitor/current/venv/bin/linuxsecmonitor --wrapper-integration status
```

`--doctor` also reports signature freshness, cache health, allowlist
integrity, the APT ownership receipt, effective hook order, and protocol version. A registered hook is
reported as conflicting if it is not first or does not request protocol v3.

Run `./uninstall.sh` and type exactly `UNINSTALL` to remove receipt-verified
LinuxSecMonitor integration files and releases. It checks the active runtime
and unit receipts before removal, and preserves reports, caches, policy,
allowlist, and APT archives. Re-run `./install.sh` after reviewing source
changes to deploy an updated protected runtime.

The shared review menu for Git and APT offers three independent choices:
**CONTINUE**, **STOP**, and **DELETE CLONED REPOSITORY**. **STOP** does not
delete anything. For a Git review, deletion is a separate action and proceeds
only after operation-scoped safety checks pass and the user gives the exact
`DELETE` confirmation. The APT review has no repository deletion operation;
choosing its delete menu item reports that nothing was deleted. **CONTINUE**
remains disabled for confirmed malware, incomplete coverage, scanner failures,
and stale review state. A clean scan means only that the configured scanner
found no known detection in the scanned content. **A clean scan does not
guarantee that a file or package is safe.** When malware
is reported, the interface shows the scanner name, affected path, Critical
severity, short behavior/harm explanation, and a recommendation. Behavior is
marked unknown when scanner evidence does not establish it.

For automation, `/etc/linuxsecmonitor/policy.json` is root-owned configuration.
Missing or invalid policy fails closed. A hash entry can pre-approve only the
same completely scanned, clean Git snapshot or every clean APT archive in a
transaction; it cannot override malware detection, scanner errors, or
incomplete coverage. Example:

```json
{"mode":"fail-closed","auto_allow_hashes":["sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"],"json_output":true}
```

The CLI for recording an administrator-reviewed exception is:

```bash
sudo linuxsecmonitor allowlist add sha256:<64-lowercase-hex-digits> --reason "reviewed internal build"
```

Allowlist records are audited under `/var/log/linuxsecmonitor/allowlist.log`.
The protected root-owned allowlist is readable by scanners and writable only
by root. An exact SHA-256 match can suppress static heuristic findings for a
completely scanned, clean APT archive or Git repository snapshot. It does not
suppress confirmed ClamAV malware, vulnerability findings, scanner errors, or
incomplete coverage. A corrupt or untrusted allowlist is reported and causes
findings to remain visible.

When heuristic findings are present, the shared menu offers a nested
`Remember this decision` confirmation after **CONTINUE** is selected. After
the normal exact `INSTALL` or `RUN` approval, LinuxSecMonitor prints a
`sudo linuxsecmonitor allowlist add ...` command. The scan process does not
elevate or write the allowlist; running that command separately asks for root
authorization and records an audit event.

Threat model summary: the scanners inspect downloaded `.deb` contents and
cloned repository files before the corresponding reviewed workflow continues.
They do not contain kernel exploits or runtime zero-days, detect post-install
downloaders such as `npm install` or `pip install`, prevent package maintainer
scripts that run after APT approval, establish trust in the first `install.sh`
download, or protect hardware and firmware. See [THREAT_MODEL.md](../THREAT_MODEL.md)
for assumptions and boundaries.

Signature version, date, and engine version appear in scan reports when
ClamAV provides them; dates over seven days old are warned about, matching
ClamAV's own scan rejection threshold. The weekly
systemd timer is `linuxsecmonitor-signatures.timer`; inspect it with:

```bash
systemctl status linuxsecmonitor-signatures.timer
```

APT package scans and Git repository reviews use the content-addressed cache
layer under `/var/cache/linuxsecmonitor`, keyed by SHA-256 and scanner/signature
identity, with a seven-day TTL. The root-owned sticky cache parent contains
private per-account directories; only complete validated results are reused.
Git cache hits still recheck the repository hash and effective hook
configuration before review. The APT archive result and Git repository report
formats remain separate. A local cache lookup test completes in under one
second. A synthetic 100 MiB `.deb` benchmark on Kali 7.2.15-1kali1 (KVM guest,
2 visible CPUs, Intel i5-12450HX host, Python 3.14.10, ClamAV 1.4.6) took
35.640 seconds for the cold scan. ClamAV rejected the scan because its
database was older than seven days, so the result was incomplete and no valid
warm result could be measured or cached. The cold target (<30 seconds) was
missed; warm-cache, repository, multiple-file, and concurrent scan timings
remain unverified. Do not interpret this measurement as a clean scan or as a
safety guarantee.

### Optional installed integrations (experimental)

After a protected installation, the optional wrappers and APT hook can be
used with the normal commands below. Fresh Kali protected-install lifecycle
is not validated for this release. APT hook behavior has historical isolated
Kali guest evidence; no Debian deployment claim is made.

```bash
git clone https://github.com/OWNER/REPOSITORY.git
gh repo clone OWNER/REPOSITORY
sudo apt install PACKAGE
```

The Git wrapper requests `--no-checkout`, then materializes the tree with
system/global filters, hooks, and fsmonitor disabled before scanning; GitHub
CLI clone forwards its Git clone flags through the same safe materialization
step. A repository that declares external Git filters is blocked as
incomplete because those filters may provide content that is not present in
the cloned objects. Git clone authentication, credential helpers, remote
helpers, and network transport still run as the user through the requested
Git/GitHub CLI behavior; LinuxSecMonitor does not sandbox that transport.
The Git review requires the exact `RUN` acknowledgment after **CONTINUE**. In
an interactive APT review, every transaction archive is scanned and the hook
requires exact `INSTALL` after **CONTINUE**, including when there are no
findings. If no controlling terminal is available, a valid root-owned
fail-closed policy can approve only when every archive's exact hash matches
and its scan is complete, unchanged, and has no malware detection. This
headless exception never overrides confirmed malware, scanner errors,
unavailable scanners, or incomplete coverage. Confirmed malware is a hard
block and never reaches an `INSTALL` prompt. **STOP** leaves a Git destination
unchanged; **DELETE CLONED REPOSITORY** is a separate action that requires
operation-scoped safety checks and exact `DELETE` confirmation. The APT hook
does not delete package archives itself. On some blocked paths it may print
exact removal commands for the user; those commands are recommendations and
are not executed automatically by the hook.

To enable weekly signature updates immediately (the installer already enables
the timer):

```bash
sudo systemctl enable --now linuxsecmonitor-signatures.timer
```

The cache uses a fixed seven-day TTL and does not expose a parallel scan-job
setting. There are no cache-TTL or parallelism tuning commands.

LinuxSecMonitor collects Kali host details and installed package inventory. Kali host assessment is read-only; Kali-specific vulnerability matching is not implemented. Separate opt-in modes scan a downloaded `.deb` without installing it, inventory and statically review a repository, or request an explicitly confirmed local-package installation after scanning. The APT hook remains experimental, and the CLI does not claim complete vulnerability coverage or package safety.

## Developer-only wrapper diagnostics

### Developer-only wrapper diagnostic tests

For the fixed wrapper diagnostic subset, install the test extra in this
checkout's `.venv`, change to the checkout root, then run exactly:

```bash
.venv/bin/python -m src.wrapper.diagnostic_test_runner
```

This developer-only entry point accepts no arguments and invokes only fixed
test nodes from `tests/test_wrapper_scanner_integration.py` and
`tests/test_wrapper_core.py`. It verifies that both Python and pytest come
from this checkout's `.venv`. Scanner entry points, `ScannerOrchestrator`,
and subprocess creation are mocked to reject calls before collection. It is
not a general Python or pytest passthrough and does not alter the normal
guard. These focused diagnostics do not diagnose or clear a prior
“repository inspection is incomplete” block; that requires stage-specific
evidence from a saved scan report.

### One stage-aware wrapper review

From this checkout root, run this exact command to make the active command
wrapper delegate one repository review to this checkout's validated virtual
environment:

```bash
python3 -m src.wrapper.diagnostic_repository_review
```

The command accepts no arguments and always reviews this checkout. It emits a
JSON report containing inventory, malware, and security stage statuses, bounded
reason codes, coverage, and limitations. The wrapper delegates directly to the
validated checkout interpreter with a fixed trusted environment; it does not
run a separate outer scan or re-enter the wrapper.

When repository coverage is incomplete, the JSON report includes a bounded
`malware_diagnostic` object with the malware status and reason code, scanner
errors and limitations, mapped skip details, the scanner's omitted-detail
count, and the ClamAV exit status when available. Message lists and mapped skip
details are capped, with separate omitted/truncated counts. The report never
includes raw ClamAV output or repository file contents. This evidence explains
the incomplete stage; it does not change the wrapper's fail-closed decision.

Use `linuxsecmonitor --doctor` inside the environment to check read-only
platform and tool prerequisites. To stop using the command in the current
shell, deactivate the virtual environment. To uninstall only LinuxSecMonitor
from that environment, run:

```bash
.venv/bin/python -m pip uninstall linuxsecmonitor
```

This removes the Python distribution and its console entry point; it leaves
the virtual environment and other packages intact. To restore the command,
run `.venv/bin/python -m pip install .` again. Since this installation does not
enable a system hook or service, uninstalling it requires no APT configuration
recovery.


## Manual local package installation workflow

### Scan and optionally install a local Debian package

The separate `--preinstall-deb` mode scans a local `.deb` and displays the scan
report before asking for explicit approval:

```bash
python main.py --preinstall-deb /path/to/downloaded-package.deb
python main.py --preinstall-deb /path/to/downloaded-package.deb --json
python main.py --preinstall-deb /path/to/downloaded-package.deb --json --output preinstall-report.json
```

This mode requires Linux, `dpkg-deb`, `clamscan`, and a usable ClamAV signature
database for a completed scan. A ClamAV warning that its virus database is
older than seven days makes coverage incomplete; LinuxSecMonitor does not
update signatures. It also reads the package's `Source` metadata and queries
the configured OSV provider for the current host distribution where a provider
is supported. Kali vulnerability assessment is explicitly unsupported;
Debian and Ubuntu use their respective release-specific matching logic. An
OSV error or unsupported result is included in the report and does not mean
that no vulnerability exists. Installation additionally requires `apt-get`
and the privileges needed by APT. Run LinuxSecMonitor as a normal user so the
package inspection remains unprivileged. After a complete scan and exact user
approval, it requests administrator authorization for installation only. It
creates a private, size-limited snapshot and scans that snapshot; after
approval, it passes the same snapshot to APT using the equivalent of:

```text
apt-get install --no-remove -- /absolute/path/to/scanned-package.deb
```

APT receives that local file as the requested package and can obtain required
dependencies from the system's configured sources. `--no-remove` asks APT to
abort if its proposed transaction would remove packages; APT's own transaction
confirmation remains enabled. Review APT's plan carefully. Installation can
upgrade or add dependencies, access configured repositories, and execute
package maintainer scripts after the user approves. Scanning does not execute
package scripts.

As a separate check, the scanner reads the standard `preinst`, `postinst`,
`prerm`, `postrm`, and `config` maintainer scripts as bounded text. It reports
heuristic review leads for selected download-to-shell, destructive-device, and
startup-persistence write patterns. These leads are not ClamAV detections and
do not prove malicious behavior; the matched command text is omitted from the
report to avoid exposing embedded values. Oversized, unreadable, or changing
scripts make scan coverage incomplete. This is a small rule set, not a full
shell analysis or script sandbox.

Only a complete `no_detection` assessment reaches the confirmation prompt. The
user must type exactly `INSTALL`; lowercase input, extra spaces, empty input,
EOF, or any other response cancels. For a normal-user run, `sudo` is used only
after that confirmation. The snapshot remains private: only APT's sandbox
group receives directory traverse and file read access, and the workflow does
not make it world-readable or world-writable. If those permissions cannot be
set safely, installation is not attempted. A
`detected` result blocks installation without offering a bypass. `incomplete`,
`error`, and `unavailable` results also block installation. A no-detection
result means only that ClamAV reported no known detection in the inspected
contents; it does not guarantee safety. The separate vulnerability assessment
is advisory in this manual workflow: its findings, `requires_review`,
`unsupported`, or `error` state are shown before the same explicit `INSTALL`
decision. The command does not claim that a package without a matching OSV
record is safe.


## APT hook approval and manual pre-install report behavior

With a controlling terminal, the APT v3 hook requires the user to select
**CONTINUE** and type exact `INSTALL` after a complete transaction review,
including when there are no detections or maintainer-script review leads. A
confirmed malware detection is a hard block: it is reported, **CONTINUE** is
disabled, and the hook never reaches an `INSTALL` prompt. If no controlling
terminal is available, a valid root-owned fail-closed policy may approve only
when every archive's exact hash matches and its scan is complete, unchanged,
and has no malware detection. That policy cannot override a malware detection,
scanner error, unavailable scanner, or incomplete scan. Heuristic maintainer-
script leads remain separate from ClamAV status and may be continued only by
the applicable explicit approval path. Without a terminal or matching valid
headless policy, the transaction is blocked.

This workflow scans only the explicitly supplied `.deb` snapshot. APT may
resolve and install additional dependencies from configured sources; those
dependency archives are not scanned by this command. The scope warning is
shown before the confirmation prompt. Once the user approves, APT's own hooks
and package configuration scripts may run; this is after the requested local
archive has been scanned, but dependencies and earlier APT hook behavior are
outside this scan's coverage. This is a controlled workflow for one specified
archive, not a gate for every package in an APT transaction.

With `--json`, the final JSON report is written to stdout or to `--output`.
The pre-install scan summary, confirmation prompt, and APT output go to stderr,
so they do not contaminate JSON stdout. The JSON contains a
`malware_assessment` object (including nested `vulnerability_assessment`) and
an `installation` object. The output path cannot alias
the `.deb` being scanned. The pre-install mode cannot be combined with
`--scan-deb` or `--scan-repo`.

Exit codes for this command:

- `0`: the user approved and APT returned success.
- `1`: scan blocked, installation cancelled/unavailable/failed, or APT returned
  a nonzero status.
- `2`: invalid CLI combination or JSON output could not be safely written.

## APT pre-install hook and lifecycle

### Experimental APT Pre-Install-Pkgs hook (manual, temporary-config testing)

LinuxSecMonitor also has an opt-in `--apt-preinstall-hook` mode for APT's
Pre-Install-Pkgs protocol version 3. The following Debian 12 / APT 2.6.1
procedure is historical compatibility documentation only and is not a
supported-platform or release validation procedure. APT 2.6.1 can be given a
temporary configuration file passed only to the test commands. The procedure
below clears and rebuilds only the `DPkg::Pre-Install-Pkgs` list so LinuxSecMonitor runs
before the currently configured hooks. It does not modify permanent APT
configuration:

Use only a disposable Debian 12 VM or snapshot. Run all commands below in the
same interactive Bash session. Build harmless packages with no maintainer
scripts, and install a trusted copy of the hook code in a unique, root-owned
temporary directory under `/opt`. The commands never reuse or remove a normal
`/opt/linuxsecmonitor` installation:

```bash
set -euo pipefail
tmp_dir="$(mktemp -d)"
trap 'rm -rf -- "$tmp_dir"' EXIT
mkdir -p "$tmp_dir/package/DEBIAN" "$tmp_dir/package/usr/share/doc/linuxsecmonitor-apt-hook-smoke"
cat > "$tmp_dir/package/DEBIAN/control" <<'EOF'
Package: linuxsecmonitor-apt-hook-smoke
Version: 0.0.1
Architecture: all
Description: Harmless LinuxSecMonitor APT hook integration fixture
EOF
printf '%s\n' 'Harmless APT hook test fixture.' > \
  "$tmp_dir/package/usr/share/doc/linuxsecmonitor-apt-hook-smoke/README"
dpkg-deb --build "$tmp_dir/package" "$tmp_dir/linuxsecmonitor-apt-hook-smoke_0.0.1_all.deb"

hook_root="$(sudo mktemp -d /opt/linuxsecmonitor-apt-hook.XXXXXX)"
sudo install -d -o root -g root -m 0755 "$hook_root/scanner"
sudo install -o root -g root -m 0644 main.py "$hook_root/main.py"
sudo install -o root -g root -m 0644 scanner/*.py "$hook_root/scanner/"
sudo install -o root -g root -m 0644 \
  "$tmp_dir/linuxsecmonitor-apt-hook-smoke_0.0.1_all.deb" \
  "$hook_root/linuxsecmonitor-apt-hook-smoke_0.0.1_all.deb"
sudo chmod 0755 "$hook_root"
hook_command="/usr/bin/python3 -B $hook_root/main.py --apt-preinstall-hook"
cat > "$tmp_dir/apt-hook-order.conf" <<EOF
#clear DPkg::Pre-Install-Pkgs;
DPkg::Pre-Install-Pkgs {
  "$hook_command";
  "/usr/bin/apt-listchanges --apt || test \$? -lt 10";
  "/usr/sbin/dpkg-preconfigure --apt || true";
};
DPkg::Tools::Options::/usr/bin/python3::Version "3";
EOF
sudo install -o root -g root -m 0644 \
  "$tmp_dir/apt-hook-order.conf" "$hook_root/apt-hook-order.conf"
sudo namei -l "$hook_root/main.py"
sudo find "$hook_root" -printf '%u:%g %m %p\n'
sudo stat -c '%U:%G %a %n' /usr/bin/python3 \
  "$hook_root/linuxsecmonitor-apt-hook-smoke_0.0.1_all.deb"
sudo apt-config dump | grep -i 'DPkg::Pre-Install-Pkgs' || true
if dpkg-query -W -f='${db:Status-Abbrev}\n' linuxsecmonitor-apt-hook-smoke 2>/dev/null | grep -q '^ii'; then
  echo 'Stop: the smoke-test package is already installed.' >&2
  exit 1
fi
if dpkg-query -s linuxsecmonitor-apt-hook-eicar 2>/dev/null | grep -q '^Status: install ok installed$'; then
  echo 'Stop: the EICAR test package is already installed.' >&2
  exit 1
fi
sudo apt-get -s -c "$hook_root/apt-hook-order.conf" --no-remove install \
  "$hook_root/linuxsecmonitor-apt-hook-smoke_0.0.1_all.deb"
```

`mktemp` creates a unique hook directory atomically; the package, scanner copy,
and temporary APT config are staged only inside that directory. This avoids
overwriting an existing hook installation or staged package. The config is
root-owned and supplied with `apt-get -c` for the test commands; no permanent
APT configuration file is edited.

The simulation is only a transaction-plan check; it does not prove that the
hook runs. Proceed only if the plan contains the single new smoke-test package
and no unrelated installs, removals, or upgrades. Do not use `-y`.

Check that the interpreter, every code file and each parent directory in the
hook path are trusted and not writable by unprivileged users. The supplied
Debian output showed exactly `apt-listchanges` followed by
`dpkg-preconfigure`; verify this remains true and check for any pre-invocation
hooks. The temporary config reorders only those two hooks after LinuxSecMonitor.
Stop if an additional or different pre-install hook is configured, or if any
pre-invocation hook exists and its behavior has not been reviewed:

```bash
existing_hooks="$(sudo apt-config dump | grep -F 'DPkg::Pre-Install-Pkgs::' || true)"
expected_existing="$(printf '%s\n' \
  'DPkg::Pre-Install-Pkgs:: "/usr/bin/apt-listchanges --apt || test $? -lt 10";' \
  'DPkg::Pre-Install-Pkgs:: "/usr/sbin/dpkg-preconfigure --apt || true";')"
if [[ "$existing_hooks" != "$expected_existing" ]]; then
  echo 'Stop: configured pre-install hooks differ from the reviewed Debian list.' >&2
  exit 1
fi
if sudo apt-config dump | grep -qiE '^(DPkg|APT)::Pre-Invoke(::| |$)'; then
  echo 'Stop: a pre-invocation hook is configured; review it before testing.' >&2
  exit 1
fi
effective_hooks="$(sudo apt-config -c "$hook_root/apt-hook-order.conf" dump | grep -F 'DPkg::Pre-Install-Pkgs::')"
printf '%s\n' "$effective_hooks"
expected_effective="$(printf '%s\n' \
  "DPkg::Pre-Install-Pkgs:: \"$hook_command\";" \
  'DPkg::Pre-Install-Pkgs:: "/usr/bin/apt-listchanges --apt || test $? -lt 10";' \
  'DPkg::Pre-Install-Pkgs:: "/usr/sbin/dpkg-preconfigure --apt || true";')"
[[ "$effective_hooks" == "$expected_effective" ]] || {
  echo 'Stop: effective temporary hook list is not in the required order.' >&2
  exit 1
}
read -r -p 'If the effective order is understood and verified, type ORDER-VERIFIED: ' hook_order
[[ "$hook_order" == ORDER-VERIFIED ]] || { echo 'Stop: hook order was not confirmed.' >&2; exit 1; }
```

APT reads the temporary `-c` file after its system config. `#clear` removes the
existing `DPkg::Pre-Install-Pkgs` list for that APT process, then the file
recreates the exact reviewed hooks with LinuxSecMonitor first, followed by
`apt-listchanges` and `dpkg-preconfigure`. APT runs these hooks in configured
list order before invoking dpkg. Thus, for these commands and the verified
configuration, `dpkg-preconfigure --apt` runs only after the LinuxSecMonitor
decision. If the scan blocks, later hooks are not run. The synthetic fixtures
contain no maintainer scripts. This is not a universal pre-execution barrier:
it does not cover other APT entry points, changed local configuration, other
hook types that execute package code, or concurrent privileged processes.

Debian documents the `#clear` directive, config-file loading, and hook order in
[`apt.conf(5)`](https://manpages.debian.org/bookworm/apt/apt.conf.5.en.html).

Run one APT command with the temporary config. Protocol version 3 is selected
for `/usr/bin/python3` by the tool option in that config:

```bash
sudo apt-get -c "$hook_root/apt-hook-order.conf" --no-remove \
  install "$hook_root/linuxsecmonitor-apt-hook-smoke_0.0.1_all.deb" 2>&1 | tee "$tmp_dir/clean-apt.log"
grep -F 'APT Pre-Install-Pkgs protocol version 3 accepted.' "$tmp_dir/clean-apt.log"
```

APT's normal transaction confirmation occurs before the pre-install hook. At
that prompt, proceed only after reviewing the simulation above. The hook's
`APT Pre-Install-Pkgs protocol version 3 accepted` line and per-archive report
show that it ran and parsed v3. Confirm the harmless package with
`dpkg-query -W linuxsecmonitor-apt-hook-smoke`.

For the detection/cancellation path, build an EICAR-only package (the EICAR
string is a harmless antivirus test signature, not real malware). Use a new
package name and do not add `preinst`, `postinst`, `prerm`, `postrm`, or `config`
files:

```bash
mkdir -p "$tmp_dir/eicar/DEBIAN" "$tmp_dir/eicar/usr/share/linuxsecmonitor-eicar"
cat > "$tmp_dir/eicar/DEBIAN/control" <<'EOF'
Package: linuxsecmonitor-apt-hook-eicar
Version: 0.0.1
Architecture: all
Description: Harmless antivirus test-signature fixture
EOF
printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > \
  "$tmp_dir/eicar/usr/share/linuxsecmonitor-eicar/eicar.txt"
dpkg-deb --build "$tmp_dir/eicar" "$tmp_dir/linuxsecmonitor-apt-hook-eicar_0.0.1_all.deb"
sudo install -o root -g root -m 0644 \
  "$tmp_dir/linuxsecmonitor-apt-hook-eicar_0.0.1_all.deb" \
  "$hook_root/linuxsecmonitor-apt-hook-eicar_0.0.1_all.deb"
dpkg-deb --control "$hook_root/linuxsecmonitor-apt-hook-eicar_0.0.1_all.deb" "$tmp_dir/eicar-control"
if find "$tmp_dir/eicar-control" -maxdepth 1 -type f ! -name control -print -quit | grep -q .; then
  echo 'Stop: unexpected control files are present; do not install this fixture.' >&2
  exit 1
fi
```

First require LinuxSecMonitor itself to return `detected` with at least one
detection for that archive. A nonzero exit by itself is not enough because
errors and incomplete scans also return nonzero:

```bash
set +e
python3 -B "$hook_root/main.py" --scan-deb \
  "$hook_root/linuxsecmonitor-apt-hook-eicar_0.0.1_all.deb" \
  --json --output "$tmp_dir/eicar-scan.json"
scan_exit=$?
set -e
python3 -m json.tool "$tmp_dir/eicar-scan.json"
python3 -c 'import json,sys; r=json.load(open(sys.argv[1])); assert r["status"] == "detected" and r["detections"], r' \
  "$tmp_dir/eicar-scan.json"
test "$scan_exit" -eq 1
```

If this check fails or ClamAV has no usable signatures, stop; do not run the
APT detection test. Simulate the EICAR fixture transaction and inspect it just
as for the clean fixture. Then run the APT command below. At APT's ordinary
transaction prompt, continue only after checking the plan. At LinuxSecMonitor's
detection prompt, enter `CANCEL` (not `INSTALL`). The hook must print that the
transaction was blocked and APT must exit nonzero. `Debug::pkgDPkgPM=1` asks APT
to show the actual command line whenever APT invokes dpkg; save the output and
inspect any matching line. If a match is ambiguous rather than clearly an
actual dpkg command line, treat the result as inconclusive and restore the
snapshot. Also confirm the EICAR package
is not installed. If APT lacks the detection prompt, the hook's blocked
message, or the expected debug evidence, stop and revert the VM snapshot.

```bash
sudo apt-get -s -c "$hook_root/apt-hook-order.conf" --no-remove install \
  "$hook_root/linuxsecmonitor-apt-hook-eicar_0.0.1_all.deb"
set +e
set -o pipefail
sudo apt-get -c "$hook_root/apt-hook-order.conf" --no-remove \
  -o Debug::pkgDPkgPM=1 \
  install "$hook_root/linuxsecmonitor-apt-hook-eicar_0.0.1_all.deb" \
  2>&1 | tee "$tmp_dir/eicar-apt.log"
apt_exit=$?
set -e
test "$apt_exit" -ne 0
grep -F 'APT Pre-Install-Pkgs protocol version 3 accepted.' "$tmp_dir/eicar-apt.log"
grep -F 'APT transaction blocked:' "$tmp_dir/eicar-apt.log"
if grep -E '(^|[[:space:]])(/usr/bin/)?dpkg[[:space:]]' "$tmp_dir/eicar-apt.log"; then
  echo 'Inconclusive: possible dpkg command line; inspect it and restore the VM snapshot if ambiguous.' >&2
  exit 1
fi
if dpkg-query -s linuxsecmonitor-apt-hook-eicar 2>/dev/null | grep -q '^Status: install ok installed$'; then
  echo 'Failure: the EICAR fixture is installed; revert the VM snapshot.' >&2
  exit 1
fi
```

For the last command, record its exit status in the interactive shell. It must
be nonzero after `CANCEL`. The hook marker and blocked message must both appear.
Verify that the package query is not `ii` and that the APT debug output contains
no dpkg command line. A matching but ambiguous line makes the result
inconclusive. If ClamAV does not detect the
EICAR fixture, the cancellation test is inconclusive and must not be replaced
with an assumption that it was blocked. Scanner error and incomplete-result
paths remain covered by mocked tests, not this real APT procedure.

#### Maintainer-script marker cancellation check

The EICAR case checks signature detection. This separate test checks whether
declining a maintainer-script review lead prevents that script from running.
Use only a disposable Kali VM/snapshot and temporary hook config for the
primary-target procedure. Debian results are secondary compatibility evidence.
If the synthetic postinst runs, it creates a marker and appends a harmless
`true` cron entry to a unique hidden filename. Run this only in the disposable
VM; if either file appears, restore the snapshot immediately.

    marker_package=linuxsecmonitor-apt-hook-marker
    marker_file="$tmp_dir/maintainer-script-ran"
    disabled_cron_file=/etc/cron.d/.linuxsecmonitor-apt-cancel-disabled
    test ! -e "$marker_file"
    test ! -e "$disabled_cron_file"
    if dpkg-query -s "$marker_package" >/dev/null 2>&1; then
      echo 'Stop: marker-test package name is already installed.' >&2
      exit 1
    fi
    mkdir -p "$tmp_dir/marker/DEBIAN" \
      "$tmp_dir/marker/usr/share/doc/$marker_package"
    cat > "$tmp_dir/marker/DEBIAN/control" <<'EOF'
    Package: linuxsecmonitor-apt-hook-marker
    Version: 0.0.1
    Architecture: all
    Description: Harmless maintainer-script cancellation fixture
    EOF
    cat > "$tmp_dir/marker/DEBIAN/postinst" <<EOF
    #!/bin/sh
    printf '%s\n' '*/10 * * * * root true' >> /etc/cron.d/.linuxsecmonitor-apt-cancel-disabled
    printf '%s\n' 'ran' > '$marker_file'
    EOF
    chmod 0755 "$tmp_dir/marker/DEBIAN/postinst"
    printf '%s\n' 'Harmless cancellation marker fixture.' > \
      "$tmp_dir/marker/usr/share/doc/$marker_package/README"
    dpkg-deb --build "$tmp_dir/marker" \
      "$tmp_dir/linuxsecmonitor-apt-hook-marker_0.0.1_all.deb"
    sudo install -o root -g root -m 0644 \
      "$tmp_dir/linuxsecmonitor-apt-hook-marker_0.0.1_all.deb" \
      "$hook_root/linuxsecmonitor-apt-hook-marker_0.0.1_all.deb"

Before invoking APT, require the scanner to report complete no-detection
coverage and the startup-persistence-write review lead. This verifies that the
hook should prompt without depending on ClamAV recognizing a signature:

    set +e
    python3 -B "$hook_root/main.py" --scan-deb \
      "$hook_root/linuxsecmonitor-apt-hook-marker_0.0.1_all.deb" \
      --json --output "$tmp_dir/marker-scan.json"
    marker_scan_exit=$?
    set -e
    python3 - "$tmp_dir/marker-scan.json" <<'PY'
    import json, sys
    report = json.load(open(sys.argv[1], encoding="utf-8"))
    assert report["status"] == "no_detection", report
    assert report["coverage_complete"] is True, report
    assert any(item["rule_id"] == "startup-persistence-write"
               for item in report["maintainer_script_findings"]), report
    PY
    test "$marker_scan_exit" -eq 0
    command -v strace >/dev/null || {
      echo 'Stop: strace is required; do not install it for this test.' >&2
      exit 1
    }

Simulate and inspect the plan. At APT's ordinary confirmation, answer yes only
after confirming it names this single local package. At LinuxSecMonitor's
prompt, enter CANCEL. The hook must accept v3, show the heuristic lead, and
block the transaction:

    sudo apt-get -s -c "$hook_root/apt-hook-order.conf" --no-download --no-remove install \
      "$hook_root/linuxsecmonitor-apt-hook-marker_0.0.1_all.deb"
    set +e
    set -o pipefail
    sudo strace -f -qq -e trace=execve -o "$tmp_dir/marker-execve.log" \
      /usr/bin/apt-get -c "$hook_root/apt-hook-order.conf" --no-download --no-remove \
      install "$hook_root/linuxsecmonitor-apt-hook-marker_0.0.1_all.deb" \
      2>&1 | tee "$tmp_dir/marker-apt.log"
    marker_apt_exit=$?
    set -e
    test "$marker_apt_exit" -ne 0
    grep -F 'APT Pre-Install-Pkgs protocol version 3 accepted.' "$tmp_dir/marker-apt.log"
    grep -F 'startup-persistence-write' "$tmp_dir/marker-apt.log"
    grep -F 'APT transaction blocked:' "$tmp_dir/marker-apt.log"
    test ! -e "$marker_file"
    test ! -e "$disabled_cron_file"
    marker_package_state="$(dpkg-query -W -f='${db:Status-Abbrev}' linuxsecmonitor-apt-hook-marker 2>/dev/null || true)"
    test -z "$marker_package_state"
    if sudo grep -F 'dpkg-preconfigure' "$tmp_dir/marker-execve.log"; then
      echo 'Failure: dpkg-preconfigure ran; restore the VM snapshot.' >&2
      exit 1
    fi
    if sudo grep -E 'execve\("[^"]*/dpkg", .*"(--unpack|--configure|--install|--remove|--purge)"' \
      "$tmp_dir/marker-execve.log"; then
      echo 'Failure: dpkg package processing ran; restore the VM snapshot.' >&2
      exit 1
    fi

Count this as evidence only if every check passes: APT exits nonzero; the v3,
review-lead, and blocked messages appear; no preconfiguration or dpkg package
processing exec is recorded; the package has no dpkg status entry; and both
marker paths remain absent. If a marker exists or trace/output is ambiguous,
restore the snapshot immediately. This evidence applies only to the exact APT
binary, temporary config, and hook order used in that VM.

#### Separate maintainer-script approval check

Run this only after restoring a clean VM snapshot. In a new interactive
session, repeat the setup above through building and staging the synthetic
marker package. It intentionally executes the harmless test
`postinst` after explicit approval, so it writes the marker and the disabled
cron fixture. Confirm the simulator lists only this package. At APT's ordinary
confirmation, review the plan and answer yes; at LinuxSecMonitor's review-lead
prompt, type exactly `INSTALL`:

    sudo apt-get -s -c "$hook_root/apt-hook-order.conf" --no-download --no-remove install \
      "$hook_root/linuxsecmonitor-apt-hook-marker_0.0.1_all.deb"
    set +e
    set -o pipefail
    sudo strace -f -qq -e trace=execve -o "$tmp_dir/marker-approval-execve.log" \
      /usr/bin/apt-get -c "$hook_root/apt-hook-order.conf" --no-download --no-remove \
      install "$hook_root/linuxsecmonitor-apt-hook-marker_0.0.1_all.deb" \
      2>&1 | tee "$tmp_dir/marker-approval-apt.log"
    approval_apt_exit=$?
    set -e
    test "$approval_apt_exit" -eq 0
    grep -F 'APT Pre-Install-Pkgs protocol version 3 accepted.' "$tmp_dir/marker-approval-apt.log"
    grep -F 'startup-persistence-write' "$tmp_dir/marker-approval-apt.log"
    grep -F 'Explicit INSTALL approval received; APT may continue.' "$tmp_dir/marker-approval-apt.log"
    test "$(cat "$marker_file")" = ran
    sudo dpkg-query -s "$marker_package" | grep -F 'Status: install ok installed'
    sudo grep -F "/var/lib/dpkg/info/$marker_package.postinst" \
      "$tmp_dir/marker-approval-execve.log"
    test -e "$disabled_cron_file"

Count this only if APT exits zero, the exact approval message appears, the
marker content is `ran`, the package status is `install ok installed`, and the
trace shows its postinst was executed. This proves approval continued into
configuration for this exact VM setup; it does not establish safety of any
other package. Revert the VM snapshot immediately afterward to remove the
installed fixture and its cron file. Do not retain the VM state or treat this
as a normal-host installation procedure.

After testing, the safest rollback is to revert the disposable VM snapshot.
That restores the package database and removes the temporary hook code and
staged fixtures together. The manual cleanup below applies only if the smoke
package was installed and the marker approval check was not run. If the marker
approval check was run, restore the VM snapshot as instructed above; the
smoke-only cleanup below is not sufficient. If retaining a VM after only the
smoke test, first simulate package removal and inspect the full plan:

```bash
sudo apt-get -s remove linuxsecmonitor-apt-hook-smoke
```

Proceed only if the simulation removes that test package and changes no other
packages. Then remove it explicitly and confirm it is no longer installed:

```bash
sudo apt-get remove linuxsecmonitor-apt-hook-smoke
dpkg-query -W -f='${db:Status-Abbrev}\n' linuxsecmonitor-apt-hook-smoke 2>/dev/null || true
```

Inspect the unique staged directory before cleanup. Remove only the exact files
copied by this procedure. Use `rmdir`, never recursive deletion, so unexpected
leftover content prevents directory removal. Never clean up `/opt/linuxsecmonitor`
or any path other than the exact `hook_root` shown by the current shell:

```bash
sudo find "$hook_root" -printf '%u:%g %m %p\n'
expected_entries="$(printf '%s\n' \
  'd scanner' \
  'f apt-hook-order.conf' \
  'f main.py' \
  'f linuxsecmonitor-apt-hook-smoke_0.0.1_all.deb' \
  'f linuxsecmonitor-apt-hook-eicar_0.0.1_all.deb' \
  'f linuxsecmonitor-apt-hook-marker_0.0.1_all.deb' \
  'f scanner/__init__.py' \
  'f scanner/apt_hook.py' \
  'f scanner/malware_scanner.py' \
  'f scanner/package_scanner.py' \
  'f scanner/repository_malware_scanner.py' \
  'f scanner/repository_scanner.py' \
  'f scanner/repository_security_scanner.py' \
  'f scanner/system_info.py' \
  'f scanner/vulnerability_assessment.py' | LC_ALL=C sort)"
actual_entries="$(sudo find "$hook_root" -mindepth 1 -printf '%y %P\n' | LC_ALL=C sort)"
if [[ "$actual_entries" != "$expected_entries" ]]; then
  echo 'Cleanup stopped: staging contents differ from this test’s expected files.' >&2
  echo 'Do not delete additional files; restore the disposable VM snapshot.' >&2
  exit 1
fi
if ! sudo rm -- "$hook_root/main.py" \
  "$hook_root/apt-hook-order.conf" \
  "$hook_root/scanner/__init__.py" \
  "$hook_root/scanner/apt_hook.py" \
  "$hook_root/scanner/malware_scanner.py" \
  "$hook_root/scanner/package_scanner.py" \
  "$hook_root/scanner/repository_malware_scanner.py" \
  "$hook_root/scanner/repository_scanner.py" \
  "$hook_root/scanner/repository_security_scanner.py" \
  "$hook_root/scanner/system_info.py" \
  "$hook_root/scanner/vulnerability_assessment.py" \
  "$hook_root/linuxsecmonitor-apt-hook-smoke_0.0.1_all.deb" \
  "$hook_root/linuxsecmonitor-apt-hook-eicar_0.0.1_all.deb" \
  "$hook_root/linuxsecmonitor-apt-hook-marker_0.0.1_all.deb"; then
  echo 'Cleanup failed while removing known test files; restore the VM snapshot.' >&2
  exit 1
fi
if ! sudo rmdir -- "$hook_root/scanner" "$hook_root"; then
  echo 'Cleanup failed because the staging directory is not empty; restore the VM snapshot.' >&2
  exit 1
fi
if ! rm -rf -- "$tmp_dir"; then
  echo 'Cleanup failed for the private test temporary directory; restore the VM snapshot.' >&2
  exit 1
fi
trap - EXIT
```

If `rmdir` fails or inspection shows any unexpected file, stop cleanup and
restore the VM snapshot rather than deleting additional content. If the test
package is not installed because APT was cancelled, skip its removal. No
LinuxSecMonitor APT hook entry requires removal because the procedure never
writes one.

Do not point a root-run APT hook at a checkout under a user's writable home
directory: Python imports and executes the hook code with root privileges
before the scanner can drop to APT's sandbox user. Keep the test VM disposable
or take a snapshot first. Review APT's proposed transaction; the clean-path
command above performs a real installation if APT and the hook both allow it.

The hook reads the complete v3 protocol from standard input, validates the
configuration and package-action records, and scans every scheduled `.deb`
archive with the existing package scanner. `**CONFIGURE**` and `**REMOVE**`
records do not refer to package archives. A configure action is accepted only
when a matching package name, target version, architecture, and Multi-Arch
archive action is present in the same transaction; otherwise the transaction
is blocked. Removal actions are blocked because their maintainer scripts cannot
be reviewed from the transaction archives. For each archive, the hook compares
package name, target version, architecture, and Multi-Arch identity with APT's
corresponding transaction record. Archive paths
must be absolute, regular, non-symlink files within configured size limits.
When the hook runs as root, it validates archive paths and ownership first,
then permanently drops its real, effective, and saved user/group IDs to APT's
`_apt` sandbox identity before running package parsing or ClamAV. Paths
containing spaces are supported by the protocol parser. During scanner calls,
the hook temporarily sets `PATH` to standard system binary directories so
`dpkg-deb` and `clamscan` are not resolved from the invoking user's current
directory or another inherited path entry. Malformed
transactions, identity mismatches, missing archives, file changes during scanning, unavailable
scanners, errors, and incomplete coverage cause a nonzero hook exit so APT
aborts. The hook compares archive identity before and after scanning and
requires root-protected paths when running as root. It cannot hold an open
handle for APT's later installation step, so a concurrent privileged process
could still replace an archive after the final check and before APT opens it.

APT may continue only after every archive has a complete assessment, every
configure action has a matching scanned archive, and no removal action is
present. `no_detection` means ClamAV found no known signature; it does not
prove that a package is safe. A complete ClamAV scan can still report
heuristic maintainer-script review leads while retaining ClamAV status
`no_detection`; those leads are not confirmed malware. With a controlling
terminal, the hook displays the report and requires selecting **CONTINUE** and
typing exact `INSTALL`, including when there are no findings. If no controlling
terminal is available, a valid root-owned fail-closed policy may approve only
when every archive's exact hash matches and its scan is complete, unchanged,
and has no malware detection. Confirmed malware is always blocked before an
`INSTALL` prompt. Declining, invalid input, interruption, or lack of both a
terminal and a matching valid policy aborts the transaction. Neither
interactive approval nor policy bypasses incomplete scans, errors, unavailable
scanners, invalid transactions, or package-identity mismatches. The hook does
not execute package maintainer scripts; APT/dpkg may run them later if
installation is approved.

The hook also runs one transaction-level OSV assessment using the package
source identities from the inspected archives. Debian/Ubuntu provider behavior
is compatibility code and does not establish support for those operating
systems. Assessment errors or `requires_review` block when an applicable
provider is selected. An
unsupported distribution is reported explicitly; exact `INSTALL` approval can
still continue after the malware checks pass. A vulnerability finding is
reported for the user's decision and does not itself prevent an explicit
approval. OSV coverage is limited to the configured data sources and package
mappings; this is not a comprehensive vulnerability guarantee. Real APT
cancellation and approval were verified in the isolated Docker Kali guest on
2026-11-09 across six scenarios; see
[Disposable guest validation](../README.md#disposable-guest-validation).

This is an experimental hook integration, not a permanent APT policy and not
an automatic APT configuration change. APT's v3 stream has no transaction
record count or checksum, so a stream truncated exactly at a valid record
boundary cannot be detected from the protocol alone. Validate hook invocation
and behavior in a disposable Kali guest (VM, or an isolated local container
meeting the conditions below in
[Disposable guest validation](../README.md#disposable-guest-validation)) before considering
any broader use.

The documented command supplies temporary `-o` settings for one APT process;
it does not install or alter a permanent hook configuration. There is therefore
no persistent LinuxSecMonitor hook entry created by that test procedure.

### APT hook lifecycle

The protected installer is implemented and has source-level, wheel, and
mocked lifecycle coverage, but it has not been validated as a fresh Kali
deployment for this release. The APT integration remains experimental. Do not
point the privileged hook at a development checkout or a user-writable virtual
environment. Check an existing installation read-only with:

```bash
/opt/linuxsecmonitor/current/venv/bin/linuxsecmonitor --apt-integration status
```

The installer owns hook registration and removal. These lifecycle commands
inspect or change only the LinuxSecMonitor hook and require administrator
authorization for changes:

```bash
/opt/linuxsecmonitor/current/venv/bin/linuxsecmonitor --apt-integration status
sudo /opt/linuxsecmonitor/current/venv/bin/linuxsecmonitor --apt-integration disable
sudo /opt/linuxsecmonitor/current/venv/bin/linuxsecmonitor --apt-integration enable
sudo /opt/linuxsecmonitor/current/venv/bin/linuxsecmonitor --apt-integration uninstall
```

`disable` removes the unchanged managed hook but retains its receipt so
`enable` can reconstruct it. `uninstall` removes only the unchanged managed
hook and that receipt; it does not remove ClamAV, Python packages, reports, or
other APT configuration. If the hook was edited, replaced, or became a
symlink, removal stops and preserves it for manual review. If installation is
interrupted, its own partial receipt/hook writes are rolled back when possible;
inspect `--apt-integration status` and the two paths before recovery. Status
`conflict` requires manual investigation. These lifecycle commands have unit
coverage against temporary directory roots. Persistent host system installation
remains unverified; APT guest transaction behavior was verified in the isolated
Docker Kali guest on 2026-11-09 (see
[Disposable guest validation](../README.md#disposable-guest-validation)).

To stop a blocked transaction, let the hook fail closed and inspect its report
and APT error. Do not remove unrelated APT hook configuration during recovery.


## APT hook terminal behavior

The APT hook opens the controlling terminal before dropping its archive-scanning
process to the `_apt` user, then reuses that already-open terminal for the
approval decision. A real terminal prompt waits at most 300 seconds. No
terminal, EOF, invalid input, an interrupted read, or timeout is a denial; the
hook never infers approval from missing input. This behavior has unit coverage
and was verified in the isolated Docker Kali guest on 2026-11-09, including
exact approval (`safe-approve`, `finding-approve`) and cancellation
(`clean-cancel`, `finding-cancel`) flows; see
[Disposable guest validation](../README.md#disposable-guest-validation).



## Guest-only runtime paths

The `apt_guest_scenario_runner.py` procedure is documented in [Disposable
guest validation](validation-history.md#disposable-guest-validation). It uses
`/opt/linuxsecmonitor/bin/linuxsecmonitor` and
`/opt/linuxsecmonitor/bin/python` inside its specially prepared guest image.
Those are guest-test paths, not the general protected-install runtime path.
The protected installer creates the runtime under
`/opt/linuxsecmonitor/current/venv/`; the command examples above use
`/opt/linuxsecmonitor/current/venv/bin/linuxsecmonitor` accordingly.
