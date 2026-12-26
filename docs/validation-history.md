# Validation history

This document preserves dated, environment-specific validation evidence and
procedures formerly documented in the README. It does not expand the supported
release scope: Kali Linux is the only supported deployment target; Debian and
Ubuntu compatibility tests do not establish deployment support. G7 remains
unchecked and NOT PASSED. Fresh Kali protected installation and lifecycle
remain unverified. Historical Debian 12/APT 2.6.1 compatibility procedures
remain in [Experimental integrations](experimental-integrations.md); they do
not establish Debian deployment support.

APT guest transaction and hook-lifecycle scenarios are not validation of the
protected system installer lifecycle. A successful CLI scan does not establish
protected installation safety. Incomplete ClamAV coverage, stale signatures,
errors, and unavailable scanners are not clean results.

The release ledger classifies the 736-test focused selection below as a
historical focused result, separate from the complete 2026-12-25 non-live
suite. Its original count and timing are retained verbatim.

## Historical Debian cache timing

In one observed Debian scan, the first scan took approximately **127.6 seconds** and a subsequent cached scan took approximately **5.6 seconds**. These are measured examples, not performance guarantees; actual timings depend on network conditions, OSV responses, package inventory size, and cache state.

The separately documented 100 MiB synthetic `.deb` timing and its stale-
signature limitation remain in [Experimental integrations](experimental-integrations.md).

## Tests

### Current local validation (2026-12-25)

The final-verification complete non-live run exited 0: **1,364 passed, 3
skipped, and 9 deselected in 131.94 seconds** on 2026-12-25. It excluded live
OSV and privileged real-APT tests. A focused host/package/repository/safe-run/
wrapper selection passed **736 tests in 58.30 seconds**. The standalone fixed
wrapper diagnostic runner exited 0: **61 passed in 0.37 seconds**. The runner
uses a fixed test selection and rejects scanner and subprocess calls. These
results establish local automated coverage; they do not validate a fresh
Kali protected installation or its lifecycle.

Final-release G1-G6 and G8-G14 have current evidence in
`.unlazy/final-release/GATES.md`; G10/G11 passed through Unlazy in a
tool-approved environment that preserved the trusted-PATH checks. Gate lint
reported six non-blocking manual-gate/title warnings and `LINT OK`. G7
remains unchecked and NOT PASSED. Debian 12 lifecycle validation is outside
the limited Kali-only release scope; this scope exclusion does not mean G7
passed or that Debian lifecycle validation was completed. Debian support must
not be claimed based on this release. Its historical evidence is preserved.
Fresh Kali protected installation,
rollback, upgrade/adoption, APT ordering, systemd state, and uninstall have not
been validated; this limited core release makes no protected-deployment
readiness claim.

On the actual Kali 2026.3 host, text/JSON host assessment and text/JSON
`--doctor` each exited 0. Host JSON reported package inventory success with
4,240 packages and vulnerability assessment `unsupported`. A temporary benign
`.deb` built under `/tmp` was
parsed and fully scanned by ClamAV with `no_detection` and complete malware
coverage; the command exited 1 because its vulnerability assessment was
`unsupported` on Kali. A one-file temporary repository scan exited 0 with
complete malware and static-review coverage. `--safe-run` on that fixture
accepted the exact `RUN` token and completed `/usr/bin/true`. Scanning the full
worktree exited 1 with both scan stages incomplete because symlinks and
non-regular entries were skipped. These fixture results do not claim that a
package is safe or that all worktree content was scanned.

Install the project requirements, then run the deterministic offline suite:

```bash
PATH=/usr/sbin:/usr/bin:/sbin:/bin .venv/bin/python -B -m pytest -q \
  -p no:cacheprovider \
  -m "not live_osv and not live_debian_osv and not real_apt"
```

The exact recorded result above used this command: 1,364 passed, 3 skipped,
and 9 deselected on 2026-12-25. To include live OSV or privileged real-APT
coverage requires the corresponding network-enabled or isolated guest setup;
neither was part of this release validation.

GitHub Actions runs the offline suite and compile check on Python 3.11 through
3.14 for pushes and pull requests. Python 3.10 is excluded because it reached
end of life on 2026-10-01. The live OSV tests remain opt-in and are not part of
that workflow.

The unit tests mock operating-system commands and OSV responses, so they do not require `dpkg-query` or a live network. On Windows, the project's virtual environment can be used with:

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

## Disposable guest validation

Kali is the only supported integration-test target. Historical Debian 12 CLI
assessment evidence below is retained as compatibility history; it is not a
release target or support claim and does not validate protected installation,
APT integration, or lifecycle behavior. Debian deployment compatibility is
outside this release scope.

### Automated real APT transaction tests (disposable guest only)

`tests/integration/test_apt_preinstall_guest.py` provides opt-in tests for a
clean package approval, clean cancellation, an EICAR-signature detection with
maintainer-script review that is canceled, the same detected package that is
approved, incomplete-coverage denial, and lifecycle recovery/preservation: six
automated scenarios. EICAR is the harmless standard antivirus test signature,
not live malware. Finding-cancel and finding-approve put its exact test string
in the `.deb` payload; a standalone ClamAV scan of the generated payload must
identify an EICAR signature before either APT transaction is run. Their APT
evidence records the detection signature name separately from the heuristic
maintainer-script review lead. A
separate manual multi-package transaction verifies that one transaction-level
approval covers two archives. The transaction scenarios use ordinary
`apt-get install`, the installed LinuxSecMonitor lifecycle, a real ClamAV scan,
OSV assessment, a PTY-backed terminal prompt, `strace`, package database
snapshots, and per-scenario evidence files. It refuses to run unless the guest
is Kali, Debian, or Ubuntu, root, has the root-owned disposable marker below, has the
trusted system CLI installed, has no pre-invoke hooks, and has a private
evidence directory. The test installs, disables, re-enables, and uninstalls
only its own APT integration; it removes only the unique fixture package and
markers it creates.

Do not run this on the main Kali host. Use a fresh disposable Kali VM snapshot,
or a fresh isolated local Docker/Podman container from a local Kali image when
VM/KVM is unavailable, for each primary-target scenario. A container must have
no host mounts and no privileged mode, run one scenario per fresh container, and
be removed afterward; keep the base image unchanged. The VM remains primary
where available. Kali's vulnerability status must be shown as
`unsupported`; the Kali transaction tests must not present it as a clean
assessment. The Kali provider path makes no OSV request. The approved scenario installs its purpose-built test package
briefly and the harness purges only that unique package after it records the
installed state and maintainer-script trace. The APT package scan must complete
with real ClamAV and usable signatures. Debian/Ubuntu scenarios additionally
need their live OSV provider; on Kali, the expected vulnerability result is
explicitly `unsupported`, not a simulated provider success. Scanner failure or
incomplete coverage is always a failed transaction test.

In the disposable guest, install the project into a root-owned runtime and
install pytest in that runtime. Then create the explicit guest marker and a
private evidence directory:

```bash
sudo install -d -o root -g root -m 0700 /var/tmp/linuxsecmonitor-apt-evidence
printf '%s\n' linuxsecmonitor-disposable-apt-guest-v1 \
  | sudo tee /run/linuxsecmonitor-disposable-apt-test >/dev/null
sudo chown root:root /run/linuxsecmonitor-disposable-apt-test
sudo chmod 0644 /run/linuxsecmonitor-disposable-apt-test
```

Run exactly one transaction command on a fresh guest (VM snapshot or fresh
container), choosing one scenario:

```bash
sudo env \
  LINUXSECMONITOR_RUN_REAL_APT=1 \
  LINUXSECMONITOR_REAL_APT_SCENARIO=finding-cancel \
  LINUXSECMONITOR_SYSTEM_CLI=/opt/linuxsecmonitor/bin/linuxsecmonitor \
  LINUXSECMONITOR_APT_EVIDENCE_DIR=/var/tmp/linuxsecmonitor-apt-evidence \
  /opt/linuxsecmonitor/bin/python -m pytest -q \
  /opt/linuxsecmonitor-source/tests/integration/test_apt_preinstall_guest.py \
  -k cancellation
```

Use `safe-approve` with `-k safe_package_approval`, `clean-cancel` with
`-k clean_package_cancellation`, `finding-approve` with `-k finding_approval`,
or `incomplete-block` with `-k incomplete_coverage_blocks` on separate fresh
guests. The incomplete fixture contains an in-package symlink and must be
rejected before dpkg. Run the lifecycle case on a separate fresh guest with
scenario `lifecycle` and `-k lifecycle_recovery`; it covers install, repeated
install, disable, recovery by enable, repeated enable, uninstall, and
preservation of unrelated config. For G1 finding-cancel and G3 finding-approve,
require a complete ClamAV scan whose APT report has `Status: detected` and a
detection name containing `Eicar`; do not count the maintainer-script review
lead as malware evidence. G1 must cancel and leave package state and script
markers unchanged; G3 must explicitly approve the same EICAR-signature finding
and show only its approved maintainer script running. Review the JSON summary,
`.apt.log`, and `.execve.log` files in the evidence directory. The Kali
scenarios were run successfully in the isolated Docker guest on 2026-11-09
(see below); Debian and Ubuntu scenarios remain unverified until each command is
run successfully on its target OS. Without `LINUXSECMONITOR_RUN_REAL_APT=1` and
the exact scenario name, all six tests are skipped in the ordinary suite.
Lifecycle recovery models the owned-receipt/missing-hook state; it does not
inject a process kill between individual installer writes.

For the revision-3 P2 gate scenarios, run
`python tests/integration/apt_guest_scenario_runner.py G1` through `G5`
sequentially from the project root. The tracked runner requires the exact
locally available Kali 2026.3 image and its recorded provenance; it does not
pull or rebuild the image. Each invocation creates one fresh, non-privileged
container on Docker's bridge network without host mounts, prepares the marker
and private evidence directory, runs only its selected pytest scenario, copies
the JSON/APT/execve evidence to a unique private `/tmp` directory, then removes
the container and verifies its absence. It fails unless the image, source test,
scenario outcome, guest release, and isolation checks match the recorded
contract.

The following Debian 12 CLI record and Ubuntu checklist are retained as
historical compatibility evidence only. They are not release validation tasks
or support promises. Current final verification targets Kali Linux; no new
Debian or Ubuntu validation is requested.

### Kali guest verification update (2026-11-09; cleanup completed 2026-11-13)

The host had no KVM/libvirt/VM image available, so APT guest verification used a
fresh isolated local Docker container instead of a VM. The guest image was
`lsm-apt-guest-kali:2026.3-apt-v1` (image ID
`sha256:a0b8eb8743012c85709832702eb5ddaea9be4289ecdd185442780e96d4ff11e0`),
built from `ghcr.io/usestrix/strix-sandbox:1.3.0`. Containers had no host mounts
and no privileged mode, and each scenario ran in a fresh container. Containers
are rolled back by removal; cleanup was still pending when this record was
written. The base container was `lsm-apt-guest-kali-base` and the base image was
unchanged. Guest versions were apt 3.2.0, Python 3.14.8, strace 7.2, and ClamAV
1.4.6 with signatures 28178, corroborated by the read-only guest environment
evidence file `/tmp/opencode/lsm-apt-evidence/guest-environment-2026-11-09.txt`
(sha256 `ab3b3a502bf2b2ab630b340bd53d580553657d7b4da345f5fd33d802f9926e48`).

Cleanup update (2026-11-13): with explicit user authorization, the seven
scenario containers and base container were each checked by exact name and full
container ID. All matched, were exited, and had no mounts or binds. The eight
containers were removed by ID and then verified absent by both name and ID;
the exact IDs are recorded in `.unlazy/apt-hook-complete/status.log`. No other
containers or the base image were changed.

All six automated scenarios passed: safe-approve, clean-cancel, finding-cancel,
finding-approve, incomplete-block, and lifecycle. Results: safe-approve installed
the fixture and the harness's post-cleanup assertions passed; clean-cancel and
finding-cancel blocked before package scripts; finding-approve ran only the
approved maintainer script; incomplete-block rejected the archive before dpkg;
lifecycle install/disable/enable/uninstall preserved unrelated configuration.
The single-scenario JSONs do not contain a post-cleanup package-state field; for
those six scenarios the post-cleanup result is asserted by the test harness. A
manual multi-package transaction also succeeded: both archives and packages were
announced, one transaction-level `INSTALL` approval covered both, both were
unpacked/configured, and both were purged afterward (recorded in the
multi-package JSON). APT 3.2 did not prompt for local no-dependency fixtures; a
repository package (`sl`) did prompt and aborted on `n`. No `-y` was used. APT
plan simulation (`apt-get -s --no-remove`) was used as additional harness
evidence, not as a substitute for the actual hook prompt.

Evidence is recorded in `.unlazy/apt-hook-complete/status.log`. Host copies are
under `/tmp/opencode/lsm-apt-evidence/` for safe-approve, clean-cancel,
finding-cancel, finding-approve, incomplete-block, lifecycle, and multi-package;
guest originals are under `/var/tmp/linuxsecmonitor-evidence`. The multi-package
JSON sha256 is
`f29abffdf1480ad05b68196e78ddceeefcc2485bf4d48414d0a4c160a22d1c47`. Rollback
is container removal; cleanup was pending at the time of this record. The seven
scenario containers and the base container were still running when this record
was written.

Limitations: Kali vulnerability assessment remains explicitly `unsupported`, so
these results do not provide Kali vulnerability coverage; the multi-package
transaction was manual, not an automated scenario; local APT prompt behavior can
differ when a transaction has no dependencies; the base image and host state
were untouched; and this is not CI automation. The containers were removed in
the 2026-11-13 cleanup update above. No application source code was changed for
this verification.

### Historical Debian 12 CLI assessment (not deployment validation)

- [x] Confirm the VM is running Debian and note its release.
- [x] From the project directory, create and activate a virtual environment, install dependencies, and run both report formats:

  ```bash
  python3 -m venv .venv
  source .venv/bin/activate
  python -m pip install -r requirements.txt
  python main.py --diagnostics --json --output scan.json
  scan_exit_code=$?
  python -m json.tool scan.json
  python main.py
  ```

- [x] Record the detected distribution and release, whether package inventory succeeded, the package count, the assessment status and source, and the scanner's exit code (`scan_exit_code`).

#### Completed Debian 12 validation

The real CLI was validated on Debian GNU/Linux 12 (bookworm), running kernel `6.1.0-53-amd64`, on `x86_64` with Python `3.11.2`. Package inventory succeeded with 1,614 package entries, and the JSON scan exited with code `0`. The text report displayed system information, package inventory, and vulnerability assessment. The Debian OSV provider was selected for release 12; the JSON report had no assessment error and included 501 package entries with matching advisory evidence and 1,113 `no_known_match` entries. A subsequent scan successfully used the persistent advisory cache.

These results are observations from that Debian VM, not guarantees for other hosts or future scans. A `vulnerable` result means matching advisory evidence was found; it does not confirm exploitability. `no_known_match` does not prove that a package or system is safe.

### Historical Ubuntu checklist (out of release scope)

- [ ] Confirm the VM is running Ubuntu and note its release.
- [ ] From the project directory, create and activate a virtual environment, install dependencies, and run both report formats:

  ```bash
  python3 -m venv .venv
  source .venv/bin/activate
  python -m pip install -r requirements.txt
  python main.py --diagnostics --json --output scan.json
  scan_exit_code=$?
  python -m json.tool scan.json
  python main.py
  ```

- [ ] Record the detected distribution and release, whether package inventory succeeded, the package count, the assessment status and source, and the scanner's exit code (`scan_exit_code`).

**Ubuntu validation status: not performed and not applicable to this Kali-only release.** No real-host Ubuntu scan is recorded here.

The CLI exit code reflects package inventory and report writing. OSV retrieval can fail after a successful inventory; in that case the report should still show the inventory result and identify the assessment error. `no_known_match` only means no matching record was found in the queried data; it does not mean the system or package is safe. Kali package inventory is supported, but Kali vulnerability assessment remains explicitly unsupported; Debian or Ubuntu records are not authoritative for Kali.

### Controlled Kali validation procedure (abort-only probe)

APT guest verification is recorded in the [Kali guest verification update
(2026-11-09)](#kali-guest-verification-update-2026-11-09-cleanup-completed-2026-11-13); the procedure below
remains a read-only/abort-only probe and is not a substitute for that
verification.

Kali is the only supported platform for system information, `dpkg-query`
inventory, local `.deb` scanning, and the optional APT integration. Kali
vulnerability assessment remains explicitly unsupported; tests must preserve
that status. Unit tests and host-side checks do not validate APT protocol
behavior in a guest. Use a disposable Kali VM or snapshot, run scan commands as
a normal user, and first record the installed tool versions and existing hook
configuration:

```bash
python3 --version
apt-get --version
command -v dpkg-query dpkg-deb clamscan
apt-config dump | grep -i 'DPkg::Pre-Install-Pkgs'
```

APT 3.3.3's upstream `apt.conf(5)` documents protocol version 3, including its
architecture and Multi-Arch fields and the `DPkg::Tools::Options::<command>::Version`
setting. Kali's APT package tracker lists `apt 3.3.3+kali1` as synced with
Debian, with a Kali-specific source-list modernization change. This documents
the upstream capability but does not establish behavior of the installed Kali
binary; use the abort-only local protocol probe below to verify that binary.
See [APT 3.3.3 `apt.conf(5)`](https://sources.debian.org/src/apt/3.3.3/doc/apt.conf.5.xml)
and the [Kali APT package tracker](https://pkg.kali.org/pkg/apt/news/).

#### Abort-only protocol-v3 probe (not an installation test)

This probe records APT's actual hook stream and intentionally fails before
package processing. It uses a synthetic package containing only a control file
and documentation text, an always-failing second pre-install hook, and a
private `dpkg` executable guard selected through `DPkg::Path`. APT runs
`DPkg::Pre-Invoke` before `DPkg::Pre-Install-Pkgs`, so this procedure does not
use a failing Pre-Invoke hook. If the probe returns unexpectedly, the second
pre-install hook stops APT before `dpkg-preconfigure`; if the pre-install hook
is skipped, `DPkg::Path` makes the private guard fail instead of launching the
system `dpkg`. This order is visible in APT's
[`pkgDPkgPM::Go()` source](https://github.com/Debian/apt/blob/3.3.3/apt-pkg/deb/dpkgpm.cc);
`DPkg::Path` defines the execution PATH documented in
[`apt.conf(5)`](https://sources.debian.org/src/apt/3.3.3/doc/apt.conf.5.xml).
Use only a disposable Kali VM or snapshot. If any precondition or result
differs, stop and restore the snapshot.

Run in one Bash session. These commands create two unique temporary
directories and do not modify permanent APT configuration:

```bash
set -Eeuo pipefail
command -v apt-get apt-config dpkg-deb dpkg-query python3 strace tee namei >/dev/null
test -x /usr/bin/false
apt-get --version | grep -Eq '^apt 3\.3\.3\+kali1 '

hooks="$(sudo apt-config dump | grep -F 'DPkg::Pre-Install-Pkgs::' || true)"
expected='DPkg::Pre-Install-Pkgs:: "/usr/sbin/dpkg-preconfigure --apt || true";'
[[ "$hooks" == "$expected" ]] || { echo "Stop: unexpected pre-install hooks" >&2; exit 1; }
if sudo apt-config dump | grep -qiE '::Pre-Invoke(::| |$)'; then
  echo "Stop: existing Pre-Invoke hooks need review" >&2; exit 1
fi
dpkg_binary="$(sudo apt-config dump | grep -F 'Dir::Bin::dpkg ' || true)"
if [[ -n "$dpkg_binary" && "$dpkg_binary" != 'Dir::Bin::dpkg "dpkg";' ]]; then
  echo "Stop: APT's dpkg executable is not the expected PATH-searched name" >&2; exit 1
fi
if dpkg-query -W -f='${db:Status-Abbrev}\n' linuxsecmonitor-apt-v3-probe 2>/dev/null | grep -q '^ii'; then
  echo "Stop: fixture package is already installed" >&2; exit 1
fi

work="$(mktemp -d "${TMPDIR:-/tmp}/linuxsecmonitor-apt-v3-build.XXXXXX")"
probe="$(mktemp -d /var/tmp/linuxsecmonitor-apt-v3.XXXXXX)"
sudo chown root:root "$probe"
sudo chmod 0755 "$probe"
sudo install -d -o root -g root -m 0755 "$probe/archives"
mkdir -p "$work/pkg/DEBIAN" "$work/pkg/usr/share/doc/linuxsecmonitor-apt-v3-probe"
cat > "$work/pkg/DEBIAN/control" <<'EOF'
Package: linuxsecmonitor-apt-v3-probe
Version: 0.0.1
Section: misc
Priority: optional
Architecture: all
Maintainer: Local test fixture
Description: Harmless APT protocol probe fixture
EOF
printf '%s\n' 'Harmless protocol probe fixture.' > "$work/pkg/usr/share/doc/linuxsecmonitor-apt-v3-probe/README"
deb="$work/linuxsecmonitor-apt-v3-probe_0.0.1_all.deb"
dpkg-deb --build "$work/pkg" "$deb"
dpkg-deb -e "$deb" "$work/control-check"
[[ "$(find "$work/control-check" -mindepth 1 -maxdepth 1 -printf '%f\n')" == control ]] || {
  echo "Stop: fixture has unexpected control files" >&2; exit 1
}

cat > "$work/probe.py" <<'PY'
import os
import sys

data = sys.stdin.buffer.read(8 * 1024 * 1024 + 1)
try:
    fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as capture:
        capture.write(data)
except OSError as error:
    print(f"LSM_PROBE_CAPTURE_ERROR: {error}", file=sys.stderr, flush=True)
    raise SystemExit(24)

lines = data.splitlines()
if len(data) > 8 * 1024 * 1024 or not lines or lines[0] != b"VERSION 3":
    print("LSM_PROBE_NOT_VERSION_3", flush=True)
    raise SystemExit(23)
try:
    separator = lines.index(b"")
except ValueError:
    print("LSM_PROBE_MALFORMED_STREAM", flush=True)
    raise SystemExit(23)

print("LSM_PROBE_VERSION_3_CAPTURED", flush=True)
for record in lines[separator + 1:]:
    fields = record.decode("utf-8", "replace").split(maxsplit=8)
    if len(fields) != 9:
        print("LSM_PROBE_MALFORMED_ACTION", flush=True)
        raise SystemExit(23)
    action = fields[8]
    print(
        f"LSM_ACTION name={fields[0]} old={fields[1]} new={fields[5]} "
        f"arch={fields[6]} operation={os.path.basename(action) if action.startswith('/') else action}",
        flush=True,
    )
# Intentional failure: APT must abort at this first hook.
raise SystemExit(23)
PY
sudo install -o root -g root -m 0644 "$deb" "$probe/linuxsecmonitor-apt-v3-probe_0.0.1_all.deb"
sudo install -o root -g root -m 0644 "$work/probe.py" "$probe/probe.py"
sudo install -d -o root -g root -m 0755 "$probe/dpkg-guard"
printf '%s\n' '#!/bin/sh' 'if [ "$#" -eq 1 ]; then case "$1" in --assert-*|--print-architecture|--print-foreign-architectures|--version) exec /usr/bin/dpkg "$@";; esac; fi' 'echo LSM_DPKG_GUARD_INVOKED >&2' 'exit 97' > "$work/dpkg"
sudo install -o root -g root -m 0755 "$work/dpkg" "$probe/dpkg-guard/dpkg"
cat > "$work/apt.conf" <<EOF
#clear DPkg::Pre-Install-Pkgs;
DPkg::Pre-Install-Pkgs {
  "/usr/bin/python3 -B $probe/probe.py $probe/protocol-v3.bin";
  "/usr/bin/false";
  "/usr/sbin/dpkg-preconfigure --apt || true";
};
DPkg::Tools::Options::/usr/bin/python3::Version "3";
DPkg::Path "$probe/dpkg-guard:/usr/sbin:/usr/bin:/sbin:/bin";
Dir::Bin::dpkg "dpkg";
Dir::Cache::archives "$probe/archives";
EOF
sudo install -o root -g root -m 0644 "$work/apt.conf" "$probe/apt.conf"

effective="$(sudo apt-config -c "$probe/apt.conf" dump | grep -F 'DPkg::Pre-Install-Pkgs::')"
printf '%s\n' "$effective"
printf '%s\n' "$effective" | grep -F "/usr/bin/python3 -B $probe/probe.py $probe/protocol-v3.bin"
printf '%s\n' "$effective" | grep -F 'DPkg::Pre-Install-Pkgs:: "/usr/bin/false";'
printf '%s\n' "$effective" | grep -F 'DPkg::Pre-Install-Pkgs:: "/usr/sbin/dpkg-preconfigure --apt || true";'
sudo apt-config -c "$probe/apt.conf" dump | grep -F "DPkg::Path \"$probe/dpkg-guard:/usr/sbin:/usr/bin:/sbin:/bin\";"
sudo apt-config -c "$probe/apt.conf" dump | grep -F "Dir::Cache::archives \"$probe/archives\";"
sudo apt-config -c "$probe/apt.conf" dump | grep -F 'DPkg::Tools::Options::/usr/bin/python3::Version "3";'
sudo apt-config -c "$probe/apt.conf" dump | grep -F 'Dir::Bin::dpkg "dpkg";'
sudo namei -l /usr/bin/python3 /usr/bin/apt-get /usr/bin/strace \
  "$probe/apt.conf" "$probe/probe.py" "$probe/dpkg-guard/dpkg" \
  "$probe/linuxsecmonitor-apt-v3-probe_0.0.1_all.deb"

# Simulation must show the fixture only. Do not continue if it plans any
# unrelated install, removal, or configuration.
sudo apt-get -s -c "$probe/apt.conf" --no-download --no-remove install "$probe/linuxsecmonitor-apt-v3-probe_0.0.1_all.deb" | tee "$work/simulation.log"
if grep -E '^(Inst|Remv|Conf) ' "$work/simulation.log" | grep -v 'linuxsecmonitor-apt-v3-probe'; then
  echo "Stop: simulation contains an unrelated package change" >&2; exit 1
fi
grep -F 'linuxsecmonitor-apt-v3-probe' "$work/simulation.log"
read -r -p 'If the simulation lists only the fixture, type RUN-ABORT-ONLY-PROBE: ' answer
[[ "$answer" == RUN-ABORT-ONLY-PROBE ]] || { echo "Cancelled"; exit 1; }
# At the APT confirmation prompt, type y only after checking it still names
# this fixture; otherwise type n and stop.

# This attempts an APT transaction but has two failure barriers before dpkg.
# strace is required to distinguish actual execs from APT debug text.
set +e
sudo strace -f -qq -e trace=execve -o "$probe/execve.log" /usr/bin/apt-get \
  -c "$probe/apt.conf" --no-download --no-remove -o Debug::pkgDPkgPM=1 \
  install "$probe/linuxsecmonitor-apt-v3-probe_0.0.1_all.deb" 2>&1 | tee "$work/probe.log"
apt_status=${PIPESTATUS[0]}
set -e
[[ "$apt_status" -ne 0 ]] || { echo "Stop: APT unexpectedly succeeded; restore snapshot" >&2; exit 1; }
grep -F 'LSM_PROBE_VERSION_3_CAPTURED' "$work/probe.log"
sudo test -s "$probe/protocol-v3.bin"
sudo python3 - "$probe/protocol-v3.bin" <<'PY'
import sys

data = open(sys.argv[1], "rb").read(8 * 1024 * 1024 + 1)
if len(data) > 8 * 1024 * 1024 or not data.startswith(b"VERSION 3\n"):
    raise SystemExit("Captured protocol is not a bounded VERSION 3 stream")
lines = data.splitlines()
separator = lines.index(b"")
actions = [line.decode("utf-8", "replace").split(maxsplit=8)
           for line in lines[separator + 1:]]
if not any(len(row) == 9 and row[0] == "linuxsecmonitor-apt-v3-probe"
           and row[5] == "0.0.1" and row[6] == "all"
           and row[8].startswith("/") and row[8].endswith(".deb")
           for row in actions):
    raise SystemExit("Fixture archive identity is absent from protocol v3")
print("VERSION 3 and the fixture archive action were captured.")
PY

# A guard invocation means APT did not reach the probe as expected. A
# preconfigure execution or real dpkg package-processing argument is unsafe.
if grep -F 'LSM_DPKG_GUARD_INVOKED' "$work/probe.log"; then
  echo "Inconclusive: dpkg guard was invoked; APT did not follow the expected hook path." >&2
  exit 1
fi
if sudo grep -F "execve(\"$probe/dpkg-guard/dpkg\"" "$probe/execve.log" | grep -E '"(--unpack|--configure|--install|--remove|--purge)"'; then
  echo "Inconclusive: the dpkg guard received package-processing arguments." >&2
  exit 1
fi
if sudo grep -F 'execve("/usr/sbin/dpkg-preconfigure"' "$probe/execve.log"; then
  echo "Inconclusive: dpkg-preconfigure ran; restore the snapshot" >&2; exit 1
fi
if sudo grep -E 'execve\("[^\"]*/dpkg", .*"(--unpack|--configure|--install|--remove|--purge)"' "$probe/execve.log"; then
  echo "Inconclusive: dpkg package processing ran; restore the snapshot" >&2; exit 1
fi
if dpkg-query -W -f='${db:Status-Abbrev}\n' linuxsecmonitor-apt-v3-probe 2>/dev/null | grep -q '^ii'; then
  echo "Failure: fixture is installed; restore the snapshot" >&2; exit 1
fi
echo "Pass only if v3 was captured, APT failed, and strace shows no dpkg package-processing call."
```

The captured stream's configuration section may contain local APT settings; do
not share `protocol-v3.bin`. Missing `strace` is a stop condition; do not
install it for this test. The procedure does not test scanner detections,
approval, or installation. It also cannot establish a universal
pre-execution barrier.

On success, inspect the trace and confirm there is no `dpkg-preconfigure`
exec and no `dpkg` invocation with package-processing arguments. If the local
APT cache contains a copy of the fixture, compare it byte-for-byte with the
staged package. Confirm the archive cache contains only its expected `lock`,
empty `partial` directory, and optional identical fixture copy. Then verify
the probe directory contains exactly `apt.conf`, `archives`, `dpkg-guard`,
`execve.log`, the fixture `.deb`, `probe.py`, and `protocol-v3.bin`:

```bash
expected_probe="$(printf '%s\n' apt.conf archives dpkg-guard execve.log \
  linuxsecmonitor-apt-v3-probe_0.0.1_all.deb probe.py protocol-v3.bin | LC_ALL=C sort)"
actual_probe="$(sudo find "$probe" -mindepth 1 -maxdepth 1 -printf '%f\n' | LC_ALL=C sort)"
[[ "$actual_probe" == "$expected_probe" ]] || {
  echo 'Unexpected probe directory contents; restore the VM snapshot.' >&2; exit 1;
}
sudo find "$probe/archives" -mindepth 1 -maxdepth 1 -printf '%y %f\n' \
  | grep -vE '^(f lock|d partial|f linuxsecmonitor-apt-v3-probe_0\.0\.1_all\.deb)$' && {
  echo 'Unexpected APT cache file; restore the VM snapshot.' >&2; exit 1;
} || true
if sudo test -e "$probe/archives/linuxsecmonitor-apt-v3-probe_0.0.1_all.deb"; then
  sudo cmp -- "$probe/linuxsecmonitor-apt-v3-probe_0.0.1_all.deb" \
    "$probe/archives/linuxsecmonitor-apt-v3-probe_0.0.1_all.deb"
fi
if sudo test -d "$probe/archives/partial"; then
  sudo find "$probe/archives/partial" -mindepth 1 -maxdepth 1 -printf '%y %f\n' \
    | grep -v '^f lock$' && {
      echo 'Unexpected partial-download file; restore the VM snapshot.' >&2; exit 1;
    } || true
fi
expected_work="$(printf '%s\n' apt.conf control-check dpkg linuxsecmonitor-apt-v3-probe_0.0.1_all.deb pkg probe.py probe.log simulation.log | LC_ALL=C sort)"
actual_work="$(find "$work" -mindepth 1 -maxdepth 1 -printf '%f\n' | LC_ALL=C sort)"
[[ "$actual_work" == "$expected_work" ]] || {
  echo 'Unexpected build directory contents; restore the VM snapshot.' >&2; exit 1;
}
```

Review the `namei -l` output as a precondition. `/var/tmp` may be the standard
root-owned sticky, world-writable directory; the newly created probe directory
and every item beneath it must be root-owned and not writable by unprivileged
users. The Python interpreter, APT, strace, and their non-sticky parent
directories must also be root-owned and protected. If any check fails, do not
run the transaction attempt.

Only after both comparisons succeed, remove the exact created files and
directories. Never use wildcards or recursive deletion:

```bash
sudo rm -- "$probe/apt.conf" "$probe/execve.log" \
  "$probe/linuxsecmonitor-apt-v3-probe_0.0.1_all.deb" \
  "$probe/probe.py" "$probe/protocol-v3.bin" \
  "$probe/dpkg-guard/dpkg"
sudo rm -f -- "$probe/archives/lock" \
  "$probe/archives/linuxsecmonitor-apt-v3-probe_0.0.1_all.deb"
if sudo test -d "$probe/archives/partial"; then
  sudo rm -f -- "$probe/archives/partial/lock"
  sudo rmdir "$probe/archives/partial"
fi
sudo rmdir "$probe/dpkg-guard" "$probe/archives" "$probe"
rm -- "$work/apt.conf" "$work/dpkg" "$work/linuxsecmonitor-apt-v3-probe_0.0.1_all.deb" \
  "$work/probe.py" "$work/probe.log" "$work/simulation.log" \
  "$work/control-check/control" \
  "$work/pkg/DEBIAN/control" \
  "$work/pkg/usr/share/doc/linuxsecmonitor-apt-v3-probe/README"
rmdir "$work/control-check" \
  "$work/pkg/DEBIAN" "$work/pkg/usr/share/doc/linuxsecmonitor-apt-v3-probe" \
  "$work/pkg/usr/share/doc" "$work/pkg/usr/share" "$work/pkg/usr" "$work/pkg" "$work"
```

If any entry is unexpected or cleanup fails, stop and restore the VM snapshot;
do not broaden cleanup or remove anything outside these directories.

Then exercise read-only modes against known local inputs, without installing a
package or running repository code:

```bash
python3 main.py --diagnostics --json --output kali-host-report.json
python3 -m json.tool kali-host-report.json
python3 main.py
python3 main.py --scan-deb /path/to/already-downloaded-package.deb
python3 main.py --scan-repo /path/to/local-repository
```

Record inventory status/count, vulnerability status (`unsupported` is expected
for Kali), ClamAV signature state, repository static-review status, coverage,
and exit codes. Do not treat `no_detection` as safety proof. Do not run a
scanner-enabled or installation-allowing hook test until the abort-only probe
has established the installed APT's protocol-v3 behavior and the local hook
order. The probe does not establish a universal pre-execution barrier. This
probe section records no real Kali APT transaction validation; see the 2026-11-09
guest verification update.

### Optional live OSV integration tests

Live tests are skipped unless explicitly enabled. They require network access to `api.osv.dev` and verify documented Ubuntu or Debian OSV cases; they are separate from the normal offline suite.

PowerShell:

```powershell
$env:LINUXSECMONITOR_LIVE_OSV = "1"
python -m pytest -m live_osv tests/integration -v

$env:LINUXSECMONITOR_LIVE_DEBIAN_OSV = "1"
python -m pytest -m live_debian_osv tests/integration -v
```

Linux or macOS:

```bash
LINUXSECMONITOR_LIVE_OSV=1 python -m pytest -m live_osv tests/integration -v
LINUXSECMONITOR_LIVE_DEBIAN_OSV=1 python -m pytest -m live_debian_osv tests/integration -v
```

## Local verification status (2026-10-29)

_Historical status recorded 2026-10-29. It is superseded for APT guest
verification by the [Kali guest verification update
(2026-11-09)](#kali-guest-verification-update-2026-11-09-cleanup-completed-2026-11-13); the measured numbers
below are unchanged._

The offline test suite was rerun with Python 3.14.7: **453 passed, 7 skipped
in 18.13s**. Kali-related package inventory, diagnostics, assessment, and CLI
tests passed: **227 passed in 19.75s**. The five opt-in guest tests were
separately collected and skipped; no APT transaction or guest lifecycle
operation ran. Live OSV tests were not run because they require external
requests. A wheel built from the current tracked tree, installed into a fresh
temporary virtual environment, and passed CLI help and `pip check`. Local
Actions YAML parsing succeeded; GitHub Actions was not run.

At the time of this status, real Kali guest verification was blocked here: QEMU
and `qemu-img` are installed, but `/dev/kvm` and a local Kali disk image are
absent. No existing VirtualBox, libvirt, VMware, or container guest frontend was
found. Docker was present, but this account could not access its daemon socket.
No guest was started and no image was downloaded. The later 2026-11-09 Docker
guest verification supersedes this limitation for APT guest validation.

The historical real-APT harness recognizes Kali, Debian, and Ubuntu for
compatibility scenarios; only Kali is a supported platform for this release.
On Kali, it verifies that the transaction report states vulnerability assessment is `unsupported`
and displays that no authoritative provider is configured before prompting.
At the time of this status, this behavior was implemented but unverified in a
Kali guest; it was verified in the isolated Docker Kali guest on 2026-11-09.

### Final focused verification update (2026-10-29; historical)

_Historical record. It predates the 2026-11-09 guest verification; its measured
results are unchanged and are superseded only for APT guest validation by the
[Kali guest verification update
(2026-11-09)](#kali-guest-verification-update-2026-11-09-cleanup-completed-2026-11-13)._

The current local offline run passed **459 tests with 7 skipped in 24.45s**;
the five disposable-guest scenarios and two opt-in live OSV tests did not run.
Focused vulnerability, APT hook/CLI, lifecycle and malware scanner tests passed
**249 in 2.01s**.
Compilation, dependency checks, local workflow YAML parsing, wheel build,
fresh-venv wheel installation and installed CLI help passed. GitHub Actions was
not run. The wheel was built in a temporary copy of tracked files and existing
working edits; no build artifact was left in the project.

The latest harmless package scan on this Kali host completed ClamAV inspection
in **12.191s wall / 12.161s child CPU**, with a completed-child RSS high-water
mark of **989632 KiB** and ClamAV exit 0. Malware status was `no_detection` and
coverage was complete; the overall CLI exited 1 because vulnerability
assessment is unsupported for Kali. An empty-directory ClamAV scan still used
**11.892s wall / 11.875s CPU** and **989064 KiB** RSS high-water. Debug output
showed engine/signature database initialization before inspection. This
establishes substantial local process startup/database cost but does not
quantify or resolve the earlier QEMU TCG timeout. The 120-second scan limit is
unchanged, and timeouts remain `incomplete`.

This host has no `clamd` or `clamdscan`; the implementation therefore retains
one bounded `clamscan` process per `.deb`. A multi-package APT transaction can
pay the signature initialization cost once per archive. No daemon-based reuse
or performance improvement is claimed.

The APT hook prints planned transaction package names and target versions
before scanning, so an unavailable archive can still be identified in the
failure report. The APT approval terminal is captured before dropping the scanner process to
`_apt`; the actual retained-terminal prompt has a 300-second bound. This fixed
the identified privilege-order risk in the implementation and is covered by
unit tests. Approval, cancellation, maintainer-script ordering, and lifecycle
behavior were subsequently **VERIFIED END TO END** in the isolated Docker Kali
guest on 2026-11-09; see
[Kali guest verification update
(2026-11-09)](#kali-guest-verification-update-2026-11-09-cleanup-completed-2026-11-13).
