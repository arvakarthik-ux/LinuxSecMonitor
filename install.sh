#!/usr/bin/env bash
# Build as the invoking user; privileged operations install only a validated wheel.
set -Eeuo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
export PIP_DISABLE_PIP_VERSION_CHECK=1

readonly RUNTIME_ROOT=/opt/linuxsecmonitor
readonly STATE_DIR=/var/lib/linuxsecmonitor
readonly APT_CONF_DIR=/etc/apt/apt.conf.d
readonly RECEIPT="$STATE_DIR/deployment.receipt"
readonly SERVICE_NAME=linuxsecmonitor-signatures.service
readonly TIMER_NAME=linuxsecmonitor-signatures.timer
readonly SERVICE_SHA256=40aa5f5c8e187e1ac7a81d72cdb8ba355df7653bfba20ad41b87d39e961e9f2f
readonly TIMER_SHA256=ff9d4be398cbc4373abcb730615598508dd133bc7312d497bf170f8c90c4e39e

die() { printf 'LinuxSecMonitor installer: %s\n' "$*" >&2; exit 1; }
info() { printf 'LinuxSecMonitor installer: %s\n' "$*"; }

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
cd -- "$repo_root"

[[ $(id -u) -ne 0 ]] || die 'Run ./install.sh as a normal user; it will request administrator authorization after building and validating the wheel.'
[[ -r /etc/os-release ]] || die 'Cannot identify the operating system.'
os_id=$(awk -F= '$1 == "ID" {gsub(/"/, "", $2); print $2; exit}' /etc/os-release)
case "$os_id" in kali|debian|ubuntu) ;; *) die "Unsupported distribution: ${os_id:-unknown}. Supported: Kali, Debian, Ubuntu." ;; esac
architecture=$(/usr/bin/dpkg --print-architecture 2>/dev/null) || die 'dpkg architecture detection is unavailable.'

python=${PYTHON:-/usr/bin/python3}
[[ "$python" == /* && -x "$python" ]] || die 'PYTHON must name an absolute executable path.'
python_path=$(/usr/bin/readlink -f -- "$python") || die 'Could not resolve the selected Python interpreter.'
[[ -x "$python_path" && -f "$python_path" ]] || die 'The selected Python interpreter is not a regular executable.'
/usr/bin/grep -aFq 'LinuxSecMonitor managed wrapper v1' "$python_path" && die 'PYTHON points to a LinuxSecMonitor command wrapper; choose a trusted system interpreter.'
component="$python_path"
while :; do
    component_info=$(/usr/bin/stat -c '%u:%a' "$component") || die "Could not validate Python path component: $component"
    [[ "$component_info" == 0:* ]] || die "Python runtime component is not root-owned: $component"
    component_mode=${component_info#*:}
    (( (8#$component_mode & 022) == 0 )) || die "Python runtime component is writable by group or other users: $component"
    [[ "$component" == / ]] && break
    component=${component%/*}
    [[ -n "$component" ]] || component=/
done
"$python_path" - <<'PY'
import sys
if sys.version_info < (3, 11):
    raise SystemExit("Python 3.11 or newer is required")
PY
"$python_path" -m venv --help >/dev/null 2>&1 || die 'Python venv support is required.'
for tool in git /usr/bin/apt-get /usr/bin/dpkg-deb /usr/bin/clamscan /usr/bin/freshclam /usr/bin/systemctl /usr/bin/install /usr/bin/find /usr/bin/stat /usr/bin/sha256sum; do
    if [[ "$tool" == git ]]; then command -v git >/dev/null || die 'Git is required.'
    else [[ -x "$tool" ]] || die "Required tool is missing: $tool"
    fi
done
command -v sudo >/dev/null || die 'sudo is required to install the protected runtime and system integrations.'

info "Detected $os_id / $architecture and Python $($python_path -c 'import platform; print(platform.python_version())')."
info 'This installs /opt/linuxsecmonitor, registers the APT hook, installs user Git wrappers, and enables a weekly root-controlled freshclam timer.'
info 'The checkout build backend and source are executed only as this normal user. Administrator operations install a validated wheel into a new protected release.'
[[ -t 0 ]] || die 'A real interactive terminal is required for installation authorization.'
read -r -p 'Type exactly INSTALL to build and deploy LinuxSecMonitor: ' answer
[[ "$answer" == INSTALL ]] || die 'Installation cancelled.'

build_root=$(mktemp -d "${TMPDIR:-/tmp}/linuxsecmonitor-build.XXXXXXXX")
stage_dir=
release_dir=
old_current=
backup_dir=
receipt_write_started=0
backup_prepared=0
apt_was_present=0
systemd_was_present=0
wrapper_attempted=0
activated=0
finished=0
lock_owned=0
created_dirs=()

rollback() {
    local result=$1
    set +e
    if (( result != 0 && finished == 0 )); then
        info 'An installation step failed; rolling back changes made by this run.'
        if (( wrapper_attempted == 1 )); then
            if [[ -n "$old_current" && -x "$old_current/venv/bin/python" ]]; then
                (cd / && env -u PYTHONPATH -u PYTHONHOME -u VIRTUAL_ENV "$old_current/venv/bin/python" -I -m main --wrapper-integration install >/dev/null 2>&1) || true
            else
                (cd / && env -u PYTHONPATH -u PYTHONHOME -u VIRTUAL_ENV "$release_dir/venv/bin/python" -I -m main --wrapper-integration uninstall >/dev/null 2>&1) || true
            fi
        fi
        if (( activated == 1 )); then
            if (( apt_was_present == 0 )); then
                (cd / && sudo /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root PYTHONNOUSERSITE=1 "$release_dir/venv/bin/linuxsecmonitor" --apt-integration uninstall >/dev/null 2>&1) || true
            fi
            if (( systemd_was_present == 0 )); then
                sudo /usr/bin/systemctl disable --now "$TIMER_NAME" >/dev/null 2>&1 || true
                sudo /usr/bin/rm -f -- "/etc/systemd/system/$SERVICE_NAME" "/etc/systemd/system/$TIMER_NAME"
                sudo /usr/bin/systemctl daemon-reload >/dev/null 2>&1 || true
            elif (( backup_prepared == 1 )); then
                sudo /usr/bin/install -o root -g root -m 0644 -- "$backup_dir/$SERVICE_NAME" "/etc/systemd/system/$SERVICE_NAME" || true
                sudo /usr/bin/install -o root -g root -m 0644 -- "$backup_dir/$TIMER_NAME" "/etc/systemd/system/$TIMER_NAME" || true
                sudo /usr/bin/systemctl daemon-reload >/dev/null 2>&1 || true
            fi
            if [[ -n "$old_current" ]]; then
                local swap="$RUNTIME_ROOT/.current.rollback.$$"
                sudo /usr/bin/ln -s -- "$old_current" "$swap" && sudo /usr/bin/mv -Tf -- "$swap" "$RUNTIME_ROOT/current" || true
            else
                sudo /usr/bin/rm -f -- "$RUNTIME_ROOT/current"
            fi
        fi
        if [[ -n "$release_dir" && "$release_dir" == "$RUNTIME_ROOT/releases/release-"* ]]; then
            sudo /usr/bin/rm -rf --one-file-system -- "$release_dir" 2>/dev/null || true
        fi
        if [[ -n "$stage_dir" && "$stage_dir" == "$STATE_DIR/.staging."* ]]; then
            sudo /usr/bin/rm -rf --one-file-system -- "$stage_dir" 2>/dev/null || true
        fi
        if (( receipt_write_started == 1 )); then
            if (( apt_was_present == 1 )) && [[ -n "$backup_dir" && -f "$backup_dir/deployment.receipt" ]]; then
                sudo /usr/bin/install -o root -g root -m 0600 -- "$backup_dir/deployment.receipt" "$RECEIPT" 2>/dev/null || true
            else
                sudo /usr/bin/rm -f -- "$RECEIPT" 2>/dev/null || true
            fi
        fi
        if [[ -n "$backup_dir" && "$backup_dir" == "$STATE_DIR/.rollback."* ]]; then
            sudo /usr/bin/rm -rf --one-file-system -- "$backup_dir" 2>/dev/null || true
        fi
        for (( index=${#created_dirs[@]}-1; index>=0; index-- )); do
            sudo /usr/bin/rmdir -- "${created_dirs[index]}" 2>/dev/null || true
        done
    fi
    if (( lock_owned == 1 )); then
        sudo /usr/bin/rmdir -- "$STATE_DIR/.install.lock" 2>/dev/null || true
        lock_owned=0
    fi
    rm -rf -- "$build_root"
    exit "$result"
}
on_exit() {
    local result=$?
    trap - EXIT
    rollback "$result"
}
trap on_exit EXIT

wheel_info=$(env -u PYTHONPATH -u PYTHONHOME -u VIRTUAL_ENV \
    "$python_path" -m scanner.deployment build-wheel \
    "$repo_root" "$build_root/wheels" --python "$python_path") \
    || die 'Isolated wheel build or pinned build dependency validation failed.'
wheel=$(WHEEL_INFO="$wheel_info" "$python_path" -c 'import json,os; x=json.loads(os.environ["WHEEL_INFO"]); print(x["path"])')
wheel_file=${wheel##*/}
[[ "$wheel_file" =~ ^[A-Za-z0-9_.+-]+\.whl$ ]] || die 'Generated wheel filename is not safe to stage.'
version=$(WHEEL_INFO="$wheel_info" "$python_path" -c 'import json,os; x=json.loads(os.environ["WHEEL_INFO"]); print(x["version"])')
wheel_hash=$(WHEEL_INFO="$wheel_info" "$python_path" -c 'import json,os; x=json.loads(os.environ["WHEEL_INFO"]); print(x["sha256"])')
[[ "$version" =~ ^[A-Za-z0-9][A-Za-z0-9.+!_-]{0,127}$ && "$wheel_hash" =~ ^[0-9a-f]{64}$ ]] || die 'Validated wheel metadata is not safe to use in runtime paths.'

for unit in "$SERVICE_NAME" "$TIMER_NAME"; do
    unit_source="$repo_root/systemd/$unit"
    [[ -f "$unit_source" && ! -L "$unit_source" ]] || die "Expected regular, non-symlink systemd unit: $unit"
    /usr/bin/install -m 0600 -- "$unit_source" "$build_root/$unit"
done
[[ $(sha256sum "$build_root/$SERVICE_NAME" | awk '{print $1}') == "$SERVICE_SHA256" ]] || die 'Signature service differs from the reviewed built-in unit; refusing privileged installation.'
[[ $(sha256sum "$build_root/$TIMER_NAME" | awk '{print $1}') == "$TIMER_SHA256" ]] || die 'Signature timer differs from the reviewed built-in unit; refusing privileged installation.'

info 'Wheel validated. Requesting administrator authorization for deployment.'
sudo -v || die 'Administrator authorization was not granted.'

validate_root_directory() {
    local path=$1 owner_mode owner mode
    sudo /usr/bin/test -d "$path" && sudo /usr/bin/test ! -L "$path" || die "System directory is missing or symlinked: $path"
    owner_mode=$(sudo /usr/bin/stat -c '%u:%a' "$path") || die "Could not inspect system directory: $path"
    owner=${owner_mode%%:*}
    mode=${owner_mode#*:}
    [[ "$owner" == 0 ]] || die "System directory is not root-owned: $path"
    (( (8#$mode & 022) == 0 )) || die "System directory is group/other writable: $path"
}
for system_directory in / /opt /var /var/lib /var/cache /var/log /etc /etc/apt /etc/apt/apt.conf.d /etc/systemd /etc/systemd/system; do
    validate_root_directory "$system_directory"
done

if sudo /usr/bin/test -e "$RECEIPT"; then
    sudo /usr/bin/test -f "$RECEIPT" && sudo /usr/bin/test ! -L "$RECEIPT" || die 'Existing deployment receipt is not a regular file.'
    sudo /usr/bin/test "$(sudo /usr/bin/stat -c %u:%a "$RECEIPT")" = '0:600' || die 'Existing deployment receipt is not root-owned mode 600.'
    grep -Fxq 'format=1' < <(sudo /usr/bin/cat -- "$RECEIPT") || die 'Existing deployment receipt format is unsupported.'
    apt_was_present=1
    systemd_was_present=1
    existing_service_hash=$(sudo /usr/bin/awk -F= '$1 == "service_sha256" {print $2; exit}' "$RECEIPT")
    existing_timer_hash=$(sudo /usr/bin/awk -F= '$1 == "timer_sha256" {print $2; exit}' "$RECEIPT")
    existing_release=$(sudo /usr/bin/awk -F= '$1 == "release" {print substr($0, length($1)+2); exit}' "$RECEIPT")
    [[ "$existing_service_hash" =~ ^[0-9a-f]{64}$ && "$existing_timer_hash" =~ ^[0-9a-f]{64}$ ]] || die 'Existing deployment unit hashes are malformed.'
    [[ "$existing_release" == "$RUNTIME_ROOT/releases/release-"* && "$existing_release" != *'..'* ]] || die 'Existing deployment release path is invalid.'
    sudo /usr/bin/test -d "$existing_release" && sudo /usr/bin/test ! -L "$existing_release" || die 'Recorded release is missing or unsafe.'
    for unit in "/etc/systemd/system/$SERVICE_NAME" "/etc/systemd/system/$TIMER_NAME"; do
        sudo /usr/bin/test -f "$unit" && sudo /usr/bin/test ! -L "$unit" || die "Recorded systemd unit is missing or unsafe: $unit"
        sudo /usr/bin/test "$(sudo /usr/bin/stat -c %u:%a "$unit")" = '0:644' || die "Recorded systemd unit has unsafe ownership or mode: $unit"
    done
    sudo /usr/bin/test "$(sudo /usr/bin/sha256sum "/etc/systemd/system/$SERVICE_NAME" | awk '{print $1}')" = "$existing_service_hash" || die 'Existing signature service differs from the ownership receipt; preserving it.'
    sudo /usr/bin/test "$(sudo /usr/bin/sha256sum "/etc/systemd/system/$TIMER_NAME" | awk '{print $1}')" = "$existing_timer_hash" || die 'Existing signature timer differs from the ownership receipt; preserving it.'
fi

for path in /opt/linuxsecmonitor /opt/linuxsecmonitor/releases "$STATE_DIR" /var/cache/linuxsecmonitor /var/log/linuxsecmonitor /etc/linuxsecmonitor; do
    expected_mode=755
    install_mode=0755
    if [[ "$path" == /var/cache/linuxsecmonitor ]]; then
        expected_mode=1777
        install_mode=1777
    fi
    if sudo /usr/bin/test -e "$path"; then
        sudo /usr/bin/test -d "$path" && sudo /usr/bin/test ! -L "$path" || die "Protected directory path is occupied unsafely: $path"
        sudo /usr/bin/test "$(sudo /usr/bin/stat -c %u:%a "$path")" = "0:$expected_mode" || die "Protected directory has unexpected ownership or mode: $path"
    else
        sudo /usr/bin/install -d -o root -g root -m "$install_mode" -- "$path"
        created_dirs+=("$path")
    fi
done
if sudo /usr/bin/test -e "$RUNTIME_ROOT/current"; then
    sudo /usr/bin/test -L "$RUNTIME_ROOT/current" || die 'Protected runtime current path is not a symlink.'
    old_current=$(sudo /usr/bin/readlink -f -- "$RUNTIME_ROOT/current")
    [[ "$old_current" == "$RUNTIME_ROOT/releases/release-"* ]] || die 'Current runtime target is outside the owned releases directory.'
    if (( apt_was_present == 1 )); then [[ "$old_current" == "$existing_release" ]] || die 'Current runtime does not match the deployment receipt.'; fi
    sudo /usr/bin/test -d "$old_current" && sudo /usr/bin/test ! -L "$old_current" || die 'Active runtime target is missing or unsafe.'
    sudo /usr/bin/test "$(sudo /usr/bin/stat -c %u:%a "$old_current")" = '0:755' || die 'Active runtime directory ownership or mode is unsafe.'
    old_marker="$old_current/.linuxsecmonitor-release"
    sudo /usr/bin/test -f "$old_marker" && sudo /usr/bin/test ! -L "$old_marker" || die 'Active runtime ownership receipt is missing or unsafe.'
    sudo /usr/bin/test "$(sudo /usr/bin/stat -c %u:%a "$old_marker")" = '0:600' || die 'Active runtime ownership receipt has unsafe ownership or mode.'
    old_record=$(sudo /usr/bin/cat -- "$old_marker")
    grep -Fxq 'format=1' <<<"$old_record" && grep -Fxq "release=$old_current" <<<"$old_record" || die 'Active runtime ownership receipt does not match its path.'
    old_runtime_unsafe=$(sudo /usr/bin/find "$old_current" -xdev \( -type f -o -type d \) \( ! -uid 0 -o -perm /022 \) -print -quit)
    [[ -z "$old_runtime_unsafe" ]] || die "Active runtime contains a writable or non-root-owned path: $old_runtime_unsafe"
    while IFS= read -r -d '' old_link; do
        old_link_target=$(sudo /usr/bin/readlink -f -- "$old_link") || die "Active runtime contains a dangling symlink: $old_link"
        old_target_info=$(sudo /usr/bin/stat -c '%u:%a' "$old_link_target") || die "Could not validate active runtime symlink: $old_link"
        [[ "$old_target_info" == 0:* ]] || die "Active runtime symlink targets a non-root-owned path: $old_link"
        old_target_mode=${old_target_info#*:}
        (( (8#$old_target_mode & 022) == 0 )) || die "Active runtime symlink targets a writable path: $old_link"
    done < <(sudo /usr/bin/find "$old_current" -xdev -type l -print0)
elif (( apt_was_present == 1 )); then
    die 'Deployment receipt exists but the active runtime symlink is missing.'
fi
if sudo /usr/bin/test -e "/etc/systemd/system/$SERVICE_NAME" && (( systemd_was_present == 0 )); then die 'An unrelated signature service already occupies the LinuxSecMonitor unit path.'; fi
if sudo /usr/bin/test -e "/etc/systemd/system/$TIMER_NAME" && (( systemd_was_present == 0 )); then die 'An unrelated signature timer already occupies the LinuxSecMonitor unit path.'; fi

sudo /usr/bin/mkdir -- "$STATE_DIR/.install.lock" 2>/dev/null || die 'Another installer is active or a stale install lock needs administrator review.'
lock_owned=1
backup_dir="$STATE_DIR/.rollback.$$"
sudo /usr/bin/install -d -o root -g root -m 0700 -- "$backup_dir"
if (( apt_was_present == 1 )); then
    sudo /usr/bin/install -o root -g root -m 0600 -- "$RECEIPT" "$backup_dir/deployment.receipt"
    sudo /usr/bin/install -o root -g root -m 0644 -- "/etc/systemd/system/$SERVICE_NAME" "$backup_dir/$SERVICE_NAME"
    sudo /usr/bin/install -o root -g root -m 0644 -- "/etc/systemd/system/$TIMER_NAME" "$backup_dir/$TIMER_NAME"
    backup_prepared=1
fi
stage_dir=$(sudo /usr/bin/mktemp -d "$STATE_DIR/.staging.XXXXXXXX")
sudo /usr/bin/install -o root -g root -m 0600 -- "$wheel" "$stage_dir/$wheel_file"
sudo /usr/bin/test "$(sudo /usr/bin/sha256sum "$stage_dir/$wheel_file" | awk '{print $1}')" = "$wheel_hash" || die 'Staged wheel hash does not match the validated wheel.'
for unit in "$SERVICE_NAME" "$TIMER_NAME"; do
    sudo /usr/bin/install -o root -g root -m 0600 -- "$build_root/$unit" "$stage_dir/$unit"
done
sudo /usr/bin/test "$(sudo /usr/bin/sha256sum "$stage_dir/$SERVICE_NAME" | awk '{print $1}')" = "$SERVICE_SHA256" || die 'Root-staged signature service failed its content check.'
sudo /usr/bin/test "$(sudo /usr/bin/sha256sum "$stage_dir/$TIMER_NAME" | awk '{print $1}')" = "$TIMER_SHA256" || die 'Root-staged signature timer failed its content check.'

release_dir="$RUNTIME_ROOT/releases/release-$version-$wheel_hash-$(date -u +%Y%m%dT%H%M%SZ)-$$"
sudo /usr/bin/install -d -o root -g root -m 0755 -- "$release_dir"
(cd / && sudo /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root PYTHONNOUSERSITE=1 "$python_path" -I -m venv "$release_dir/venv") || die 'Could not create the protected runtime virtual environment.'
(cd / && sudo /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root PYTHONNOUSERSITE=1 "$release_dir/venv/bin/python" -I -m pip install --no-deps --no-index "$stage_dir/$wheel_file" >/dev/null) || die 'Validated wheel installation failed.'
sudo /usr/bin/find "$release_dir" -xdev -type d -exec /usr/bin/chmod 0755 -- {} +
sudo /usr/bin/find "$release_dir" -xdev -type f -perm /111 -exec /usr/bin/chmod 0755 -- {} +
sudo /usr/bin/find "$release_dir" -xdev -type f ! -perm /111 -exec /usr/bin/chmod 0644 -- {} +
sudo /usr/bin/install -o root -g root -m 0600 /dev/null "$release_dir/.linuxsecmonitor-release"
printf 'format=1\nversion=%s\nwheel_sha256=%s\nrelease=%s\n' "$version" "$wheel_hash" "$release_dir" >"$build_root/release.receipt"
sudo /usr/bin/install -o root -g root -m 0600 -- "$build_root/release.receipt" "$release_dir/.linuxsecmonitor-release"
unsafe=$(sudo /usr/bin/find "$release_dir" -xdev \( -type f -o -type d \) \( ! -uid 0 -o -perm /022 \) -print -quit)
[[ -z "$unsafe" ]] || die "Protected runtime contains an unsafe owner or mode: $unsafe"
unsafe_directory=$(sudo /usr/bin/find "$release_dir" -xdev -type d ! -perm -0555 -print -quit)
[[ -z "$unsafe_directory" ]] || die "Protected runtime contains a directory unavailable for user traversal: $unsafe_directory"
unsafe_file=$(sudo /usr/bin/find "$release_dir" -xdev -type f ! -name .linuxsecmonitor-release ! -perm -0444 -print -quit)
[[ -z "$unsafe_file" ]] || die "Protected runtime contains a file unavailable for user reading: $unsafe_file"
runtime_cli_mode=$(sudo /usr/bin/stat -c '%a' "$release_dir/venv/bin/linuxsecmonitor") || die 'Protected LinuxSecMonitor CLI is missing.'
[[ "$runtime_cli_mode" == 755 ]] || die "Protected LinuxSecMonitor CLI has unexpected permissions: $runtime_cli_mode"
(cd / && sudo /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root PYTHONNOUSERSITE=1 "$release_dir/venv/bin/python" -I -m main --doctor --json) >"$build_root/doctor.json" || die 'Installed runtime diagnostics failed.'

swap="$RUNTIME_ROOT/.current.new.$$"
sudo /usr/bin/ln -s -- "$release_dir" "$swap"
sudo /usr/bin/mv -Tf -- "$swap" "$RUNTIME_ROOT/current"
activated=1

wrapper_attempted=1
(cd / && env -u PYTHONPATH -u PYTHONHOME -u VIRTUAL_ENV "$RUNTIME_ROOT/current/venv/bin/python" -I -m main --wrapper-integration install >/dev/null) || die 'Git wrapper installation failed.'
export PATH="$HOME/.local/bin:$PATH"
(cd / && env -u PYTHONPATH -u PYTHONHOME -u VIRTUAL_ENV "$RUNTIME_ROOT/current/venv/bin/python" -I -m main --wrapper-integration status --json) | grep -Eq '"via_wrapper": true' || die 'Git wrapper PATH verification failed; open a new shell or repair PATH.'

(cd / && sudo /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root PYTHONNOUSERSITE=1 "$RUNTIME_ROOT/current/venv/bin/python" -I -m main --apt-integration install >/dev/null) || die 'APT hook installation or effective-order verification failed.'
sudo /usr/bin/install -o root -g root -m 0644 -- "$stage_dir/$SERVICE_NAME" "/etc/systemd/system/$SERVICE_NAME"
sudo /usr/bin/install -o root -g root -m 0644 -- "$stage_dir/$TIMER_NAME" "/etc/systemd/system/$TIMER_NAME"
sudo /usr/bin/test "$(sudo /usr/bin/sha256sum "/etc/systemd/system/$SERVICE_NAME" | awk '{print $1}')" = "$SERVICE_SHA256" || die 'Installed signature service failed its content check.'
sudo /usr/bin/test "$(sudo /usr/bin/sha256sum "/etc/systemd/system/$TIMER_NAME" | awk '{print $1}')" = "$TIMER_SHA256" || die 'Installed signature timer failed its content check.'
sudo /usr/bin/systemctl daemon-reload
sudo /usr/bin/systemctl enable --now "$TIMER_NAME" || die 'Signature update timer could not be enabled.'
(cd / && env -u PYTHONPATH -u PYTHONHOME -u VIRTUAL_ENV "$RUNTIME_ROOT/current/venv/bin/python" -I -m main --apt-integration status) | grep -Eq 'APT integration: enabled' || die 'APT hook status verification failed.'

printf 'format=1\nversion=%s\nwheel_sha256=%s\nrelease=%s\nservice_sha256=%s\ntimer_sha256=%s\n' \
    "$version" "$wheel_hash" "$release_dir" "$SERVICE_SHA256" "$TIMER_SHA256" >"$build_root/deployment.receipt"
receipt_write_started=1
sudo /usr/bin/install -o root -g root -m 0600 -- "$build_root/deployment.receipt" "$RECEIPT"
finished=1
lock_owned=0
sudo /usr/bin/rmdir -- "$STATE_DIR/.install.lock" || info 'Installation succeeded, but the lock directory could not be removed; inspect it before another install.'
sudo /usr/bin/rm -rf --one-file-system -- "$stage_dir" || info 'Installation succeeded, but the private wheel staging directory could not be removed.'
stage_dir=
sudo /usr/bin/rm -rf --one-file-system -- "$backup_dir" || info 'Installation succeeded, but the private rollback backup could not be removed.'
backup_dir=
info 'Installation complete.'
info "Distribution/architecture: $os_id / $architecture"
info "Protected runtime: $release_dir (active via $RUNTIME_ROOT/current)"
info "Installed wheel: $wheel_file (version $version; SHA-256 $wheel_hash)"
info 'APT hook: enabled and order-checked; Git wrapper: installed; signature timer: enabled weekly.'
info "Run $RUNTIME_ROOT/current/venv/bin/linuxsecmonitor --doctor for status."
trap - EXIT
rm -rf -- "$build_root"
