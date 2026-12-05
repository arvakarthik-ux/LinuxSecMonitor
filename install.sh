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
readonly APT_HOOK="$APT_CONF_DIR/00linuxsecmonitor"
readonly APT_STATE="$STATE_DIR/apt-integration.json"
readonly SERVICE_NAME=linuxsecmonitor-signatures.service
readonly TIMER_NAME=linuxsecmonitor-signatures.timer
readonly SERVICE_SHA256=eb2f00db7a4c218e5fe2ae695d6b88895d20ac46045c6809a98ef4c3690bcf0d
readonly LEGACY_SERVICE_SHA256=20f0e7dc5cf683fb2af05903795bf9c4eac8377300145011a3147b4067b105c0
readonly OLDER_LEGACY_SERVICE_SHA256=40aa5f5c8e187e1ac7a81d72cdb8ba355df7653bfba20ad41b87d39e961e9f2f
readonly TIMER_SHA256=ff9d4be398cbc4373abcb730615598508dd133bc7312d497bf170f8c90c4e39e

die() { printf 'LinuxSecMonitor installer: %s\n' "$*" >&2; exit 1; }
info() { printf 'LinuxSecMonitor installer: %s\n' "$*"; }

run_user_wrapper_integration() {
    local runtime_python=$1 action=$2 output status
    if output=$(cd / && env -u PYTHONPATH -u PYTHONHOME -u VIRTUAL_ENV \
        "$runtime_python" -I -m main --wrapper-integration "$action" 2>&1); then
        [[ -z "$output" ]] || printf '%s\n' "$output"
    else
        status=$?
        [[ -z "$output" ]] || printf '%s\n' "$output" >&2
        return "$status"
    fi
}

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
for tool in git /usr/bin/apt-get /usr/bin/dpkg-deb /usr/bin/clamscan /usr/bin/freshclam /usr/bin/systemctl /usr/bin/install /usr/bin/find /usr/bin/stat /usr/bin/sha256sum /usr/bin/base64 /usr/bin/cmp; do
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
adopt_tmp=
receipt_write_started=0
adoption_receipt_written=0
backup_prepared=0
apt_was_present=0
systemd_was_present=0
deployment_adoption=0
timer_state_captured=0
timer_was_enabled=0
timer_was_active=0
wrapper_attempted=0
activated=0
activation_swap_created=0
finished=0
lock_owned=0
created_dirs=()
wrapper_snapshot="$build_root/wrapper-state"
wrapper_snapshot_ready=0

restore_wrapper_snapshot() {
    (( wrapper_snapshot_ready == 1 )) || return 0
    WRAPPER_SNAPSHOT="$wrapper_snapshot" "$python_path" -I -c '
import json,os,shutil,stat
root=os.environ["WRAPPER_SNAPSHOT"]
manifest=json.load(open(os.path.join(root,"manifest.json"),encoding="utf-8"))
for item in reversed(manifest):
 p=item["path"]
 try: info=os.lstat(p)
 except FileNotFoundError: info=None
 if info is not None:
  if stat.S_ISDIR(info.st_mode):
   if p!=item.get("wrapper_dir"): raise RuntimeError("unexpected directory at wrapper rollback path: "+p)
   if not item["exists"]: os.rmdir(p)
  else: os.unlink(p)
 if not item["exists"]: continue
 if item["kind"]=="directory":
  os.makedirs(p,exist_ok=True); os.chmod(p,item["mode"]); continue
 os.makedirs(os.path.dirname(p),exist_ok=True)
 if item["kind"]=="symlink": os.symlink(item["target"],p)
 elif item["kind"]=="file":
  shutil.copy2(os.path.join(root,item["backup"]),p); os.chmod(p,item["mode"])
 elif item["kind"]!="directory": raise RuntimeError("invalid wrapper snapshot kind")
' || info 'Could not fully restore the invoking user wrapper snapshot; inspect the reported paths.'
}

snapshot_wrapper_state() {
    local status_json=$1
    mkdir -m 0700 -- "$wrapper_snapshot"
    WRAPPER_STATUS="$status_json" WRAPPER_SNAPSHOT="$wrapper_snapshot" "$python_path" -I -c '
import json,os,shutil,stat
status=json.loads(os.environ["WRAPPER_STATUS"]); root=os.environ["WRAPPER_SNAPSHOT"]
paths=[]; wrapper_dir=status.get("wrapper_dir")
if not isinstance(wrapper_dir,str) or not os.path.isabs(wrapper_dir): raise SystemExit("wrapper status has no absolute wrapper directory")
paths.append((wrapper_dir,"directory"))
for entry in status.get("wrappers",[]):
 for key in ("shim_path","path_link"):
  p=entry.get(key)
  if not isinstance(p,str) or not os.path.isabs(p): raise SystemExit("wrapper status contains an invalid path")
  paths.append((p,"entry"))
rc=status.get("rc_file")
if rc is not None:
 if not isinstance(rc,str) or not os.path.isabs(rc): raise SystemExit("wrapper status contains an invalid shell rc path")
 paths.extend(((rc,"entry"),(rc+os.path.splitext(rc)[1]+".linuxsecmonitor.bak","entry")))
manifest=[]; seen=set(); index=0
for p,role in paths:
 if p in seen: continue
 seen.add(p)
 try: st=os.lstat(p)
 except FileNotFoundError:
  manifest.append({"path":p,"exists":False,"kind":"directory" if role=="directory" else "missing","wrapper_dir":wrapper_dir if role=="directory" else None}); continue
 if st.st_uid!=os.geteuid(): raise SystemExit("refusing to snapshot a wrapper path not owned by the invoking user: "+p)
 if stat.S_ISDIR(st.st_mode) and role=="directory":
  manifest.append({"path":p,"exists":True,"kind":"directory","wrapper_dir":wrapper_dir,"mode":stat.S_IMODE(st.st_mode)}); continue
 if stat.S_ISLNK(st.st_mode): item={"path":p,"exists":True,"kind":"symlink","target":os.readlink(p)}
 elif stat.S_ISREG(st.st_mode):
  name="entry-%d"%index; index+=1; shutil.copy2(p,os.path.join(root,name)); os.chmod(os.path.join(root,name),0o600)
  item={"path":p,"exists":True,"kind":"file","backup":name,"mode":stat.S_IMODE(st.st_mode)}
 else: raise SystemExit("refusing to snapshot a non-regular wrapper path: "+p)
 manifest.append(item)
with open(os.path.join(root,"manifest.json"),"w",encoding="utf-8") as f: json.dump(manifest,f)
' || { /usr/bin/rmdir -- "$wrapper_snapshot" 2>/dev/null || true; return 1; }
    chmod 0600 "$wrapper_snapshot/manifest.json"
    wrapper_snapshot_ready=1
}

rollback() {
    local result=$1
    set +e
    if (( result != 0 && finished == 0 )); then
        info 'An installation step failed; rolling back changes made by this run.'
        if (( wrapper_attempted == 1 )); then
            restore_wrapper_snapshot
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
                if (( timer_state_captured == 1 )); then
                    if (( timer_was_enabled == 1 )); then sudo /usr/bin/systemctl enable "$TIMER_NAME" >/dev/null 2>&1 || true
                    else sudo /usr/bin/systemctl disable "$TIMER_NAME" >/dev/null 2>&1 || true; fi
                    if (( timer_was_active == 1 )); then sudo /usr/bin/systemctl start "$TIMER_NAME" >/dev/null 2>&1 || true
                    else sudo /usr/bin/systemctl stop "$TIMER_NAME" >/dev/null 2>&1 || true; fi
                fi
            fi
            if [[ -n "$old_current" ]]; then
                local swap="$RUNTIME_ROOT/.current.rollback.$$"
                if sudo /usr/bin/ln -s -- "$old_current" "$swap"; then
                    sudo /usr/bin/mv -Tf -- "$swap" "$RUNTIME_ROOT/current" || sudo /usr/bin/rm -f -- "$swap"
                fi
            else
                sudo /usr/bin/rm -f -- "$RUNTIME_ROOT/current"
            fi
        fi
        if (( activation_swap_created == 1 )); then
            sudo /usr/bin/rm -f -- "$RUNTIME_ROOT/.current.new.$$" 2>/dev/null || true
            activation_swap_created=0
        fi
        if (( activated == 1 && apt_was_present == 1 && backup_prepared == 1 )); then
            sudo /usr/bin/install -o root -g root -m 0644 -- "$backup_dir/apt-hook" "$APT_HOOK" 2>/dev/null || true
            sudo /usr/bin/install -o root -g root -m 0644 -- "$backup_dir/apt-state" "$APT_STATE" 2>/dev/null || true
        fi
        if [[ -n "$release_dir" && "$release_dir" == "$RUNTIME_ROOT/releases/release-"* ]]; then
            sudo /usr/bin/rm -rf --one-file-system -- "$release_dir" 2>/dev/null || true
        fi
        if [[ -n "$stage_dir" && "$stage_dir" == "$STATE_DIR/.staging."* ]]; then
            sudo /usr/bin/rm -rf --one-file-system -- "$stage_dir" 2>/dev/null || true
        fi
        if (( receipt_write_started == 1 || adoption_receipt_written == 1 )); then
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
    if [[ -n "$adopt_tmp" && "$adopt_tmp" == "$STATE_DIR/.deployment.receipt.adopt."* ]]; then
        sudo /usr/bin/rm -f -- "$adopt_tmp" 2>/dev/null || true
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

if sudo /usr/bin/test -e "$RECEIPT" || sudo /usr/bin/test -L "$RECEIPT"; then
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
    installed_service_hash=$(sudo /usr/bin/sha256sum "/etc/systemd/system/$SERVICE_NAME" | awk '{print $1}') || die 'Could not verify existing signature service.'
    [[ "$installed_service_hash" == "$existing_service_hash" ]] || die 'Existing signature service differs from the ownership receipt; preserving it.'
    [[ "$existing_service_hash" == "$SERVICE_SHA256" || "$existing_service_hash" == "$LEGACY_SERVICE_SHA256" || "$existing_service_hash" == "$OLDER_LEGACY_SERVICE_SHA256" ]] || die 'Existing signature service hash is not an explicitly trusted version; preserving it.'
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
    [[ -z $(sudo /usr/bin/find "$RUNTIME_ROOT" -maxdepth 1 -type l -name current ! -uid 0 -print -quit) ]] || die 'Protected runtime current symlink is not root-owned.'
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
    old_runtime_unsafe_link=$(sudo /usr/bin/find "$old_current" -xdev -type l ! -uid 0 -print -quit)
    [[ -z "$old_runtime_unsafe_link" ]] || die "Active runtime contains a non-root-owned symlink: $old_runtime_unsafe_link"
    while IFS= read -r -d '' old_link; do
        old_link_target=$(sudo /usr/bin/readlink -f -- "$old_link") || die "Active runtime contains a dangling symlink: $old_link"
        old_target_info=$(sudo /usr/bin/stat -c '%u:%a' "$old_link_target") || die "Could not validate active runtime symlink: $old_link"
        [[ "$old_target_info" == 0:* ]] || die "Active runtime symlink targets a non-root-owned path: $old_link"
        old_target_mode=${old_target_info#*:}
        (( (8#$old_target_mode & 022) == 0 )) || die "Active runtime symlink targets a writable path: $old_link"
        old_target_component=${old_link_target%/*}
        [[ -n "$old_target_component" ]] || old_target_component=/
        while [[ -n "$old_target_component" ]]; do
            old_component_info=$(sudo /usr/bin/stat -c '%u:%a' "$old_target_component") || die "Could not validate active runtime symlink target parent: $old_link"
            [[ "${old_component_info%%:*}" == 0 ]] || die "Active runtime symlink target parent is not root-owned: $old_link"
            old_component_mode=${old_component_info#*:}
            (( (8#$old_component_mode & 022) == 0 )) || die "Active runtime symlink target parent is writable: $old_link"
            [[ "$old_target_component" == / ]] && break
            old_target_component=${old_target_component%/*}
            [[ -n "$old_target_component" ]] || old_target_component=/
        done
    done < <(sudo /usr/bin/find "$old_current" -xdev -type l -print0)
elif (( apt_was_present == 1 )); then
    die 'Deployment receipt exists but the active runtime symlink is missing.'
fi

receipt_present=0
if sudo /usr/bin/test -e "$RECEIPT" || sudo /usr/bin/test -L "$RECEIPT"; then receipt_present=1; fi
if (( receipt_present == 0 )); then
    deployment_artifacts=0
    for artifact in "$RUNTIME_ROOT/current" "$APT_HOOK" "$APT_STATE" "/etc/systemd/system/$SERVICE_NAME" "/etc/systemd/system/$TIMER_NAME"; do
        if sudo /usr/bin/test -e "$artifact" || sudo /usr/bin/test -L "$artifact"; then deployment_artifacts=1; fi
    done
    if (( deployment_artifacts == 1 )); then
        (( apt_was_present == 0 )) || die 'Cannot adopt a partial deployment when an APT state record already exists.'
        sudo /usr/bin/test -L "$RUNTIME_ROOT/current" || die 'Adoption refused: active release symlink is missing or not a symlink.'
        [[ "$old_current" == "$RUNTIME_ROOT/releases/"* ]] || die 'Adoption refused: active release resolves outside the releases directory.'
        marker_info=$(sudo /usr/bin/stat -c '%F:%u:%a' "$old_marker") || die 'Adoption refused: cannot inspect release marker.'
        [[ "$marker_info" == 'regular file:0:600' ]] || die 'Adoption refused: release marker must be a root-owned regular mode-600 file.'
        marker_fields=$(RELEASE_MARKER="$old_record" ACTIVE_RELEASE="$old_current" REPO_ROOT="$repo_root" "$python_path" -I -c '
import os,runpy
validate=runpy.run_path(os.path.join(os.environ["REPO_ROOT"],"scanner/deployment_adoption.py"))["validate_release_marker"]
version,digest=validate(os.environ["RELEASE_MARKER"],os.environ["ACTIVE_RELEASE"])
print(version); print(digest)
') || die 'Adoption refused: release marker is malformed or inconsistent.'
        mapfile -t marker_values <<<"$marker_fields"
        [[ ${#marker_values[@]} == 2 ]] || die 'Adoption refused: release marker did not validate.'
        existing_version=${marker_values[0]}
        existing_wheel_hash=${marker_values[1]}
        old_runtime_unsafe=$(sudo /usr/bin/find "$old_current" -xdev \( -type f -o -type d \) \( ! -uid 0 -o -perm /022 \) -print -quit) || die 'Adoption refused: runtime ownership scan failed.'
        [[ -z "$old_runtime_unsafe" ]] || die "Adoption refused: runtime contains non-root-owned or group/other-writable path: $old_runtime_unsafe"
        sudo /usr/bin/test -f "$APT_HOOK" && sudo /usr/bin/test ! -L "$APT_HOOK" || die 'Adoption refused: APT hook must be a regular file.'
        sudo /usr/bin/test -f "$APT_STATE" && sudo /usr/bin/test ! -L "$APT_STATE" || die 'Adoption refused: APT integration state must be a regular file.'
        [[ $(sudo /usr/bin/stat -c '%F:%u:%a' "$APT_HOOK") == 'regular file:0:644' ]] || die 'Adoption refused: APT hook must be a root-owned mode-644 file.'
        [[ $(sudo /usr/bin/stat -c '%F:%u:%a' "$APT_STATE") == 'regular file:0:644' ]] || die 'Adoption refused: APT integration state must be a root-owned mode-644 file.'
        [[ $(sudo /usr/bin/stat -c '%s' "$APT_HOOK") -le 16384 ]] || die 'Adoption refused: APT hook exceeds the validation size limit.'
        [[ $(sudo /usr/bin/stat -c '%s' "$APT_STATE") -le 16384 ]] || die 'Adoption refused: APT state exceeds the validation size limit.'
        apt_hook_b64=$(sudo /usr/bin/base64 -w0 -- "$APT_HOOK") || die 'Adoption refused: APT hook cannot be read.'
        apt_state_b64=$(sudo /usr/bin/base64 -w0 -- "$APT_STATE") || die 'Adoption refused: APT state cannot be read.'
        apt_hook_hash=$(sudo /usr/bin/sha256sum "$APT_HOOK" | awk '{print $1}') || die 'Adoption refused: APT hook checksum could not be calculated.'
        expected_python="$RUNTIME_ROOT/current/venv/bin/python"
        APT_HOOK_B64="$apt_hook_b64" APT_STATE_B64="$apt_state_b64" EXPECTED_PYTHON="$expected_python" REPO_ROOT="$repo_root" "$python_path" -I -c '
import base64,os,runpy
validate=runpy.run_path(os.path.join(os.environ["REPO_ROOT"],"scanner/deployment_adoption.py"))["validate_apt_artifacts"]
validate(base64.b64decode(os.environ["APT_HOOK_B64"],validate=True),base64.b64decode(os.environ["APT_STATE_B64"],validate=True),os.environ["EXPECTED_PYTHON"])
' || die 'Adoption refused: APT state schema, hook checksum, interpreter, or hook content validation failed.'
        for unit in "$SERVICE_NAME" "$TIMER_NAME"; do
            unit_path="/etc/systemd/system/$unit"
            sudo /usr/bin/test -f "$unit_path" && sudo /usr/bin/test ! -L "$unit_path" || die "Adoption refused: systemd unit must be a regular file: $unit"
            [[ $(sudo /usr/bin/stat -c '%F:%u:%a' "$unit_path") == 'regular file:0:644' ]] || die "Adoption refused: systemd unit must be root-owned mode 644: $unit"
        done
        adopted_service_hash=$(sudo /usr/bin/sha256sum "/etc/systemd/system/$SERVICE_NAME" | awk '{print $1}') || die 'Adoption refused: signature service checksum could not be calculated.'
        [[ "$adopted_service_hash" == "$SERVICE_SHA256" || "$adopted_service_hash" == "$LEGACY_SERVICE_SHA256" || "$adopted_service_hash" == "$OLDER_LEGACY_SERVICE_SHA256" ]] || die 'Adoption refused: signature service hash differs from reviewed LinuxSecMonitor units.'
        sudo /usr/bin/test "$(sudo /usr/bin/sha256sum "/etc/systemd/system/$TIMER_NAME" | awk '{print $1}')" = "$TIMER_SHA256" || die 'Adoption refused: signature timer hash differs from reviewed LinuxSecMonitor unit.'
        sudo /usr/bin/systemctl is-enabled --quiet "$TIMER_NAME" || die 'Adoption refused: signature timer is not enabled.'
        sudo /usr/bin/systemctl is-active --quiet "$TIMER_NAME" || die 'Adoption refused: signature timer is not active.'
        deployment_adoption=1
        apt_was_present=1
        systemd_was_present=1
        existing_release=$old_current
        existing_service_hash=$SERVICE_SHA256
        existing_timer_hash=$TIMER_SHA256
    fi
fi
if sudo /usr/bin/test -e "/etc/systemd/system/$SERVICE_NAME" && (( systemd_was_present == 0 )); then die 'An unrelated signature service already occupies the LinuxSecMonitor unit path; preserving it.'; fi
if sudo /usr/bin/test -e "/etc/systemd/system/$TIMER_NAME" && (( systemd_was_present == 0 )); then die 'An unrelated signature timer already occupies the LinuxSecMonitor unit path; preserving it.'; fi

sudo /usr/bin/mkdir -- "$STATE_DIR/.install.lock" 2>/dev/null || die 'Another installer is active or a stale install lock needs administrator review.'
lock_owned=1
backup_dir="$STATE_DIR/.rollback.$$"
sudo /usr/bin/install -d -o root -g root -m 0700 -- "$backup_dir"
if (( apt_was_present == 1 )); then
    if (( deployment_adoption == 1 )); then
        printf 'format=1\nversion=%s\nwheel_sha256=%s\nrelease=%s\nservice_sha256=%s\ntimer_sha256=%s\n' \
            "$existing_version" "$existing_wheel_hash" "$old_current" "$SERVICE_SHA256" "$TIMER_SHA256" >"$build_root/adopted.receipt"
    else
        sudo /usr/bin/install -o root -g root -m 0600 -- "$RECEIPT" "$backup_dir/deployment.receipt"
    fi
    sudo /usr/bin/install -o root -g root -m 0644 -- "$APT_HOOK" "$backup_dir/apt-hook"
    sudo /usr/bin/install -o root -g root -m 0644 -- "$APT_STATE" "$backup_dir/apt-state"
    sudo /usr/bin/install -o root -g root -m 0644 -- "/etc/systemd/system/$SERVICE_NAME" "$backup_dir/$SERVICE_NAME"
    sudo /usr/bin/install -o root -g root -m 0644 -- "/etc/systemd/system/$TIMER_NAME" "$backup_dir/$TIMER_NAME"
    if sudo /usr/bin/systemctl is-enabled --quiet "$TIMER_NAME"; then timer_was_enabled=1; fi
    if sudo /usr/bin/systemctl is-active --quiet "$TIMER_NAME"; then timer_was_active=1; fi
    timer_state_captured=1
    if (( deployment_adoption == 1 )); then
        adopt_tmp="$STATE_DIR/.deployment.receipt.adopt.$$"
        sudo /usr/bin/install -o root -g root -m 0600 -- "$build_root/adopted.receipt" "$adopt_tmp"
        sudo /usr/bin/ln -- "$adopt_tmp" "$RECEIPT" || die 'Adoption refused: deployment receipt appeared concurrently; preserving existing state.'
        sudo /usr/bin/rm -- "$adopt_tmp"
        [[ $(sudo /usr/bin/stat -c '%F:%u:%a' "$RECEIPT") == 'regular file:0:600' ]] || die 'Adoption failed: generated deployment receipt has unsafe ownership or mode.'
        sudo /usr/bin/cmp -s -- "$RECEIPT" "$build_root/adopted.receipt" || die 'Adoption failed: generated deployment receipt did not validate.'
        sudo /usr/bin/install -o root -g root -m 0600 -- "$RECEIPT" "$backup_dir/deployment.receipt"
        adoption_receipt_written=1
    fi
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
activated=1
sudo /usr/bin/ln -s -- "$release_dir" "$swap"
activation_swap_created=1
sudo /usr/bin/mv -Tf -- "$swap" "$RUNTIME_ROOT/current"
activation_swap_created=0

wrapper_status_before=$(cd / && env -u PYTHONPATH -u PYTHONHOME -u VIRTUAL_ENV "$RUNTIME_ROOT/current/venv/bin/python" -I -m main --wrapper-integration status --json) || die 'Could not inspect current user wrapper state before deployment.'
snapshot_wrapper_state "$wrapper_status_before" || die 'Could not safely snapshot current user wrapper state.'
wrapper_attempted=1
run_user_wrapper_integration "$RUNTIME_ROOT/current/venv/bin/python" install || die 'Git wrapper installation failed.'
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
