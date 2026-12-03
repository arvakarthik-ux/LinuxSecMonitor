#!/usr/bin/env bash
# Remove only files proven to belong to a LinuxSecMonitor installation.
set -Eeuo pipefail
umask 077

readonly RUNTIME_ROOT=/opt/linuxsecmonitor
readonly STATE_DIR=/var/lib/linuxsecmonitor
readonly RECEIPT="$STATE_DIR/deployment.receipt"
readonly SERVICE_NAME=linuxsecmonitor-signatures.service
readonly TIMER_NAME=linuxsecmonitor-signatures.timer
die() { printf 'LinuxSecMonitor uninstaller: %s\n' "$*" >&2; exit 1; }

[[ $(id -u) -ne 0 ]] || die 'Run ./uninstall.sh as a normal user; it will request administrator authorization after verifying ownership receipts.'
command -v sudo >/dev/null || die 'sudo is required.'
sudo -v || die 'Administrator authorization was not granted.'
sudo /usr/bin/test -e "$RECEIPT" || die 'No deployment receipt exists; refusing to guess which files are owned.'
sudo /usr/bin/test -f "$RECEIPT" && sudo /usr/bin/test ! -L "$RECEIPT" || die 'Deployment receipt is not a regular file.'
sudo /usr/bin/test "$(sudo /usr/bin/stat -c %u:%a "$RECEIPT")" = '0:600' || die 'Deployment receipt is not root-owned mode 600.'

validate_root_directory() {
    local path=$1 owner_mode owner mode
    sudo /usr/bin/test -d "$path" && sudo /usr/bin/test ! -L "$path" || die "System directory is missing or symlinked: $path"
    owner_mode=$(sudo /usr/bin/stat -c '%u:%a' "$path") || die "Could not inspect system directory: $path"
    owner=${owner_mode%%:*}
    mode=${owner_mode#*:}
    [[ "$owner" == 0 ]] || die "System directory is not root-owned: $path"
    (( (8#$mode & 022) == 0 )) || die "System directory is group/other writable: $path"
}
for system_directory in / /opt /opt/linuxsecmonitor /opt/linuxsecmonitor/releases /var /var/lib /var/lib/linuxsecmonitor /etc /etc/systemd /etc/systemd/system; do
    validate_root_directory "$system_directory"
done
receipt=$(sudo /usr/bin/cat -- "$RECEIPT")
grep -Fxq 'format=1' <<<"$receipt" || die 'Unsupported deployment receipt format.'
release=$(awk -F= '$1 == "release" {print substr($0, length($1)+2); exit}' <<<"$receipt")
service_hash=$(awk -F= '$1 == "service_sha256" {print $2; exit}' <<<"$receipt")
timer_hash=$(awk -F= '$1 == "timer_sha256" {print $2; exit}' <<<"$receipt")
[[ "$release" == "$RUNTIME_ROOT/releases/release-"* && "$release" != *'..'* ]] || die 'Receipt release path is outside the protected runtime.'
[[ "$service_hash" =~ ^[0-9a-f]{64}$ && "$timer_hash" =~ ^[0-9a-f]{64}$ ]] || die 'Receipt unit hashes are malformed.'
sudo /usr/bin/test -d "$release" && sudo /usr/bin/test ! -L "$release" || die 'Receipt runtime is missing or not a real directory.'
sudo /usr/bin/test "$(sudo /usr/bin/stat -c %u "$release")" = 0 || die 'Runtime is not root-owned.'

# Validate all top-level destructive targets before touching wrappers or hooks.
sudo /usr/bin/test -L "$RUNTIME_ROOT/current" || die 'Active runtime symlink is missing; preserving all integrations.'
current=$(sudo /usr/bin/readlink -f -- "$RUNTIME_ROOT/current") || die 'Active runtime target cannot be resolved.'
[[ "$current" == "$release" ]] || die 'Active runtime differs from the ownership receipt; preserving all integrations.'
service_path="/etc/systemd/system/$SERVICE_NAME"
timer_path="/etc/systemd/system/$TIMER_NAME"
sudo /usr/bin/test -f "$service_path" && sudo /usr/bin/test ! -L "$service_path" || die 'Signature service is missing or not a regular file; preserving all integrations.'
sudo /usr/bin/test -f "$timer_path" && sudo /usr/bin/test ! -L "$timer_path" || die 'Signature timer is missing or not a regular file; preserving all integrations.'
sudo /usr/bin/test "$(sudo /usr/bin/stat -c %u:%a "$service_path")" = '0:644' || die 'Signature service ownership/mode is unsafe; preserving it.'
sudo /usr/bin/test "$(sudo /usr/bin/stat -c %u:%a "$timer_path")" = '0:644' || die 'Signature timer ownership/mode is unsafe; preserving it.'
sudo /usr/bin/test "$(sudo /usr/bin/sha256sum "$service_path" | awk '{print $1}')" = "$service_hash" || die 'Signature service differs from its ownership receipt; preserving it.'
sudo /usr/bin/test "$(sudo /usr/bin/sha256sum "$timer_path" | awk '{print $1}')" = "$timer_hash" || die 'Signature timer differs from its ownership receipt; preserving it.'
[[ -t 0 ]] || die 'A real interactive terminal is required for uninstallation.'
read -r -p 'Type exactly UNINSTALL to remove the verified LinuxSecMonitor integrations: ' answer
[[ "$answer" == UNINSTALL ]] || die 'Uninstallation cancelled; no integrations were changed.'

if [[ -x "$RUNTIME_ROOT/current/venv/bin/linuxsecmonitor" ]]; then
    "$RUNTIME_ROOT/current/venv/bin/linuxsecmonitor" --wrapper-integration uninstall || die 'User wrapper removal failed; system integrations were preserved.'
    sudo /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root "$RUNTIME_ROOT/current/venv/bin/linuxsecmonitor" --apt-integration uninstall || die 'APT hook ownership validation failed; system integrations were preserved.'
fi

sudo /usr/bin/systemctl disable --now "$TIMER_NAME" >/dev/null 2>&1 || die 'Could not stop and disable the signature timer; preserving its unit files and runtime.'
sudo /usr/bin/rm -f -- "$service_path" "$timer_path"
sudo /usr/bin/systemctl daemon-reload

sudo /usr/bin/rm -- "$RUNTIME_ROOT/current"
preserved=0
while IFS= read -r -d '' owned_release; do
    marker="$owned_release/.linuxsecmonitor-release"
    if ! sudo /usr/bin/test -f "$marker" || sudo /usr/bin/test -L "$marker"; then
        printf 'Preserving unreceipted runtime directory: %s\n' "$owned_release" >&2
        preserved=1
        continue
    fi
    sudo /usr/bin/test "$(sudo /usr/bin/stat -c %u:%a "$owned_release")" = '0:755' || die "Runtime directory ownership/mode is unsafe: $owned_release"
    sudo /usr/bin/test "$(sudo /usr/bin/stat -c %u:%a "$marker")" = '0:600' || die "Runtime receipt ownership/mode is unsafe: $marker"
    release_record=$(sudo /usr/bin/cat -- "$marker")
    grep -Fxq 'format=1' <<<"$release_record" || die "Runtime receipt format is invalid: $marker"
    grep -Fxq "release=$owned_release" <<<"$release_record" || die "Runtime receipt path mismatch: $marker"
    marker_version=$(awk -F= '$1 == "version" {print $2; exit}' <<<"$release_record")
    marker_hash=$(awk -F= '$1 == "wheel_sha256" {print $2; exit}' <<<"$release_record")
    [[ "$marker_version" =~ ^[A-Za-z0-9][A-Za-z0-9.+!_-]{0,127}$ && "$marker_hash" =~ ^[0-9a-f]{64}$ ]] || die "Runtime receipt metadata is malformed: $marker"
    unsafe=$(sudo /usr/bin/find "$owned_release" -xdev \( -type f -o -type d \) \( ! -uid 0 -o -perm /022 \) -print -quit)
    [[ -z "$unsafe" ]] || die "Refusing to remove runtime with unsafe owner or mode: $unsafe"
    while IFS= read -r -d '' link; do
        target=$(sudo /usr/bin/readlink -f -- "$link") || die "Refusing dangling runtime symlink: $link"
        target_info=$(sudo /usr/bin/stat -c %u:%a "$target") || die "Cannot validate runtime symlink target: $link"
        [[ "$target_info" == 0:* ]] || die "Refusing runtime symlink to non-root-owned target: $link"
        target_mode=${target_info#*:}
        (( (8#$target_mode & 022) == 0 )) || die "Refusing runtime symlink to writable target: $link"
    done < <(sudo /usr/bin/find "$owned_release" -xdev -type l -print0)
    sudo /usr/bin/rm -rf --one-file-system -- "$owned_release"
done < <(sudo /usr/bin/find "$RUNTIME_ROOT/releases" -mindepth 1 -maxdepth 1 -type d -name 'release-*' -print0 2>/dev/null)
sudo /usr/bin/rm -- "$RECEIPT"
sudo /usr/bin/rmdir --ignore-fail-on-non-empty "$RUNTIME_ROOT/releases" "$RUNTIME_ROOT" "$STATE_DIR" /var/cache/linuxsecmonitor /var/log/linuxsecmonitor 2>/dev/null || true
if (( preserved == 1 )); then
    printf 'LinuxSecMonitor integrations removed. Unreceipted runtime directories and user data were preserved for review.\n'
else
    printf 'LinuxSecMonitor integrations and receipted runtimes removed. User reports, policy, allowlist, and APT cache archives were preserved.\n'
fi
