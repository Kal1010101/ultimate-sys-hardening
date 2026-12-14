#!/bin/bash
# After a module runs, its menu tag must read [enable ]. On Arch (Omarchy)
# five modules ran and still showed [disable]:
#   - 20: cc and c++ are symlinks, and the probe read the link's own mode (777)
#   - 9:  the tag was a fixed "off" unless UH_SUID_SCAN=1
#   - 11: the package ships no cron job, so nothing was scheduled at all
#   - 12: CUPS/Avahi are socket-activated, so a stopped service came back
#   - 13: with no AppArmor or SELinux tools the module skips; that is N/A
#
# Every system tool is a stub or lives in a scratch directory. Needs no root.
source "${REPO_ROOT:-/repo}/tests/lib/assert.sh"
REPO="${REPO_ROOT:-/repo}"

W="${TMPDIR:-/tmp}/uh_menutags_$$"; rm -rf "$W"; mkdir -p "$W/bin" "$W/units"
trap 'rm -rf "$W"' EXIT

# $1 = shell run after every lib is sourced. PATH is set afterwards on
# purpose: lib/core.sh prepends the system PATH while it is being sourced.
run() {
    bash -c "set -uo pipefail
        source '$REPO/lib/core.sh'; source '$REPO/lib/platform.sh'
        source '$REPO/lib/modules.sh'; source '$REPO/lib/cis.sh'; source '$REPO/lib/menu.sh'
        LOG_FILE='$W/run.log'; DRY_RUN=false; SKIP_BACKUP=false; BACKUP_DIR='$W'
        $1" 2>&1
}

# --- 20: a compiler reached through a symlink --------------------------------
ln -sf "$(command -v stat)" "$W/bin/stat"
printf '#!/bin/sh\n' > "$W/bin/gcc"; ln -sf gcc "$W/bin/cc"
chmod 700 "$W/bin/gcc"
out=$(run "PATH='$W/bin'; module_probe_state compiler")
[[ "$out" == on ]] && pass_msg "compiler: a 700 gcc behind a cc symlink reads on" \
    || fail "compiler: expected on with gcc 700 behind cc -> gcc, got '$out'"
chmod 755 "$W/bin/gcc"
out=$(run "PATH='$W/bin'; module_probe_state compiler")
[[ "$out" == off ]] && pass_msg "compiler: a 755 gcc still reads off" \
    || fail "compiler: expected off with gcc 755, got '$out'"

# --- 9: the tag comes from the module's own SUID inventory -------------------
inv="$W/suid_sgid_original_perms.txt"
touch "$W/stripped"; chmod 755 "$W/stripped"
printf '%s\n%s 4755\n' "# uh-suid-inventory v2" "$W/stripped" > "$inv"
out=$(run "SUID_BACKUP_FILE='$inv'; module_probe_state suid")
[[ "$out" == on ]] && pass_msg "suid: a recorded SUID file that is now stripped reads on" \
    || fail "suid: expected on after the module stripped a recorded file, got '$out'"
if chmod 4755 "$W/stripped" 2>/dev/null && [[ "$(stat -c %a "$W/stripped")" == 4755 ]]; then
    out=$(run "SUID_BACKUP_FILE='$inv'; module_probe_state suid")
    [[ "$out" == off ]] && pass_msg "suid: once SUID is back (reverted), it reads off" \
        || fail "suid: expected off after the SUID bit came back, got '$out'"
else
    skip "suid: this filesystem will not set SUID on a scratch file"
fi
printf '%s\n' "# uh-suid-inventory v2" > "$inv"
out=$(run "SUID_BACKUP_FILE='$inv'; module_probe_state suid")
[[ "$out" == off ]] && pass_msg "suid: an inventory with nothing stripped reads off" \
    || fail "suid: expected off for an empty inventory, got '$out'"
# Omarchy, v2.9.2: only safe-listed SUID files were left, so the module
# stripped nothing, and the files v2.9.1 stripped were in no inventory. The
# host was hardened but the tag read off.
touch "$W/safe"
if chmod 4755 "$W/safe" "$W/stripped" 2>/dev/null && [[ "$(stat -c %a "$W/safe")" == 4755 ]]; then
    printf '%s\n%s 4755\n' "# uh-suid-inventory v2" "$W/safe" > "$inv"
    out=$(run "UH_SUID_SAFELIST=('$W/safe'); SUID_BACKUP_FILE='$inv'; module_probe_state suid")
    [[ "$out" == on ]] && pass_msg "suid: an inventory with only safe-listed SUID files reads on" \
        || fail "suid: expected on when nothing outside the safe list had SUID, got '$out'"
    chmod 755 "$W/safe"   # a safe-listed file an older safe list stripped
    printf '%s\n%s 4755\n%s 4755\n' "# uh-suid-inventory v2" "$W/safe" "$W/stripped" > "$inv"
    out=$(run "UH_SUID_SAFELIST=('$W/safe'); SUID_BACKUP_FILE='$inv'; module_probe_state suid")
    [[ "$out" == off ]] && pass_msg "suid: a recorded file outside the safe list that still has SUID reads off" \
        || fail "suid: expected off while a non-safe-listed file keeps SUID, got '$out'"
else
    skip "suid: this filesystem will not set SUID on a scratch file"
fi

# --- 11: a timer where the package ships no schedule -------------------------
stubs_rk="
    UH_RKHUNTER_UNIT_DIR='$W/units'
    _has_systemd() { return 0; }
    rkhunter() { :; }
    rkhunter_package_schedule_exists() { return 1; }
    systemctl() { echo \"\$*\" >> '$W/systemctl.calls'; [[ \"\$*\" != 'enable --now ultimate-hardening-rkhunter.timer' || ! -f '$W/enable.fails' ]]; }"
: > "$W/systemctl.calls"
out=$(run "$stubs_rk; install_rkhunter_timer && echo INSTALLED; module_probe_state rkhunter")
assert_output_contains "$out" '^INSTALLED$' "rkhunter: the timer installs where the package has no schedule"
assert_file_contains "$W/units/ultimate-hardening-rkhunter.service" '^ExecStart=.* --check --cronjob' "rkhunter: the service runs the scan non-interactively"
assert_file_contains "$W/units/ultimate-hardening-rkhunter.timer" '^OnCalendar=daily$' "rkhunter: the timer is daily"
assert_file_contains "$W/systemctl.calls" '^enable --now ultimate-hardening-rkhunter.timer$' "rkhunter: the timer is enabled and started"
assert_output_contains "$out" '^on$' "rkhunter: with the timer in place the tag reads on"

out=$(run "$stubs_rk; remove_rkhunter_timer; module_probe_state rkhunter")
assert_file_absent "$W/units/ultimate-hardening-rkhunter.timer"   "rkhunter: revert removes the timer"
assert_file_absent "$W/units/ultimate-hardening-rkhunter.service" "rkhunter: and its service"
assert_file_contains "$W/systemctl.calls" '^disable --now ultimate-hardening-rkhunter.timer$' "rkhunter: revert stops the timer first"
assert_output_contains "$out" '^off$' "rkhunter: after revert the tag reads off"

touch "$W/enable.fails"
out=$(run "$stubs_rk; install_rkhunter_timer || echo FAILED")
assert_output_contains "$out" '^FAILED$' "rkhunter: a timer systemd will not enable is reported as failed"
assert_file_absent "$W/units/ultimate-hardening-rkhunter.timer" "rkhunter: and is not left behind half-installed"
rm -f "$W/enable.fails"

# --- 12: socket and path triggers are stopped with the service ---------------
mkdir -p "$W/svc"; : > "$W/calls"; rm -f "$W/disabled_services.txt"
touch "$W/svc/cups.service.active" "$W/svc/cups.socket.active" "$W/svc/cups.path.enabled"
run "
    UH_UNNEEDED_SERVICES=(cups); UH_KEEP_PRINTING=false
    BACKUP_GENESIS_DIR='$W/genesis'
    create_backup_dir() { :; }; count_fix() { :; }
    _has_systemd() { return 0; }
    systemctl() { [[ \"\$1 \$2 \$3\" == 'show -p TriggeredBy' ]] && echo 'cups.socket cups.path'; return 0; }
    is_service_active()  { local u=\$1; [[ \$u == *.* ]] || u=\$u.service; [[ -f '$W/svc/'\$u.active ]]; }
    is_service_enabled() { local u=\$1; [[ \$u == *.* ]] || u=\$u.service; [[ -f '$W/svc/'\$u.enabled ]]; }
    stop_service() { echo \"STOP \$1\" >> '$W/calls'; }
    apply_disable_services" >/dev/null
assert_file_contains "$W/calls" '^STOP cups.socket$' "services: the active socket is stopped"
assert_file_contains "$W/calls" '^STOP cups.path$'   "services: the path unit enabled at boot is disabled"
[[ "$(head -1 "$W/calls")" != "STOP cups" ]] && pass_msg "services: triggers stop before the service" \
    || fail "services: the service was stopped before its triggers"
assert_file_contains "$W/disabled_services.txt" '^cups.socket$' "services: the socket is recorded, so revert turns it back on"
assert_file_contains "$W/disabled_services.txt" '^cups$'        "services: and the service itself"

# --- 12: printing and Bluetooth can be kept ----------------------------------
# $1 = settings and answers; services cups, bluetooth and avahi-daemon run.
run_services() {
    rm -rf "$W/svc" "$W/genesis"; mkdir -p "$W/svc"; : > "$W/calls"; rm -f "$W/disabled_services.txt"
    touch "$W/svc/cups.service.active" "$W/svc/bluetooth.service.active" "$W/svc/avahi-daemon.service.active"
    run "
        UH_UNNEEDED_SERVICES=(avahi-daemon cups cups-browsed bluetooth)
        BACKUP_GENESIS_DIR='$W/genesis'; AUTO_MODE=false
        create_backup_dir() { :; }; count_fix() { :; }
        _has_systemd() { return 0; }
        systemctl() { return 0; }
        is_service_active()  { local u=\$1; [[ \$u == *.* ]] || u=\$u.service; [[ -f '$W/svc/'\$u.active ]]; }
        is_service_enabled() { return 1; }
        stop_service() { echo \"STOP \$1\" >> '$W/calls'; local u=\$1; [[ \$u == *.* ]] || u=\$u.service; rm -f '$W/svc/'\$u.active; }
        $1
        apply_disable_services >/dev/null
        disabled_services_state"
}

out=$(run_services "confirm() { [[ \$1 == *printing* ]]; }")
assert_file_not_contains "$W/calls" '^STOP cups$'   "services: answering yes for printing leaves cups running"
assert_file_contains "$W/calls" '^STOP bluetooth$'  "services: answering no for Bluetooth turns it off"
assert_file_contains "$W/calls" '^STOP avahi-daemon$' "services: the rest of the list is still turned off"
assert_file_contains "$W/genesis/services_kept.txt" '^cups$' "services: the kept choice is recorded"
assert_output_contains "$out" '^on$' "services: with printing kept, the tag reads on"

out=$(run_services "confirm() { echo ASKED >> '$W/calls'; return 0; }; UH_KEEP_PRINTING=false; UH_KEEP_BLUETOOTH=true")
assert_file_contains "$W/calls" '^STOP cups$' "services: UH_KEEP_PRINTING=false turns printing off"
assert_file_not_contains "$W/calls" '^STOP bluetooth$' "services: UH_KEEP_BLUETOOTH=true keeps Bluetooth"
assert_file_not_contains "$W/calls" '^ASKED$' "services: with both settings given, nothing is asked"
assert_output_contains "$out" '^on$' "services: the tag honours the settings"

out=$(run_services "confirm() { echo ASKED >> '$W/calls'; return 0; }; AUTO_MODE=true")
assert_file_contains "$W/calls" '^STOP cups$'      "services: auto-mode with no setting turns printing off, as before"
assert_file_contains "$W/calls" '^STOP bluetooth$' "services: and Bluetooth"
assert_file_not_contains "$W/calls" '^ASKED$' "services: auto-mode never asks"
assert_file_absent "$W/genesis/services_kept.txt" "services: nothing kept, nothing recorded"

out=$(run_services "UH_KEEP_PRINTING=maybe; UH_KEEP_BLUETOOTH=false")
assert_file_contains "$W/calls" '^STOP cups$' "services: a value other than true/false turns printing off"

# --- 13: no MAC framework tools is N/A, not a permanent [disable] ------------
rm -f "$W/bin/aa-status" "$W/bin/sestatus"
out=$(run "PATH='$W/bin'; is_linux() { return 0; }; module_applicable apparmor && echo yes || echo no")
[[ "$out" == no ]] && pass_msg "apparmor: no aa-status and no sestatus is N/A" \
    || fail "apparmor: expected not applicable without MAC tools, got '$out'"
printf '#!/bin/sh\n' > "$W/bin/aa-status"; chmod 755 "$W/bin/aa-status"
out=$(run "PATH='$W/bin'; is_linux() { return 0; }; module_applicable apparmor && echo yes || echo no")
[[ "$out" == yes ]] && pass_msg "apparmor: with aa-status present the module applies" \
    || fail "apparmor: expected applicable with aa-status, got '$out'"

finish
