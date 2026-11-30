#!/bin/bash
# =============================================================================
#  lib/cis.sh — CIS-aligned compliance checks and revert logic
#
#  run_cis_checks populates the globals that reporting consumes:
#    CHECKS_PASSED     integer
#    CHECKS_FAILED     integer
#    CHECKS_UNCHECKED  integer
#    CHECK_RESULTS     array of "label|state|detail", state true, false or
#                      unchecked (a paid tier's waiver register adds waived)
#    CIS_SCORE         integer percentage
#
#  "unchecked" only happens without root: a check whose answer is in a file
#  or command only root can read says so instead of failing. It counts in
#  neither CHECKS_PASSED nor CHECKS_FAILED, so it cannot move the score.
#
#  Checks are strictly read-only. Nothing here modifies the system.
#
#  A failed check's "detail" text has a suggested fix appended by
#  _cis_remediation_hint() before it's ever stored, so the fix travels
#  everywhere the detail column already goes — the terminal summary and the
#  Pro/Enterprise HTML report table — without changing the CHECK_RESULTS
#  "label|passed|detail" format anything downstream already parses.
# =============================================================================

CHECKS_PASSED=0
CHECKS_FAILED=0
CHECKS_UNCHECKED=0
CIS_SCORE=0
declare -a CHECK_RESULTS=()

_cis_running_as_root() { [[ "$(_uh_euid)" -eq 0 ]]; }

# Maps a check's label back to the hardening module that governs it.
# Echoes a module key (matching MOD_KEYS in lib/menu.sh) or "" when no
# module owns that check.
#
# This is the SINGLE source of truth for the label -> module relationship.
# Both the remediation hints below and the menu's [enable ]/[disable] state
# indicators read from it, so the fix a failed check suggests and the module
# the menu shows as needing attention can never disagree.
cis_check_module() {
    local label="$1"
    case "$label" in
        *"separate partition"*)   echo "" ;;   # not fixable by any module
        "/tmp mounted "*)         echo "" ;;   # mount options: no module sets them
        "No audit events lost")   echo "" ;;   # load, not a setting: re-running module 7 does not clear it
        *"filesystems blacklisted"*|*"protocols blacklisted"*) echo "protocols" ;;
        *"sshd_config present"*)  echo "ssh" ;;
        *"SSH"*)                  echo "ssh" ;;
        *"auditd is running"*)    echo "audit" ;;
        *"fail2ban is running"*)  echo "fail2ban" ;;
        *"Firewall is active"*)   echo "firewall" ;;
        *"ASLR"*|*"IP forwarding"*|*"SYN cookies"*|*"Kernel log restricted"*|*"Kernel pointers"*|*"SUID core dumps"*)
                                  echo "kernel" ;;
        *"Password max age"*)     echo "password" ;;
        *"permissions are"*)      echo "perms" ;;
        *"Mandatory access control"*|*"AppArmor is enforcing"*|*"SELinux is enforcing"*)
                                  echo "apparmor" ;;
        *)                        echo "" ;;
    esac
}

# Where a check's requirement comes from: cis (a CIS Benchmark control), stig
# (a DISA STIG control CIS does not have) or hardening (this tool's own
# choice). Every scored check counts the same in the score, so the reports say
# which of them are not CIS. A check not listed is hardening.
cis_check_source() {
    case "$1" in
        "SSH password authentication disabled"|"sshd_config present"|"fail2ban is running"|"No audit events lost")
                                  echo "hardening" ;;
        "Kernel log restricted to root"|"Kernel pointers hidden")
                                  echo "stig" ;;
        *"separate partition"*|"/tmp mounted "*|"SSH "*|"auditd is running"|"Firewall is active"|\
        "ASLR fully enabled"|"IP forwarding disabled"|"TCP SYN cookies enabled"|"SUID core dumps disabled"|\
        "Password max age"*|*"permissions are"*|*"is enforcing"|*" blacklisted")
                                  echo "cis" ;;
        *)                        echo "hardening" ;;
    esac
}

# Module key -> "module N (Name)", for remediation text.
_cis_module_hint_text() {
    case "$1" in
        ssh)      echo "run module 2 (SSH hardening)" ;;
        firewall) echo "run module 3 (Firewall)" ;;
        fail2ban) echo "run module 4 (Fail2Ban)" ;;
        perms)    echo "run module 5 (File permissions)" ;;
        kernel)   echo "run module 6 (Kernel & network)" ;;
        audit)    echo "run module 7 (Audit daemon)" ;;
        password) echo "run module 8 (Password policy)" ;;
        apparmor) echo "run module 13 (AppArmor / SELinux)" ;;
        protocols) echo "run module 19 (Unused kernel modules)" ;;
        *)        echo "" ;;
    esac
}

# Best effort by design — a check that maps to no module, or whose failure
# genuinely isn't fixable by re-running one (like disk partitioning), just
# gets no suggestion appended.
_cis_remediation_hint() {
    local label="$1"
    case "$label" in
        *"separate partition"*)
            echo "Not automated — separate partitions are an OS-install-time decision, not something a running system can safely repartition"
            return 0 ;;
        "/tmp mounted "*)
            echo "Not automated — add nodev,nosuid,noexec to the /tmp line in /etc/fstab (or Options= in a tmp.mount drop-in), then remount /tmp"
            return 0 ;;
        "No audit events lost")
            echo "Not automated — a busy host needs a bigger buffer: UH_AUDIT_BACKLOG=32768 and run module 7 again; events lost at boot, before auditd starts, need audit_backlog_limit=8192 on the kernel command line. The count resets at reboot or with auditctl --reset-lost"
            return 0 ;;
        *"sshd_config present"*)
            echo "Suggested fix: install/reinstall openssh-server, then run module 2 (SSH hardening)"
            return 0 ;;
    esac
    local mod; mod=$(cis_check_module "$label")
    [[ -z "$mod" ]] && { echo ""; return 0; }
    local text; text=$(_cis_module_hint_text "$mod")
    [[ -z "$text" ]] && { echo ""; return 0; }
    echo "Suggested fix: ${text}"
}

# When UH_QUIET_CHECKS is true, checks still populate CHECKS_PASSED /
# CHECKS_FAILED / CHECK_RESULTS / CIS_SCORE but print and log nothing. The
# interactive menu uses this to derive each module's [enable ]/[disable]
# state from real compliance data without spamming the screen or the log
# file on every redraw.
record_check() {
    local label="$1" passed="$2" detail="${3:-}"
    # One result is one line everywhere it goes: the state DB export reads
    # rows line by line, and a newline in a detail would forge a row there.
    label=${label//[$'\n\r']/ }; detail=${detail//[$'\n\r']/ }
    if [[ "$passed" == "unchecked" ]]; then
        CHECK_RESULTS+=("${label}|unchecked|${detail}")
        bump CHECKS_UNCHECKED
        [[ "${UH_QUIET_CHECKS:-false}" == true ]] || log_info "  $label — not checked: $detail"
        return 0
    fi
    # Waived: out of the score, kept in the results with the reason. The
    # modern profile waives the password-age check this way.
    if [[ "$passed" == "waived" ]]; then
        CHECK_RESULTS+=("${label}|waived|${detail}")
        [[ "${UH_QUIET_CHECKS:-false}" == true ]] || log_info "  $label — waived: $detail"
        return 0
    fi
    if [[ "$passed" != "true" ]]; then
        local hint; hint=$(_cis_remediation_hint "$label")
        [[ -n "$hint" ]] && detail="${detail} — ${hint}"
    fi
    CHECK_RESULTS+=("${label}|${passed}|${detail}")
    if [[ "$passed" == "true" ]]; then
        bump CHECKS_PASSED
        [[ "${UH_QUIET_CHECKS:-false}" == true ]] || log_success "  $label"
    else
        bump CHECKS_FAILED
        [[ "${UH_QUIET_CHECKS:-false}" == true ]] || log_warning "  $label — $detail"
    fi
}

# The per-mount options of /tmp, comma separated; empty when /tmp is not its
# own mount. From mountinfo, not `mount` output: there the mount point is its
# own field (5) with spaces escaped as \040, so a user's FUSE mount named
# "x on /tmp type tmpfs (noexec)" cannot pose as /tmp and pass the checks.
# The last line wins, as the last mount on a path is the one in use.
: "${UH_MOUNTINFO:=/proc/self/mountinfo}"
_tmp_mount_options() {
    [[ -r "$UH_MOUNTINFO" ]] || return 0
    awk '$5 == "/tmp" { o = $6 } END { print o }' "$UH_MOUNTINFO"
}

run_cis_checks() {
    [[ "${UH_QUIET_CHECKS:-false}" == true ]] || log_cis "Running CIS-aligned compliance checks (read-only)"
    CHECKS_PASSED=0
    CHECKS_FAILED=0
    CHECKS_UNCHECKED=0
    CHECK_RESULTS=()

    # -- Filesystem separation -------------------------------------------------
    # `mount | grep -q` is unsafe under `set -o pipefail`, which every tier
    # sets: grep -q exits on its first match, mount takes SIGPIPE on its next
    # write and exits 141, and pipefail reports 141 for the whole pipeline —
    # so a matched partition reads as unmounted. It only stays hidden while
    # mount's output fits the pipe buffer. Capture once, match against the
    # string. (Same failure class as the virsh checks in the KVM lab harness.)
    local _mounts; _mounts=$(mount 2>/dev/null || true)
    for part in /home /tmp /var /var/log /var/tmp; do
        if grep -qE "on ${part} " <<< "$_mounts"; then
            record_check "$part is a separate partition" "true"
        else
            record_check "$part is a separate partition" "false" "Not a separate mount point"
        fi
    done

    # /tmp mount options, CIS 1.1.2.1.2-4 (nodev, nosuid, noexec). They apply
    # only to /tmp as its own mount; without one, the partition check above
    # already says so, and a "not checked" line would wrongly ask for root.
    # On a container or Kubernetes host a missing noexec is waived: container
    # tools and installers run programs from /tmp.
    if is_linux; then
        local tmp_opts; tmp_opts=$(_tmp_mount_options)
        if [[ -n "$tmp_opts" ]]; then
            local opt runtime_why=""
            for opt in nodev nosuid noexec; do
                if [[ ",${tmp_opts}," == *",${opt},"* ]]; then
                    record_check "/tmp mounted ${opt}" "true"
                elif [[ "$opt" == noexec ]] && declare -F container_runtime_reasons >/dev/null \
                     && runtime_why=$(container_runtime_reasons | paste -sd ';' - | sed 's/;/; /g') && [[ -n "$runtime_why" ]]; then
                    record_check "/tmp mounted ${opt}" "waived" "container or Kubernetes host (${runtime_why}): noexec on /tmp breaks tools that run programs from it"
                else
                    record_check "/tmp mounted ${opt}" "false" "Mounted with: ${tmp_opts}"
                fi
            done
        fi
    fi

    # -- SSH -------------------------------------------------------------------
    local cfg="/etc/ssh/sshd_config"
    if [[ -f "$cfg" ]]; then
        local ssh_expect=(
            "PermitRootLogin:no:SSH root login disabled"
            "PasswordAuthentication:no:SSH password authentication disabled"
            "X11Forwarding:no:SSH X11 forwarding disabled"
            "PermitEmptyPasswords:no:SSH empty passwords rejected"
            "MaxAuthTries:3:SSH MaxAuthTries is 3 or fewer"
        )
        # What sshd enforces (sshd -T): first value wins, Include drop-ins and
        # defaults count. Empty where sshd cannot report; the file is read then.
        local ssh_effective=""
        [[ -r "$cfg" ]] && ssh_effective=$(_sshd_effective_settings)
        for spec in "${ssh_expect[@]}"; do
            local key="${spec%%:*}"; local rest="${spec#*:}"
            local want="${rest%%:*}"; local label="${rest#*:}"
            # Mode 600 on Fedora and RHEL: unreadable without root, and every
            # setting would otherwise read as unset and fail.
            if [[ ! -r "$cfg" ]]; then
                record_check "$label" "unchecked" "$cfg can only be read as root"
                continue
            fi
            local actual
            if [[ -n "$ssh_effective" ]]; then
                actual=$(_sshd_setting "$ssh_effective" "${key,,}")
            else
                # sshd keeps the first value it reads, so head -1, not tail -1.
                actual=$(grep -iE "^[[:space:]]*${key}[[:space:]]" "$cfg" 2>/dev/null | head -1 | awk '{print $2}' || true)
            fi
            if [[ "${actual,,}" == "${want,,}" ]]; then
                record_check "$label" "true"
            else
                record_check "$label" "false" "${key} is '${actual:-unset}', expected '${want}'"
            fi
        done
    else
        record_check "sshd_config present" "false" "File not found"
    fi

    # -- Security services -----------------------------------------------------
    for svc in auditd fail2ban; do
        if is_service_active "$svc"; then
            record_check "$svc is running" "true"
        else
            record_check "$svc is running" "false" "Service not active"
        fi
    done

    # Audit load: events the kernel dropped because the buffer was full. Only
    # where auditd runs (otherwise the line above already fails); auditctl -s
    # needs root.
    if is_linux && is_service_active auditd && command -v auditctl >/dev/null 2>&1; then
        if ! _cis_running_as_root; then
            record_check "No audit events lost" "unchecked" "auditctl -s needs root"
        else
            local astat lost limit backlog
            astat=$(auditctl -s 2>/dev/null || true)
            lost=$(awk '$1 == "lost" {print $2}' <<< "$astat")
            limit=$(awk '$1 == "backlog_limit" {print $2}' <<< "$astat")
            backlog=$(awk '$1 == "backlog" {print $2}' <<< "$astat")
            if [[ ! "$lost" =~ ^[0-9]+$ ]]; then
                record_check "No audit events lost" "unchecked" "auditctl -s did not report a lost count"
            elif (( lost == 0 )); then
                record_check "No audit events lost" "true"
            else
                record_check "No audit events lost" "false" "${lost} lost since boot (buffer ${limit:-?}, ${backlog:-?} queued now)"
            fi
        fi
    fi

    # ufw's systemd unit is a oneshot that applies the ruleset and exits —
    # `systemctl is-active ufw` reports "inactive" even while the firewall it
    # configured is genuinely enforcing. `is_service_active` (systemctl-based)
    # is correct for the other backends, which run as long-lived daemons, so
    # only ufw needs its own command consulted instead. Found by a real
    # dry-run showing "No active firewall service detected" against a guest
    # whose `ufw status` said "Status: active" with the correct rules applied
    # a moment earlier in the same session.
    local ufw_active=false
    command -v ufw >/dev/null 2>&1 && grep -q '^Status: active' <<<"$(ufw status 2>/dev/null)" && ufw_active=true

    # Module 3's nftables table is loaded without starting the nftables
    # service (see _fw_nftables), so the table itself counts too.
    if is_service_active nftables || [[ "$ufw_active" == true ]] \
       || { command -v nft >/dev/null 2>&1 && nft list chain inet uh_filter input >/dev/null 2>&1; } \
       || is_service_active firewalld || is_service_active pf; then
        record_check "Firewall is active" "true"
    elif ! _cis_running_as_root && { command -v ufw >/dev/null 2>&1 || command -v nft >/dev/null 2>&1; }; then
        # ufw status and nft list need root, so a firewall loaded without a
        # running service (ufw, module 3's nftables table) is invisible here.
        record_check "Firewall is active" "unchecked" "no firewall service is running, and the ufw and nftables rules can only be read as root"
    else
        record_check "Firewall is active" "false" "No active firewall service detected"
    fi

    # -- Kernel parameters -----------------------------------------------------
    if is_linux; then
        local sysctl_expect=(
            "kernel.randomize_va_space:2:ASLR fully enabled"
            "net.ipv4.ip_forward:0:IP forwarding disabled"
            "net.ipv4.tcp_syncookies:1:TCP SYN cookies enabled"
            "kernel.dmesg_restrict:1:Kernel log restricted to root"
            "kernel.kptr_restrict:2:Kernel pointers hidden"
            "fs.suid_dumpable:0:SUID core dumps disabled"
        )
        for spec in "${sysctl_expect[@]}"; do
            local key="${spec%%:*}"; local rest="${spec#*:}"
            local want="${rest%%:*}"; local label="${rest#*:}"
            local actual; actual=$(sysctl -n "$key" 2>/dev/null || echo "unavailable")
            local keep_why=""
            if [[ "$actual" == "$want" ]]; then
                record_check "$label" "true"
            elif [[ "$key" == net.ipv4.ip_forward && "$actual" == 1 ]] \
                 && declare -F forwarding_keep_reason >/dev/null && keep_why=$(forwarding_keep_reason); then
                # Module 6 leaves forwarding on where the host routes traffic.
                record_check "$label" "waived" "this host routes traffic (${keep_why}); module 6 leaves forwarding on"
            else
                record_check "$label" "false" "${key}=${actual}, expected ${want}"
            fi
        done
    fi

    # -- Password aging --------------------------------------------------------
    # 365 days, as in current CIS Benchmarks. Forced short rotation (the old 90
    # days) pushes people to weaker, predictable passwords; NIST SP 800-63B
    # advises against periodic changes.
    # The modern profile waives it: NIST SP 800-63B-4 says not to force
    # periodic changes, and modern sets no expiry on purpose.
    if [[ -f /etc/login.defs && "$(active_profile)" == modern ]]; then
        record_check "Password max age is 365 days or fewer" "waived" \
            "modern profile: no forced password expiry (NIST SP 800-63B-4)"
    elif [[ -f /etc/login.defs ]]; then
        local maxdays
        maxdays=$(grep -E '^PASS_MAX_DAYS' /etc/login.defs 2>/dev/null | awk '{print $2}' | head -1 || true)
        if [[ -n "$maxdays" ]] && [[ "$maxdays" -le 365 ]] 2>/dev/null; then
            record_check "Password max age is 365 days or fewer" "true"
        else
            record_check "Password max age is 365 days or fewer" "false" "Currently ${maxdays:-unset}"
        fi
    fi

    # -- File permissions ------------------------------------------------------
    local perm_expect=("/etc/passwd:644" "/etc/shadow:640" "/etc/group:644" "/etc/gshadow:640")
    for spec in "${perm_expect[@]}"; do
        local file="${spec%:*}" want="${spec##*:}"
        [[ -f "$file" ]] || continue
        local actual; actual=$(stat -c "%a" "$file" 2>/dev/null || stat -f "%Lp" "$file" 2>/dev/null)
        # Owner and group count too (CIS: root:root; shadow and gshadow may be
        # root:shadow, as on Debian and Ubuntu). Linux only: the BSDs use wheel.
        local owner="" owner_ok=true allowed="root:root"
        [[ "$file" == */shadow || "$file" == */gshadow ]] && allowed="root:root root:shadow"
        if is_linux; then
            owner=$(stat -c "%U:%G" "$file" 2>/dev/null || true)
            [[ -z "$owner" || " $allowed " == *" $owner "* ]] || owner_ok=false
        fi
        # Stricter = no bit set that the wanted mode lacks; a numeric compare
        # would pass 604.
        local mode_ok=false
        [[ "$actual" =~ ^[0-7]+$ ]] && (( (8#$actual & ~8#$want) == 0 )) && mode_ok=true
        if [[ "$mode_ok" == true && "$owner_ok" == true ]]; then
            record_check "$file permissions are $want or stricter" "true"
        elif [[ "$owner_ok" == false ]]; then
            record_check "$file permissions are $want or stricter" "false" "Currently $actual, owned by $owner (expected ${allowed// / or })"
        else
            record_check "$file permissions are $want or stricter" "false" "Currently $actual"
        fi
    done

    # -- Mandatory access control ---------------------------------------------
    if command -v aa-status >/dev/null 2>&1 && aa-status --enforced >/dev/null 2>&1; then
        record_check "AppArmor is enforcing" "true"
    elif command -v getenforce >/dev/null 2>&1 && [[ "$(getenforce 2>/dev/null)" == "Enforcing" ]]; then
        record_check "SELinux is enforcing" "true"
    elif ! _cis_running_as_root && command -v aa-status >/dev/null 2>&1; then
        record_check "Mandatory access control is enforcing" "unchecked" "AppArmor's enforcing profiles can only be listed as root"
    else
        record_check "Mandatory access control is enforcing" "false" "Neither AppArmor nor SELinux in enforce mode"
    fi

    # -- Unloadable kernel modules (CIS 1.1.1.x filesystems, 3.2.x protocols) --
    # Checks the effective modprobe configuration rather than our own file, so
    # a host that blacklists these somewhere else still passes. squashfs is
    # excluded when snapd needs it, matching what module 19 will actually do.
    if is_linux && command -v modprobe >/dev/null 2>&1; then
        local _m _missing _set _modcfg
        _modcfg=$(modprobe --showconfig 2>/dev/null || true)
        # The sets live in lib/modules.sh, which every tier sources first. Guarded
        # anyway so sourcing cis.sh on its own cannot trip `set -u`.
        for _set in "protocols:${UH_BLACKLIST_PROTOCOLS[*]:-}" "filesystems:${UH_BLACKLIST_FILESYSTEMS[*]:-}"; do
            [[ -n "${_set#*:}" ]] || continue
            _missing=""
            for _m in ${_set#*:}; do
                [[ "$_m" == "squashfs" ]] && declare -F _squashfs_required >/dev/null && _squashfs_required && continue
                grep -qE "^(blacklist|install)[[:space:]]+${_m}([[:space:]]|$)" <<<"$_modcfg" \
                    || _missing+="${_m} "
            done
            if [[ -z "$_missing" ]]; then
                record_check "Uncommon ${_set%%:*} blacklisted" "true"
            else
                record_check "Uncommon ${_set%%:*} blacklisted" "false" "Loadable: ${_missing% }"
            fi
        done
    fi

    print_cis_score
}

# The score line and its rules. Split out of run_cis_checks so anything that
# populates CHECKS_PASSED/CHECKS_FAILED by another route — the site generator
# renders this section with demo results — prints the identical footer instead
# of a second copy of the arithmetic that could disagree with this one.
print_cis_score() {
    local total=$((CHECKS_PASSED + CHECKS_FAILED))
    CIS_SCORE=$(( total > 0 ? CHECKS_PASSED * 100 / total : 0 ))

    [[ "${UH_QUIET_CHECKS:-false}" == true ]] && return 0

    echo ""
    echo -e "${CYAN}══════════════════════════════════════════════════════════════════${NC}"
    echo -e "${WHITE}  CIS Score: ${CIS_SCORE}%  (${CHECKS_PASSED}/${total} checks passed)   Profile: $(active_profile)${NC}"
    if [[ $CHECKS_FAILED -eq 0 && ${CHECKS_UNCHECKED:-0} -eq 0 ]]; then
        echo -e "${GREEN}  ${CHECK_MARK} All checks passed${NC}"
    elif [[ $CHECKS_FAILED -gt 0 ]]; then
        echo -e "${YELLOW}  ${WARNING} ${CHECKS_FAILED} check(s) need attention${NC}"
    fi
    if [[ ${CHECKS_UNCHECKED:-0} -gt 0 ]]; then
        echo -e "${CYAN}  ${INFO} ${CHECKS_UNCHECKED} check(s) not checked: they need root (sudo $0 --cis-only)${NC}"
    fi
    local waived=$(( ${#CHECK_RESULTS[@]} - total - ${CHECKS_UNCHECKED:-0} ))
    if (( waived > 0 )); then
        echo -e "${CYAN}  ${INFO} ${waived} check(s) waived, not scored (listed above with the reason)${NC}"
    fi
    local entry non_cis=0
    for entry in "${CHECK_RESULTS[@]}"; do
        _cis_split_result "$entry"
        [[ "$CIS_R_PASSED" == true || "$CIS_R_PASSED" == false ]] || continue
        [[ "$(cis_check_source "$CIS_R_LABEL")" == cis ]] || non_cis=$((non_cis + 1))
    done
    if (( non_cis > 0 )); then
        echo -e "${CYAN}  ${INFO} ${non_cis} of ${total} scored check(s) are not CIS controls (STIG or this tool's own); --json shows each check's source${NC}"
    fi
    echo -e "${CYAN}══════════════════════════════════════════════════════════════════${NC}"
    return 0
}

# =============================================================================
#  MACHINE-READABLE REPORTS (--json, --sarif)
# =============================================================================
# Both read CHECK_RESULTS after a run, so they report exactly what the terminal
# summary would. The stored detail carries the suggested fix appended by
# record_check; it is split back out here into its own field. A result's state
# is true, false, "unchecked" when it needed root and the run had none, or
# "waived" where a paid tier's waiver register rewrote it (the detail then
# holds the waiver's justification). Unchecked and waived checks are in
# neither CHECKS_PASSED nor CHECKS_FAILED.

UH_SARIF_SCHEMA="https://json.schemastore.org/sarif-2.1.0.json"
UH_PROJECT_URL="https://github.com/Kal1010101/ultimate-sys-hardening"

# $1 = text. Prints it as a JSON string literal. Control characters other than
# newline, carriage return and tab are dropped rather than escaped: none
# belong in a check label or detail.
_json_string() {
    local s="$1"
    s=${s//\\/\\\\}
    s=${s//\"/\\\"}
    s=${s//$'\n'/\\n}
    s=${s//$'\r'/\\r}
    s=${s//$'\t'/\\t}
    s=$(LC_ALL=C tr -d '\000-\010\013\014\016-\037' <<< "$s")
    printf '"%s"' "$s"
}

# $1 = check label. Prints a stable id: the label in lower case, every run of
# other characters turned into one hyphen.
_cis_check_id() {
    local id="${1,,}"
    LC_ALL=C sed -E 's/[^a-z0-9]+/-/g; s/^-+//; s/-+$//' <<< "$id"
}

# $1 = label, $2 = detail. Prints the file a failed check is about, for SARIF
# locations: code scanning needs one per result. Checks with no single file
# (running services, the firewall, MAC) point at /etc.
_cis_check_location() {
    local label="$1" detail="$2"
    case "$label" in
        *"separate partition"*)  echo "/etc/fstab" ;;
        *"SSH"*|"sshd_config present") echo "/etc/ssh/sshd_config" ;;
        *"Password max age"*)    echo "/etc/login.defs" ;;
        /*" permissions are"*)   echo "${label%% *}" ;;
        *"blacklisted"*)         echo "/etc/modprobe.d" ;;
        *)
            # A failed sysctl check's detail starts with key=value.
            if [[ "$detail" =~ ^([a-z0-9_]+(\.[a-z0-9_]+)+)= ]]; then
                local key="${BASH_REMATCH[1]}"
                echo "/proc/sys/${key//./\/}"
            else
                echo "/etc"
            fi
            ;;
    esac
}

# Splits one CHECK_RESULTS entry into the globals below, for the reports.
_cis_split_result() {
    local entry="$1" rest
    CIS_R_LABEL="${entry%%|*}"
    rest="${entry#*|}"
    CIS_R_PASSED="${rest%%|*}"
    CIS_R_DETAIL="${rest#*|}"
    CIS_R_HINT=""
    if [[ "$CIS_R_PASSED" == false ]]; then
        CIS_R_HINT=$(_cis_remediation_hint "$CIS_R_LABEL")
        [[ -n "$CIS_R_HINT" ]] && CIS_R_DETAIL="${CIS_R_DETAIL% — "$CIS_R_HINT"}"
    fi
    CIS_R_MODULE=$(cis_check_module "$CIS_R_LABEL")
}

cis_report_json() {
    local total=$((CHECKS_PASSED + CHECKS_FAILED)) entry sep=""
    printf '{\n'
    printf '  "tool": "ultimate-hardening",\n'
    printf '  "version": %s,\n' "$(_json_string "$UH_VERSION")"
    printf '  "host": %s,\n' "$(_json_string "$(hostname 2>/dev/null || echo unknown)")"
    printf '  "platform": %s,\n' "$(_json_string "${DISTRO_TYPE:-unknown}")"
    printf '  "profile": %s,\n' "$(_json_string "$(active_profile)")"
    printf '  "generated": %s,\n' "$(_json_string "$(date -u +%Y-%m-%dT%H:%M:%SZ)")"
    local unchecked=${CHECKS_UNCHECKED:-0}
    local waived=$(( ${#CHECK_RESULTS[@]} - total - unchecked )) status
    printf '  "score": %d,\n  "passed": %d,\n  "failed": %d,\n  "not_checked": %d,\n  "waived": %d,\n  "total": %d,\n' \
        "$CIS_SCORE" "$CHECKS_PASSED" "$CHECKS_FAILED" "$unchecked" "$waived" "$total"
    printf '  "checks": ['
    for entry in "${CHECK_RESULTS[@]}"; do
        _cis_split_result "$entry"
        case "$CIS_R_PASSED" in
            true)   status=pass ;;
            waived) status=waived ;;
            unchecked) status=not_checked ;;
            *)      status=fail ;;
        esac
        printf '%s\n    {"id": %s, "title": %s, "status": "%s", "passed": %s, "source": %s, "detail": %s, "module": %s, "remediation": %s}' \
            "$sep" \
            "$(_json_string "$(_cis_check_id "$CIS_R_LABEL")")" \
            "$(_json_string "$CIS_R_LABEL")" \
            "$status" \
            "$([[ "$CIS_R_PASSED" == true ]] && echo true || echo false)" \
            "$(_json_string "$(cis_check_source "$CIS_R_LABEL")")" \
            "$(_json_string "$CIS_R_DETAIL")" \
            "$(_json_string "$CIS_R_MODULE")" \
            "$(_json_string "$CIS_R_HINT")"
        sep=","
    done
    printf '\n  ]\n}\n'
}

# SARIF 2.1.0: every check is a rule; failed and waived checks are results,
# as code scanning expects findings, not passes.
cis_report_sarif() {
    local entry rule_sep="" result_sep="" rules="" results="" id location
    for entry in "${CHECK_RESULTS[@]}"; do
        _cis_split_result "$entry"
        id=$(_cis_check_id "$CIS_R_LABEL")
        rules+="${rule_sep}"$'\n'"            {\"id\": $(_json_string "$id"), \"shortDescription\": {\"text\": $(_json_string "$CIS_R_LABEL")}, \"properties\": {\"source\": $(_json_string "$(cis_check_source "$CIS_R_LABEL")")}}"
        rule_sep=","
        [[ "$CIS_R_PASSED" == true ]] && continue
        location=$(_cis_check_location "$CIS_R_LABEL" "$CIS_R_DETAIL")
        local message="$CIS_R_LABEL: ${CIS_R_DETAIL}" suppression="" level=warning
        [[ -n "$CIS_R_HINT" ]] && message+=". ${CIS_R_HINT}"
        # Not a finding either way: a note, so code scanning shows the gap
        # without counting it as a failure.
        if [[ "$CIS_R_PASSED" == unchecked ]]; then
            message="$CIS_R_LABEL: not checked, $CIS_R_DETAIL"
            level=note
        fi
        # A waived check stays a finding, marked as accepted, with the
        # waiver's justification: what SARIF calls an external suppression.
        if [[ "$CIS_R_PASSED" == waived ]]; then
            message="$CIS_R_LABEL: waived"
            suppression=", \"suppressions\": [{\"kind\": \"external\", \"justification\": $(_json_string "$CIS_R_DETAIL")}]"
        fi
        results+="${result_sep}"$'\n'"        {\"ruleId\": $(_json_string "$id"), \"level\": \"$level\", \"message\": {\"text\": $(_json_string "$message")}, \"locations\": [{\"physicalLocation\": {\"artifactLocation\": {\"uri\": $(_json_string "file://${location}")}}}]${suppression}}"
        result_sep=","
    done
    printf '{\n'
    printf '  "$schema": %s,\n' "$(_json_string "$UH_SARIF_SCHEMA")"
    printf '  "version": "2.1.0",\n'
    printf '  "runs": [\n    {\n'
    printf '      "tool": {\n        "driver": {\n'
    printf '          "name": "ultimate-hardening",\n'
    printf '          "version": %s,\n' "$(_json_string "$UH_VERSION")"
    printf '          "informationUri": %s,\n' "$(_json_string "$UH_PROJECT_URL")"
    printf '          "rules": [%s\n          ]\n' "$rules"
    printf '        }\n      },\n'
    printf '      "results": [%s\n      ]\n' "$results"
    printf '    }\n  ]\n}\n'
}

# $1 = json | sarif. Prints the report for the results already in
# CHECK_RESULTS on stdout.
cis_report() {
    case "$1" in
        json)  cis_report_json ;;
        sarif) cis_report_sarif ;;
        *)     log_error "Unknown report format '$1' (expected json or sarif)" >&2; return 1 ;;
    esac
}

# $1 = json | sarif. Runs the checks and prints the report on stdout alone:
# anything the checks print goes to stderr, so it cannot end up inside the
# document.
print_cis_report() {
    local UH_QUIET_CHECKS=true
    run_cis_checks >&2
    cis_report "$1"
}

# =============================================================================
#  REVERT
# =============================================================================

undo_suid_hardening() {
    log_message "${UNDO} Restoring SUID/SGID permissions"

    local inv="$SUID_BACKUP_FILE"
    if [[ ! -f "$inv" ]]; then
        inv=$(find /root -name 'suid_sgid_original_perms.txt' -type f -user root ! -perm /022 2>/dev/null | sort | tail -1)
        [[ -n "$inv" ]] || { log_error "No SUID inventory found — cannot revert"; return 1; }
        log_info "Using inventory: $inv"
        log_info "  └─ written by: $(describe_backup "$(dirname "$inv")")"
    fi
    [[ "$DRY_RUN" == true ]] && { log_dry "Would restore SUID bits from $inv"; return 0; }

    # Module 9 only ever clears u+s, so put back only that bit, and only where the
    # current mode is exactly the recorded one minus it.
    local restored=0 line file mode current legacy=true
    local -a to_restore=()
    # The header counts only on the first line; records always start with "/".
    IFS= read -r line < "$inv" && [[ "$line" == "$UH_SUID_INVENTORY_HEADER" ]] && legacy=false
    while IFS= read -r line; do
        [[ "$line" == "$UH_SUID_INVENTORY_HEADER" ]] && continue
        file=${line% *}; mode=${line##* }
        [[ "$mode" =~ ^[0-7]{3,4}$ && "$file" == /* && "$file" != "$line" ]] || {
            log_warning "  skipping malformed inventory line: $line"; continue; }
        [[ -f "$file" ]] || continue
        (( 8#$mode & 8#4000 )) || continue
        suid_path_is_root_controlled "$file" || {
            log_warning "  $file is not a root-owned path that only root can change — left as is"; continue; }
        current=$(stat -c %a "$file" 2>/dev/null) || continue
        (( 8#$current == 8#$mode )) && continue
        (( 8#$current == (8#$mode & ~8#4000) )) || {
            log_warning "  $file is mode $current, not $mode minus SUID — left as is"; continue; }
        to_restore+=("$file")
    done < "$inv"

    # Inventories from before the v2 format can't be fully checked line by
    # line, so an admin confirms the list first.
    if [[ "$legacy" == true && ${#to_restore[@]} -gt 0 ]]; then
        log_warning "This inventory predates the v2 format. Files that would get SUID back:"
        for file in "${to_restore[@]}"; do log_info "    $file"; done
        if [[ "$AUTO_MODE" == true ]]; then
            log_error "Not restoring SUID from an older inventory unattended — check the list, then rerun without --auto-mode"
            return 1
        fi
        confirm_risky "Give SUID back to exactly these files?" || { log_info "SUID restore skipped"; return 0; }
    fi

    for file in "${to_restore[@]}"; do
        chmod u+s "$file" 2>/dev/null && bump restored || \
            log_warning "  could not restore $file"
    done

    log_success "Restored SUID/SGID on $restored binaries"
}

# Puts back one line of module 20's inventory. Older inventories recorded
# symlinks such as /usr/bin/cc with the link's own mode, 777, so the path is
# resolved and group/other write is never restored: module 20 only took away
# read and execute, and a compiler anyone can overwrite runs as root later.
restore_compiler_mode() {
    local cpath="$1" cmode="$2" target
    [[ "$cmode" =~ ^[0-7]{3,4}$ ]] || return 1
    target=$(readlink -f "$cpath" 2>/dev/null) || return 1
    [[ -f "$target" ]] && suid_path_is_root_controlled "$target" || return 1
    chmod "$(printf '%o' $(( 8#$cmode & 8#0755 )))" "$target"
}

# Same shape as undo_suid_hardening() just above — a mode inventory, not a
# file backup, so it needs its own revert rather than revert_backed_up_file()
# (lib/core.sh). Used by full_system_revert() (inline, historically) and now
# also by revert_module() (lib/menu.sh) for reverting module 20 on its own.
undo_compiler_restriction() {
    log_message "${UNDO} Restoring compiler permissions"

    local inv; inv=$(find /root -name 'compiler_original_perms.txt' -type f 2>/dev/null | sort | tail -1)
    [[ -n "$inv" ]] || { log_error "No compiler-permissions inventory found — cannot revert"; return 1; }
    [[ "$DRY_RUN" == true ]] && { log_dry "Would restore compiler permissions from $inv"; return 0; }

    local restored=0
    while read -r cpath cmode; do
        [[ -f "$cpath" ]] || continue
        restore_compiler_mode "$cpath" "$cmode" 2>/dev/null && { log_info "  restored compiler mode: $cpath"; bump restored; } || \
            log_warning "  could not restore $cpath"
    done < "$inv"

    log_success "Restored permissions on $restored compiler(s)"
}

# Same shape again — a mode inventory for the handful of files
# apply_permission_hardening() actually loosened (files already at or
# stricter than the target were never recorded, since there's nothing to
# undo for those). Also strips the limits.conf line that module appended;
# chown root:root and /tmp's 1777 mode are deliberately left alone, since
# those are baseline hygiene rather than anything worth un-hardening.
undo_permission_hardening() {
    log_message "${UNDO} Restoring file permissions"

    local inv; inv=$(find /root -name 'perm_original_modes.txt' -type f 2>/dev/null | sort | tail -1)
    if [[ -z "$inv" ]]; then
        log_info "No permission changes were recorded — every file this module touches was already at or stricter than its target, so there's nothing to revert."
        remove_line "* hard core 0" /etc/security/limits.conf
        return 0
    fi
    [[ "$DRY_RUN" == true ]] && { log_dry "Would restore file permissions from $inv"; return 0; }

    local restored=0
    while read -r fpath fmode; do
        [[ -f "$fpath" ]] || continue
        chmod "$fmode" "$fpath" 2>/dev/null && { log_info "  restored: $fpath ($fmode)"; bump restored; } || \
            log_warning "  could not restore $fpath"
    done < "$inv"

    remove_line "* hard core 0" /etc/security/limits.conf

    log_success "Restored permissions on $restored file(s)"
}

# Same mode-inventory shape a third time, for grub.cfg. Also removes the
# USB-storage modprobe blacklist apply_boot_secure() writes — that file is
# in UH_TOOL_CREATED_PATHS (lib/core.sh), so revert_backed_up_file() always
# deletes it outright rather than looking for a "before" version, since
# there never was one.
undo_boot_secure() {
    log_message "${UNDO} Restoring boot configuration"

    local inv; inv=$(find /root -name 'boot_original_perms.txt' -type f 2>/dev/null | sort | tail -1)
    if [[ -z "$inv" ]]; then
        log_info "No grub.cfg permission change was recorded — it was already at 600 or stricter, so there's nothing to revert there."
    elif [[ "$DRY_RUN" == true ]]; then
        log_dry "Would restore grub.cfg permissions from $inv"
    else
        local restored=0
        while read -r cfg cmode; do
            [[ -f "$cfg" ]] || continue
            chmod "$cmode" "$cfg" 2>/dev/null && { log_info "  restored: $cfg ($cmode)"; bump restored; } || \
                log_warning "  could not restore $cfg"
        done < "$inv"
        log_success "Restored permissions on $restored grub config(s)"
    fi

    revert_backed_up_file /etc/modprobe.d/99-hardening-usb.conf
}

# Re-enables and starts exactly the services THIS TOOL disabled (per the
# inventory apply_disable_services() now records), not a blind re-enable of
# everything in UH_UNNEEDED_SERVICES — most of that list is inactive by
# default on a normal host and was never touched by this run.
#
# SECURITY.md previously documented this as permanently manual ("re-
# enabling services on a hardened box should be a conscious act"). That
# stayed the DEFAULT posture: revert_module() gates this behind the
# strongest confirmation tier (confirm_risky, typing "yes"), the same as
# SUID and GRUB password — the user explicitly asked to override the
# no-auto-revert stance for a real revert, and this is that revert, not a
# silent one-click toggle. SECURITY.md's own wording was updated to match
# — the manual `systemctl enable --now` path documented there still works
# and still applies to hosts that predate this feature, or if the
# inventory is missing.
undo_disabled_services() {
    log_message "${UNDO} Re-enabling services this tool disabled"

    local inv; inv=$(find /root -name 'disabled_services.txt' -type f 2>/dev/null | sort | tail -1)
    if [[ -z "$inv" ]]; then
        log_error "No disabled-services inventory found — cannot revert. Re-enable manually: $(service_enable_hint "<service>")"
        return 1
    fi
    [[ "$DRY_RUN" == true ]] && { log_dry "Would re-enable and start services listed in $inv"; return 0; }

    local restored=0 svc
    while IFS= read -r svc; do
        [[ -z "$svc" ]] && continue
        enable_service "$svc" >/dev/null 2>&1 && { log_info "  re-enabled: $svc"; bump restored; } || \
            log_warning "  could not re-enable $svc — it may no longer be installed"
    done < "$inv"

    log_success "Re-enabled $restored service(s)"
    return 0
}

full_system_revert() {
    log_message "${UNDO} Full system revert"

    # Choose a restore point. UH_REVERT_TARGET comes from --revert-to; with no
    # target and an interactive session, offer the chooser. A specific per-run
    # backup pins a point in time (genesis is NOT preferred over it); "genesis"
    # or no choice keeps the historical restore-to-true-original behaviour.
    local _target="${UH_REVERT_TARGET:-}"
    # Read by the paid tiers' revert hook, which runs after this function
    # whatever it returns: a cancel left the target empty, which the hook took
    # for genesis, and it offered to revert paid modules after "Revert cancelled."
    UH_REVERT_CANCELLED=false
    # Only prompt when there is a real terminal — a piped/scripted --revert (and
    # the test suite) falls through to the default, it never blocks on input.
    if [[ -z "$_target" && "$AUTO_MODE" != true && -t 0 ]]; then
        _target=$(choose_backup_point) || { UH_REVERT_CANCELLED=true; log_info "Revert cancelled."; return 0; }
    fi
    # Left in UH_REVERT_TARGET for the paid tiers' revert hook, which runs
    # after this function: a point picked in the chooser lived only in
    # _target, so the hook took the empty value for genesis and offered to
    # revert paid modules on a point-in-time revert.
    UH_REVERT_TARGET="$_target"
    local _pin_perrun=false
    if [[ -n "$_target" ]]; then
        local _resolved; _resolved=$(resolve_revert_target "$_target") || _resolved=""
        if [[ -z "$_resolved" ]]; then
            # The options are listed here rather than by pointing at
            # --list-backups, which only Pro and Enterprise accept.
            log_error "No backup matches '${_target}'."
            list_backups_cli
            return 1
        fi
        if [[ "$_resolved" != "$BACKUP_GENESIS_DIR" ]]; then
            BACKUP_DIR="$_resolved"
            SUID_BACKUP_FILE="$BACKUP_DIR/suid_sgid_original_perms.txt"
            _pin_perrun=true
            log_info "Reverting to chosen restore point:"
            log_info "  $BACKUP_DIR  ($(describe_backup "$BACKUP_DIR"))"
        fi
    fi

    # Genesis holds the first-ever captured copy of every file any tier's
    # run has touched — the true pre-hardening state, even across a
    # Free -> Pro -> Enterprise upgrade path where each tier's own
    # per-run backup only captures "state right before that run" (which by
    # then already includes earlier tiers' changes). Prefer it.
    # A pinned per-run choice restores exactly that point in time, so genesis
    # (the true original) is deliberately not preferred over it.
    local have_genesis=false
    if [[ "$_pin_perrun" != true ]] && [[ -d "$BACKUP_GENESIS_DIR/files" ]]; then
        have_genesis=true
    fi

    if [[ ! -d "$BACKUP_DIR" ]]; then
        local found; found=$(find_latest_backup) || {
            if [[ "$have_genesis" == true ]]; then
                found=""  # no per-run dir needed — genesis alone is enough
            else
                log_error "No backup directory found under /root — cannot revert"
                return 1
            fi
        }
        if [[ -n "$found" ]]; then
            BACKUP_DIR="$found"
            SUID_BACKUP_FILE="$BACKUP_DIR/suid_sgid_original_perms.txt"
            log_info "Using per-run backup: $BACKUP_DIR"
            log_info "  └─ written by: $(describe_backup "$BACKUP_DIR")"
        fi
    fi

    if [[ "$have_genesis" == true ]]; then
        log_info "Using genesis backup (true pre-hardening state): $BACKUP_GENESIS_DIR"
        local seeded_by
        seeded_by=$(cut -d'|' -f2 "$BACKUP_GENESIS_DIR/genesis_manifest.txt" 2>/dev/null | sort -u | tr '\n' ' ' | sed 's/ $//')
        [[ -n "$seeded_by" ]] && log_info "  └─ originals captured by: ${seeded_by} (see $BACKUP_GENESIS_DIR/genesis_manifest.txt)"
    elif [[ "$_pin_perrun" == true ]]; then
        log_info "Restoring to the chosen point in time; the original (genesis) state is not used."
    else
        log_warning "No genesis backup found — this host was hardened before genesis tracking existed. Falling back to the most recent per-run backup, which may only restore to the state before the LAST run, not the system's original defaults."
    fi

    if [[ "$DRY_RUN" == true ]]; then
        if [[ "$have_genesis" == true ]]; then
            log_dry "Would restore everything from $BACKUP_GENESIS_DIR (falling back to $BACKUP_DIR for anything genesis doesn't have)"
        else
            log_dry "Would restore everything from $BACKUP_DIR"
        fi
        return 0
    fi

    # Decided before the restore loops below overwrite the live files.
    local -a drop=()
    local src sp
    for sp in "${UH_SHARED_WRITTEN_PATHS[@]}"; do
        # Genesis decides this even for a pinned revert: a per-run backup that
        # predates the module has no copy, which is not proof the file was
        # ours (a pinned revert deleted Debian's stock /etc/issue.net that way,
        # and Fedora's link was never put back).
        _genesis_symlink_target "$sp" >/dev/null && continue
        src=""
        if [[ -f "$BACKUP_GENESIS_DIR/files$sp" ]]; then
            src="$BACKUP_GENESIS_DIR/files$sp"
        elif [[ -f "${BACKUP_DIR:-}/files$sp" ]]; then
            src="$BACKUP_DIR/files$sp"
        fi
        _holds_only_tool_output "$sp" "$src" && drop+=("$sp")
    done

    # Restore every file captured under genesis first (true originals)...
    local restored=0
    if [[ "$have_genesis" == true ]]; then
        while IFS= read -r stored; do
            local target="${stored#"$BACKUP_GENESIS_DIR"/files}"
            cp -a "$stored" "$target" 2>/dev/null && { relabel_path "$target"; log_info "  restored (genesis): $target"; bump restored; } || \
                log_warning "  could not restore $target"
        done < <(find "$BACKUP_GENESIS_DIR/files" -type f 2>/dev/null)
    fi

    # ...then fall back to the latest per-run backup for anything genesis
    # doesn't have (only relevant on hosts that predate genesis tracking).
    # A pinned point restores every file it holds: genesis was not restored
    # above then, and skipping files genesis also holds left a pinned revert
    # restoring nothing (Debian 12, VM lab: "Reverted 0 files").
    if [[ -n "${BACKUP_DIR:-}" ]] && [[ -d "$BACKUP_DIR/files" ]]; then
        while IFS= read -r stored; do
            local target="${stored#"$BACKUP_DIR"/files}"
            [[ "$have_genesis" == true && -f "$BACKUP_GENESIS_DIR/files$target" ]] && continue  # already restored above
            cp -a "$stored" "$target" 2>/dev/null && { relabel_path "$target"; log_info "  restored (per-run): $target"; bump restored; } || \
                log_warning "  could not restore $target"
        done < <(find "$BACKUP_DIR/files" -type f 2>/dev/null)
    fi

    # Files that run left unchanged since an earlier backup: their copy is in
    # the backup its record names (see _record_unchanged_copy).
    if [[ -n "${BACKUP_DIR:-}" && -f "$BACKUP_DIR/$UH_UNCHANGED_RECORD_NAME" ]]; then
        local upath _uholder uholder
        while IFS='|' read -r upath _uholder; do
            [[ "$upath" == /* && "$upath" != *..* ]] || continue
            [[ "$have_genesis" == true && -f "$BACKUP_GENESIS_DIR/files$upath" ]] && continue
            [[ -f "$BACKUP_DIR/files$upath" ]] && continue
            if ! uholder=$(_unchanged_copy_holder "$BACKUP_DIR" "$upath") || [[ ! -f "$uholder/files$upath" ]]; then
                log_warning "  could not restore $upath: the earlier backup holding its copy is gone"
                continue
            fi
            cp -a "$uholder/files$upath" "$upath" 2>/dev/null && { relabel_path "$upath"; log_info "  restored (unchanged since $(basename "$uholder")): $upath"; bump restored; } || \
                log_warning "  could not restore $upath"
        done < "$BACKUP_DIR/$UH_UNCHANGED_RECORD_NAME"
    fi

    # Remove files the hardening added rather than modified. Files that
    # existed before are restored from backup above; these are ones the tool
    # created, so there is nothing to restore them to.
    for sp in "${UH_TOOL_CREATED_PATHS[@]}" ${drop[@]+"${drop[@]}"}; do
        rm -f "$sp" 2>/dev/null || true
    done

    # Links the hardening replaced with regular files (see
    # backup_file_for_rewrite). They are a genesis record, so a point-in-time
    # restore leaves them alone.
    if [[ "$have_genesis" == true && -f "$BACKUP_GENESIS_DIR/symlinks.txt" ]]; then
        local lpath _ltarget
        while IFS='|' read -r lpath _ltarget; do
            [[ -n "$lpath" ]] && restore_recorded_symlink "$lpath" && bump restored
        done < "$BACKUP_GENESIS_DIR/symlinks.txt"
    fi

    # Compilers chmod'd by module 20 — restore their recorded original modes.
    local cinv="$BACKUP_DIR/compiler_original_perms.txt"
    [[ -f "$BACKUP_GENESIS_DIR/files$cinv" ]] && cinv="$BACKUP_GENESIS_DIR/files$cinv"
    if [[ -f "$cinv" ]]; then
        while read -r cpath cmode; do
            [[ -f "$cpath" ]] || continue
            restore_compiler_mode "$cpath" "$cmode" 2>/dev/null && log_info "  restored compiler mode: $cpath" || true
        done < "$cinv"
    fi

    is_linux && restore_sysctl_before
    # Module 3's nftables table: its include line comes out of the host's
    # config (restored above or not), and the live table goes.
    if command -v nft >/dev/null 2>&1 && nft list table inet uh_filter >/dev/null 2>&1; then
        nft delete table inet uh_filter >>"$LOG_FILE" 2>&1 || true
        unpersist_uh_filter_table
    fi
    # Its start-at-boot setting too: left enabled, Alpine would load its
    # restored default config at the next boot, and that drops SSH.
    restore_nftables_boot_state
    # ufw's restored files only take effect once ufw re-reads them.
    if command -v ufw >/dev/null 2>&1 && [[ -f "$BACKUP_GENESIS_DIR/files$UFW_CONF" ]]; then
        ufw_apply_restored_config
    fi
    # firewalld keeps module 3's changes in the daemon and its zone files, not
    # in a file restored above: put back the recorded default zone, drop-zone
    # SSH and running state, as module 3's own revert does. The full revert
    # used to skip this, leaving firewalld on the drop zone (Rocky 9, VM lab).
    if command -v firewall-cmd >/dev/null 2>&1 && is_service_active firewalld; then
        _restore_firewalld_state || true
    fi
    # The merged audit rules file auditd loads at start (Alpine never
    # rebuilds it): restored, or removed if hardening created it.
    restore_audit_rules
    # Module 23's /dev/shm options: fstab is restored above, the live mount
    # only changes on a remount.
    is_linux && restore_shm_options
    # Profiles that were in complain mode: the restored files take effect only
    # once reloaded, and force-complain links are not in the file backup.
    [[ -f "$BACKUP_GENESIS_DIR/$UH_APPARMOR_RECORD_NAME" ]] && undo_apparmor_enforce
    # Services hardening turned on go back to how they were (not nftables:
    # stopping its unit flushes every table; module 3's revert handles it).
    local svc_before
    for svc_before in fail2ban auditd apparmor systemd-timesyncd chronyd chrony; do
        recorded_service_state "$svc_before" >/dev/null && restore_service_state "$svc_before"
    done
    restart_sshd || true
    is_service_active auditd && restart_service auditd || true

    [[ -f "$SUID_BACKUP_FILE" ]] && undo_suid_hardening
    # Module 22's group workspaces (UH_SHARED_DIRS) are directory modes and
    # ACLs, outside the file backup.
    undo_shared_dirs
    # Back to the original state, no profile applies any more. A revert pinned
    # to an earlier run keeps the record: that run's settings are back.
    [[ "$_pin_perrun" == true ]] || forget_profile

    log_success "Reverted $restored files from $BACKUP_DIR"
    log_warning "Disabled services are NOT re-enabled automatically."
    log_info    "Re-enable any you need with: $(service_enable_hint "<service>")"
}
