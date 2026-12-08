#!/bin/bash
# The SSH compliance checks must score what sshd actually enforces (sshd -T):
# first value wins and Include drop-ins count. Reading only the last matching
# line of /etc/ssh/sshd_config passes a host that sshd runs as PermitRootLogin
# yes, and fails one whose drop-in already sets it to no.
#
# _sshd_effective_settings is stubbed with the output sshd -T would print, so
# the test needs neither root nor a particular OpenSSH build.
source "${REPO_ROOT:-/repo}/tests/lib/assert.sh"
REPO="${REPO_ROOT:-/repo}"
require_file /etc/ssh/sshd_config
[[ -r /etc/ssh/sshd_config ]] || skip "sshd_config not readable without root"

# $1 = stubbed `sshd -T` output. Prints the check results, one per line.
cis_results() {
    SSHD_T="$1" bash -c '
        source "$1/lib/core.sh"; source "$1/lib/platform.sh"
        source "$1/lib/modules.sh"; source "$1/lib/cis.sh"
        UH_QUIET_CHECKS=true LOG_FILE=/dev/null
        _sshd_effective_settings() { printf "%s\n" "$SSHD_T"; }
        run_cis_checks >/dev/null 2>&1
        printf "%s\n" "${CHECK_RESULTS[@]}"' _ "$REPO"
}

# sshd enforces no for all five, whatever the main file's last lines say.
out=$(cis_results $'permitrootlogin no\npasswordauthentication no\nx11forwarding no\npermitemptypasswords no\nmaxauthtries 3')
for label in "SSH root login disabled" "SSH password authentication disabled" \
             "SSH X11 forwarding disabled" "SSH empty passwords rejected" \
             "SSH MaxAuthTries is 3 or fewer"; do
    grep -qxF "${label}|true|" <<< "$out" \
        && pass_msg "$label: passes on sshd's effective value" \
        || fail "$label should pass on the effective value: $(grep -F "$label" <<< "$out")"
done

# sshd enforces yes for root login and 6 tries, whatever the file's last lines say.
out=$(cis_results $'permitrootlogin yes\npasswordauthentication no\nx11forwarding no\npermitemptypasswords no\nmaxauthtries 6')
grep -q '^SSH root login disabled|false|' <<< "$out" \
    && pass_msg "root login enabled in sshd -T fails the check" \
    || fail "root login yes in sshd -T should fail: $(grep -F 'SSH root login' <<< "$out")"
grep -q '^SSH MaxAuthTries is 3 or fewer|false|' <<< "$out" \
    && pass_msg "MaxAuthTries 6 in sshd -T fails the check" \
    || fail "MaxAuthTries 6 should fail"
finish
