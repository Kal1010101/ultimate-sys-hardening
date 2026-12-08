#!/bin/bash
# The MAC enforcement compliance check must flag false (or unchecked, when non-root
# without aa-status output) on a host where neither AppArmor nor SELinux is
# enforcing. The original scan only covered the happy path. aa-status and
# getenforce are stubbed as shell functions, so the test needs no root and
# runs the same on every distro.
source "${REPO_ROOT:-/repo}/tests/lib/assert.sh"
REPO="${REPO_ROOT:-/repo}"

# $1 = AA_EXIT (0 = aa-status --enforced succeeds), $2 = GE_OUT (getenforce output)
# Prints all CHECK_RESULTS lines.
mac_check() {
    local aa_exit=$1 ge_out=$2
    AA_EXIT="$aa_exit" GE_OUT="$ge_out" bash -c '
        source "$1/lib/core.sh"; source "$1/lib/platform.sh"
        source "$1/lib/modules.sh"; source "$1/lib/cis.sh"
        UH_QUIET_CHECKS=true LOG_FILE=/dev/null
        aa-status() { return "$AA_EXIT"; }
        getenforce() { printf "%s\n" "$GE_OUT"; }
        run_cis_checks >/dev/null 2>&1
        printf "%s\n" "${CHECK_RESULTS[@]}"
    ' _ "$REPO"
}

# AppArmor enforcing: aa-status --enforced exits 0.
out=$(mac_check 0 "Disabled")
grep -qxF "AppArmor is enforcing|true|" <<< "$out" \
    && pass_msg "AppArmor enforcing passes when aa-status --enforced succeeds" \
    || fail "AppArmor path did not pass: $(grep -F "enforcing" <<< "$out")"

# SELinux enforcing: aa-status fails, getenforce prints Enforcing.
out=$(mac_check 1 "Enforcing")
grep -qxF "SELinux is enforcing|true|" <<< "$out" \
    && pass_msg "SELinux enforcing passes when getenforce reports Enforcing" \
    || fail "SELinux path did not pass: $(grep -F "enforcing" <<< "$out")"

# Neither: aa-status fails, getenforce reports Permissive.
out=$(mac_check 1 "Permissive")
grep -q "^Mandatory access control is enforcing|false|" <<< "$out" \
    && pass_msg "MAC check fails when both AppArmor and SELinux are non-enforcing" \
    || fail "MAC check should fail on Permissive SELinux with no AppArmor: $(grep -F "enforcing" <<< "$out")"

# Neither (Disabled variant): catches the case where getenforce output is any
# string other than exactly "Enforcing".
out=$(mac_check 1 "Disabled")
grep -q "^Mandatory access control is enforcing|false|" <<< "$out" \
    && pass_msg "MAC check fails when getenforce reports Disabled" \
    || fail "MAC check should fail on Disabled SELinux: $(grep -F "enforcing" <<< "$out")"
finish
