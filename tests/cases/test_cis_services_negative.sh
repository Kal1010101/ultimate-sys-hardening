#!/bin/bash
# The auditd and fail2ban running checks must flag false when the service is
# not active. The original scan only proved checks ran. is_service_active is
# stubbed so each service's state can be set independently; the test needs no
# root and runs the same on every distro, even those where the real service
# tooling (systemctl, rc-service) is missing.
source "${REPO_ROOT:-/repo}/tests/lib/assert.sh"
REPO="${REPO_ROOT:-/repo}"

# $1 = space-separated list of services that should report active.
# Prints all CHECK_RESULTS lines.
services_check() {
    local active=$1
    ACTIVE=" $active " bash -c '
        source "$1/lib/core.sh"; source "$1/lib/platform.sh"
        source "$1/lib/modules.sh"; source "$1/lib/cis.sh"
        UH_QUIET_CHECKS=true LOG_FILE=/dev/null
        is_service_active() {
            [[ "$ACTIVE" == *" $1 "* ]]
        }
        run_cis_checks >/dev/null 2>&1
        printf "%s\n" "${CHECK_RESULTS[@]}"
    ' _ "$REPO"
}

# Both active: both checks pass.
out=$(services_check "auditd fail2ban")
grep -qxF "auditd is running|true|" <<< "$out" \
    && pass_msg "auditd is running passes when is_service_active auditd is true" \
    || fail "auditd true path did not pass: $(grep -F "auditd" <<< "$out")"
grep -qxF "fail2ban is running|true|" <<< "$out" \
    && pass_msg "fail2ban is running passes when is_service_active fail2ban is true" \
    || fail "fail2ban true path did not pass: $(grep -F "fail2ban" <<< "$out")"

# auditd inactive: must fail.
out=$(services_check "fail2ban")
grep -q "^auditd is running|false|" <<< "$out" \
    && pass_msg "auditd is running fails when the service is not active" \
    || fail "auditd false path did not fire: $(grep -F "auditd" <<< "$out")"

# fail2ban inactive: must fail.
out=$(services_check "auditd")
grep -q "^fail2ban is running|false|" <<< "$out" \
    && pass_msg "fail2ban is running fails when the service is not active" \
    || fail "fail2ban false path did not fire: $(grep -F "fail2ban" <<< "$out")"

# Neither active: both fail.
out=$(services_check "")
grep -q "^auditd is running|false|" <<< "$out" \
    && pass_msg "auditd fails when nothing is active" \
    || fail "auditd should fail when nothing is active"
grep -q "^fail2ban is running|false|" <<< "$out" \
    && pass_msg "fail2ban fails when nothing is active" \
    || fail "fail2ban should fail when nothing is active"
finish
