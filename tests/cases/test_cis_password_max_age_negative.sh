#!/bin/bash
# The "Password max age is 365 days or fewer" check must flag false when
# PASS_MAX_DAYS in /etc/login.defs is above 365 (or unset). grep is wrapped
# only for the /etc/login.defs call, so every other grep in run_cis_checks
# runs normally. UH_PROFILE is pinned to cis because the modern profile
# waives this check. Needs no root.
source "${REPO_ROOT:-/repo}/tests/lib/assert.sh"
REPO="${REPO_ROOT:-/repo}"
require_file /etc/login.defs

# $1 = value to make PASS_MAX_DAYS report, or "" for unset.
# Prints CHECK_RESULTS.
maxage_check() {
    local days=$1
    DAYS="$days" bash -c '
        source "$1/lib/core.sh"; source "$1/lib/platform.sh"
        source "$1/lib/modules.sh"; source "$1/lib/cis.sh"
        UH_QUIET_CHECKS=true LOG_FILE=/dev/null
        UH_PROFILE=strict
        grep() {
            # Intercept only the login.defs / PASS_MAX_DAYS query.
            if [[ "$*" == *"/etc/login.defs"* && "$*" == *"PASS_MAX_DAYS"* ]]; then
                [[ -n "$DAYS" ]] && printf "PASS_MAX_DAYS %s\n" "$DAYS"
                return 0
            fi
            command grep "$@"
        }
        run_cis_checks >/dev/null 2>&1
        printf "%s\n" "${CHECK_RESULTS[@]}"
    ' _ "$REPO"
}

# Compliant: 365 passes, 90 passes, 0 passes.
for d in 365 90 0; do
    out=$(maxage_check "$d")
    grep -qxF "Password max age is 365 days or fewer|true|" <<< "$out" \
        && pass_msg "Password max age passes at ${d}" \
        || fail "Password max age should pass at ${d}: $(grep -F "Password" <<< "$out")"
done

# Non-compliant: 366 fails, 99999 fails.
for d in 366 99999; do
    out=$(maxage_check "$d")
    grep -q "^Password max age is 365 days or fewer|false|" <<< "$out" \
        && pass_msg "Password max age fails at ${d}" \
        || fail "Password max age should fail at ${d}: $(grep -F "Password" <<< "$out")"
done

# Unset (field missing from login.defs): fails with "unset" detail.
out=$(maxage_check "")
grep -q "^Password max age is 365 days or fewer|false|.*unset" <<< "$out" \
    && pass_msg "Password max age fails and names 'unset' when the field is missing" \
    || fail "Password max age should fail with 'unset' when missing: $(grep -F "Password" <<< "$out")"

# Modern profile: the check is waived regardless of value.
out=$(DAYS=99999 PROFILE=modern bash -c '
    source "$1/lib/core.sh"; source "$1/lib/platform.sh"
    source "$1/lib/modules.sh"; source "$1/lib/cis.sh"
    UH_QUIET_CHECKS=true LOG_FILE=/dev/null UH_PROFILE="$PROFILE"
    grep() {
        if [[ "$*" == *"/etc/login.defs"* && "$*" == *"PASS_MAX_DAYS"* ]]; then
            printf "PASS_MAX_DAYS %s\n" "$DAYS"; return 0
        fi
        command grep "$@"
    }
    run_cis_checks >/dev/null 2>&1
    printf "%s\n" "${CHECK_RESULTS[@]}"' _ "$REPO")
grep -q "^Password max age is 365 days or fewer|waived|" <<< "$out" \
    && pass_msg "Password max age is waived under the modern profile" \
    || fail "Password max age should be waived under modern profile: $(grep -F "Password" <<< "$out")"
finish
