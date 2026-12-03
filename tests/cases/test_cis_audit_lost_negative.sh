#!/bin/bash
# The "No audit events lost" check must flag false when auditctl -s reports a
# positive "lost" count, and record "unchecked" when auditctl cannot report.
# is_service_active, auditctl and _cis_running_as_root are stubbed so the test
# needs no root and no real auditd. Linux-only gate is bypassed by sourcing.
source "${REPO_ROOT:-/repo}/tests/lib/assert.sh"
REPO="${REPO_ROOT:-/repo}"

# $1 = auditctl -s output. $2 = "root" or "user" (controls the privilege gate).
# Prints CHECK_RESULTS.
audit_check() {
    local astat=$1 priv=$2
    ASTAT="$astat" PRIV="$priv" bash -c '
        source "$1/lib/core.sh"; source "$1/lib/platform.sh"
        source "$1/lib/modules.sh"; source "$1/lib/cis.sh"
        UH_QUIET_CHECKS=true LOG_FILE=/dev/null
        is_service_active() { [[ "$1" == "auditd" ]]; }
        auditctl() { [[ "$1" == "-s" ]] && printf "%s\n" "$ASTAT"; }
        _cis_running_as_root() { [[ "$PRIV" == "root" ]]; }
        run_cis_checks >/dev/null 2>&1
        printf "%s\n" "${CHECK_RESULTS[@]}"
    ' _ "$REPO"
}

# Lost = 0: passes.
out=$(audit_check "lost 0
backlog_limit 1024
backlog 5" "root")
grep -qxF "No audit events lost|true|" <<< "$out" \
    && pass_msg "No audit events lost passes when lost=0" \
    || fail "should pass at lost=0: $(grep -F "audit events" <<< "$out")"

# Lost > 0: fails, and the detail names the count and the buffer sizes.
out=$(audit_check "lost 42
backlog_limit 8192
backlog 12" "root")
grep -q "^No audit events lost|false|42 lost since boot" <<< "$out" \
    && pass_msg "No audit events lost fails when lost=42 and names the count" \
    || fail "should fail at lost=42 with named count: $(grep -F "audit events" <<< "$out")"
grep -F "buffer 8192" <<< "$out" >/dev/null \
    && pass_msg "detail names the buffer size" \
    || fail "detail should include the buffer size"

# auditctl -s does not report lost: unchecked, not failed.
out=$(audit_check "" "root")
grep -q "^No audit events lost|unchecked|" <<< "$out" \
    && pass_msg "No audit events lost is unchecked when auditctl -s returns nothing" \
    || fail "should be unchecked on empty auditctl: $(grep -F "audit events" <<< "$out")"

# auditctl reports a non-numeric lost field: unchecked (the regex guard trips).
out=$(audit_check "lost abc
backlog_limit 1024" "root")
grep -q "^No audit events lost|unchecked|" <<< "$out" \
    && pass_msg "No audit events lost is unchecked when lost is non-numeric" \
    || fail "should be unchecked when lost is non-numeric"

# Non-root: unchecked with a note about needing root.
out=$(audit_check "lost 0" "user")
grep -q "^No audit events lost|unchecked|.*needs root" <<< "$out" \
    && pass_msg "No audit events lost is unchecked as non-root" \
    || fail "should be unchecked as non-root with 'needs root' detail"
finish
