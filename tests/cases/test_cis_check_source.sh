#!/bin/bash
# Every check says where it comes from: cis (a CIS Benchmark control), stig
# (a DISA STIG control that CIS does not have) or hardening (this tool's own
# choice). The score mixes all three, so the reports must not imply the whole
# of it is CIS. Read-only and needs no root: fixed results are fed to the
# report functions.
source "${REPO_ROOT:-/repo}/tests/lib/assert.sh"
REPO="${REPO_ROOT:-/repo}"

# $1 = label. Prints its source.
source_of() {
    bash -c 'source "$1/lib/core.sh"; source "$1/lib/platform.sh"; source "$1/lib/modules.sh"
             source "$1/lib/cis.sh"; cis_check_source "$2"' _ "$REPO" "$1"
}
expect_source() {
    local got; got=$(source_of "$1")
    [[ "$got" == "$2" ]] && pass_msg "'$1' is $2" || fail "'$1' is '$got', expected $2"
}
expect_source "SSH root login disabled"                    cis
expect_source "SSH MaxAuthTries is 3 or fewer"             cis
expect_source "SSH password authentication disabled"       hardening
expect_source "fail2ban is running"                        hardening
expect_source "auditd is running"                          cis
expect_source "/tmp mounted noexec"                        cis
expect_source "/home is a separate partition"              cis
expect_source "ASLR fully enabled"                         cis
expect_source "IP forwarding disabled"                     cis
expect_source "Kernel log restricted to root"              stig
expect_source "Kernel pointers hidden"                     stig
expect_source "/etc/shadow permissions are 640 or stricter" cis
expect_source "Uncommon protocols blacklisted"             cis
expect_source "Something new"                              hardening

# JSON carries it per check, and a SARIF rule carries it as a property.
out=$(bash -c 'source "$1/lib/core.sh"; source "$1/lib/platform.sh"; source "$1/lib/modules.sh"
               source "$1/lib/cis.sh"; LOG_FILE=/dev/null
               CHECKS_PASSED=1 CHECKS_FAILED=1 CHECKS_UNCHECKED=0 CIS_SCORE=50
               CHECK_RESULTS=("Kernel pointers hidden|false|x" "SSH root login disabled|true|")
               cis_report_json; cis_report_sarif' _ "$REPO" 2>&1)
grep -q '"title": "Kernel pointers hidden".*"source": "stig"' <<< "$out" \
    && pass_msg "JSON: a STIG check says stig" || fail "JSON lacks source stig: $out"
grep -q '"title": "SSH root login disabled".*"source": "cis"' <<< "$out" \
    && pass_msg "JSON: a CIS check says cis" || fail "JSON lacks source cis"
grep -q '"properties": {"source": "stig"}' <<< "$out" \
    && pass_msg "SARIF: the rule carries its source" || fail "SARIF rule lacks source"

# The terminal footer says how much of the score is not CIS.
out=$(bash -c 'source "$1/lib/core.sh"; source "$1/lib/platform.sh"; source "$1/lib/modules.sh"
               source "$1/lib/cis.sh"; LOG_FILE=/dev/null
               CHECKS_PASSED=1 CHECKS_FAILED=1 CHECKS_UNCHECKED=0
               CHECK_RESULTS=("Kernel pointers hidden|false|x" "SSH root login disabled|true|")
               print_cis_score' _ "$REPO" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
assert_output_contains "$out" '1 of 2 scored check\(s\) are not CIS controls' \
    "the footer counts the scored checks that are not CIS"
finish
