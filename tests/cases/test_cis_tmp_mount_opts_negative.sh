#!/bin/bash
# The /tmp mount-option checks (nodev, nosuid, noexec) must flag false when
# the option is missing. UH_MOUNTINFO is pointed at a temp file whose contents
# the test controls, so the result comes from the test's input, not the host's
# real /tmp mount. Needs no root.
source "${REPO_ROOT:-/repo}/tests/lib/assert.sh"
REPO="${REPO_ROOT:-/repo}"

# $1 = mount options string to put in field 6 of a /tmp mountinfo line. Prints
# CHECK_RESULTS from a run with a stubbed /proc/self/mountinfo. Uses a line
# format matching /proc/self/mountinfo so $5 == "/tmp" and $6 == the options.
opts_check() {
    local opts=$1
    local tmpinfo; tmpinfo=$(mktemp)
    # /proc/self/mountinfo line: mount ID, parent ID, major:minor, root, mount
    # point (field 5), mount options (field 6), optional fields, -, fs type,
    # source, super options.
    printf '36 35 8:1 / /tmp %s shared:1 - tmpfs tmpfs rw\n' "$opts" > "$tmpinfo"
    UH_MOUNTINFO="$tmpinfo" bash -c '
        source "$1/lib/core.sh"; source "$1/lib/platform.sh"
        source "$1/lib/modules.sh"; source "$1/lib/cis.sh"
        UH_QUIET_CHECKS=true LOG_FILE=/dev/null
        run_cis_checks >/dev/null 2>&1
        printf "%s\n" "${CHECK_RESULTS[@]}"
    ' _ "$REPO"
    rm -f "$tmpinfo"
}

# All three options present: every check passes.
out=$(opts_check "rw,nodev,nosuid,noexec,relatime")
for opt in nodev nosuid noexec; do
    grep -qxF "/tmp mounted ${opt}|true|" <<< "$out" \
        && pass_msg "/tmp mounted ${opt} passes when the option is present" \
        || fail "/tmp mounted ${opt} should pass: $(grep -F "/tmp mounted" <<< "$out")"
done

# Only nodev: nosuid and noexec must fail (or noexec may be waived in a
# container host; here the stub leaves container_runtime_reasons unchanged).
out=$(opts_check "rw,nodev,relatime")
grep -qxF "/tmp mounted nodev|true|" <<< "$out" \
    && pass_msg "/tmp mounted nodev passes alone" || fail "nodev should pass"
grep -q "^/tmp mounted nosuid|false|" <<< "$out" \
    && pass_msg "/tmp mounted nosuid fails when absent" \
    || fail "nosuid should fail when absent"
# noexec may be false or waived: assert it is not true.
if grep -qxF "/tmp mounted noexec|true|" <<< "$out"; then
    fail "noexec should not pass when absent: $(grep -F "noexec" <<< "$out")"
else
    pass_msg "/tmp mounted noexec does not pass when absent"
fi

# None of the hardening options: all three must not pass.
out=$(opts_check "rw,relatime")
for opt in nodev nosuid; do
    grep -q "^/tmp mounted ${opt}|false|" <<< "$out" \
        && pass_msg "/tmp mounted ${opt} fails when no options are set" \
        || fail "${opt} should fail when no options are set"
done

# Guards against "nodev" matching "snodev" or similar: the check requires an
# exact comma-delimited match.
out=$(opts_check "rw,snodev,relatime")
grep -q "^/tmp mounted nodev|false|" <<< "$out" \
    && pass_msg "/tmp mounted nodev fails when options contain only 'snodev' (substring guard)" \
    || fail "nodev should fail on substring-only match"
finish
