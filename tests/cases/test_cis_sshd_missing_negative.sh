#!/bin/bash
# The "sshd_config present" check must fire and record false when
# /etc/ssh/sshd_config is absent. On a container with openssh-server installed
# the file always exists, so the check never ran on the test bench: moving it
# aside and restoring is the only way to exercise the file-missing branch.
# Needs root; the container harness provides it.
source "${REPO_ROOT:-/repo}/tests/lib/assert.sh"
REPO="${REPO_ROOT:-/repo}"
require_root
require_file /etc/ssh/sshd_config

backup=$(mktemp)
mv /etc/ssh/sshd_config "$backup"
# Always restore, whatever exits this script: failed assertion, early exit,
# killed process. Without this a subsequent test on the same container would
# see no sshd_config and misfire.
trap 'mv -f "$backup" /etc/ssh/sshd_config 2>/dev/null' EXIT

out=$(bash -c '
    source "$1/lib/core.sh"; source "$1/lib/platform.sh"
    source "$1/lib/modules.sh"; source "$1/lib/cis.sh"
    UH_QUIET_CHECKS=true LOG_FILE=/dev/null
    run_cis_checks >/dev/null 2>&1
    printf "%s\n" "${CHECK_RESULTS[@]}"' _ "$REPO")

grep -q "^sshd_config present|false|" <<< "$out" \
    && pass_msg "sshd_config present fails when /etc/ssh/sshd_config is absent" \
    || fail "should fail when sshd_config is missing: $(grep -F "sshd_config" <<< "$out")"

# With the config absent, none of the SSH keyword checks should record a line.
# They used to run and all report 'unset'; the enclosing [[ -f ]] guards them.
for label in "SSH root login disabled" "SSH password authentication disabled" \
             "SSH X11 forwarding disabled" "SSH empty passwords rejected" \
             "SSH MaxAuthTries is 3 or fewer"; do
    if grep -qF "${label}|" <<< "$out"; then
        fail "'${label}' should not record when sshd_config is missing: $(grep -F "$label" <<< "$out")"
    else
        pass_msg "'${label}' is skipped when sshd_config is missing"
    fi
done

finish
