#!/bin/bash
# The partition separation checks (/home, /tmp, /var, /var/log, /var/tmp) must
# flag false when the directory is not its own mount point. The `mount` command
# is stubbed so the test picks the mount state, not the test host's. Needs no
# root.
source "${REPO_ROOT:-/repo}/tests/lib/assert.sh"
REPO="${REPO_ROOT:-/repo}"

# $1 = mount output lines, one per mount (empty for none). Prints CHECK_RESULTS.
partitions_check() {
    local mount_out=$1
    MOUNT_OUT="$mount_out" bash -c '
        source "$1/lib/core.sh"; source "$1/lib/platform.sh"
        source "$1/lib/modules.sh"; source "$1/lib/cis.sh"
        UH_QUIET_CHECKS=true LOG_FILE=/dev/null
        mount() { printf "%s\n" "$MOUNT_OUT"; }
        run_cis_checks >/dev/null 2>&1
        printf "%s\n" "${CHECK_RESULTS[@]}"
    ' _ "$REPO"
}

# All five mounted: every check passes.
all_mounts="/dev/sda1 on /home type ext4 (rw)
/dev/sda2 on /tmp type ext4 (rw,noexec)
/dev/sda3 on /var type ext4 (rw)
/dev/sda4 on /var/log type ext4 (rw)
/dev/sda5 on /var/tmp type ext4 (rw)"
out=$(partitions_check "$all_mounts")
for part in /home /tmp /var /var/log /var/tmp; do
    grep -qxF "${part} is a separate partition|true|" <<< "$out" \
        && pass_msg "${part} passes when it appears in mount output" \
        || fail "${part} should pass: $(grep -F "$part is a separate" <<< "$out")"
done

# None mounted: every check fails.
out=$(partitions_check "")
for part in /home /tmp /var /var/log /var/tmp; do
    grep -q "^${part} is a separate partition|false|" <<< "$out" \
        && pass_msg "${part} fails when no mount matches" \
        || fail "${part} should fail: $(grep -F "$part is a separate" <<< "$out")"
done

# Partial: only /home. /home passes, the rest fail.
out=$(partitions_check "/dev/sda1 on /home type ext4 (rw)")
grep -qxF "/home is a separate partition|true|" <<< "$out" \
    && pass_msg "/home passes" || fail "/home should pass"
for part in /tmp /var /var/log /var/tmp; do
    grep -q "^${part} is a separate partition|false|" <<< "$out" \
        && pass_msg "${part} fails when only /home is mounted" \
        || fail "${part} should fail when only /home is mounted"
done

# Guards against the "on /var/log " substring matching /var: the pattern is
# anchored on the exact mount point.
out=$(partitions_check "/dev/sda1 on /var/log type ext4 (rw)")
grep -q "^/var is a separate partition|false|" <<< "$out" \
    && pass_msg "/var fails when only /var/log is mounted (prefix guard)" \
    || fail "/var should fail if only /var/log is mounted"
finish
