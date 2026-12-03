#!/bin/bash
# The "Uncommon protocols/filesystems blacklisted" checks must flag false when
# at least one of the named modules is loadable (not blacklisted or installed
# as a no-op). modprobe is stubbed so the test controls --showconfig output.
# Needs no root.
source "${REPO_ROOT:-/repo}/tests/lib/assert.sh"
REPO="${REPO_ROOT:-/repo}"

# $1 = modprobe --showconfig output. Prints CHECK_RESULTS.
blacklist_check() {
    local cfg=$1
    MODPROBE_CFG="$cfg" bash -c '
        source "$1/lib/core.sh"; source "$1/lib/platform.sh"
        source "$1/lib/modules.sh"; source "$1/lib/cis.sh"
        UH_QUIET_CHECKS=true LOG_FILE=/dev/null
        modprobe() {
            [[ "$1" == "--showconfig" ]] && { printf "%s\n" "$MODPROBE_CFG"; return 0; }
            command modprobe "$@"
        }
        # squashfs waive would hide a real gap. Keep squashfs out of the wanted
        # set by shadowing the "needed" predicate to false.
        _squashfs_required() { return 1; }
        run_cis_checks >/dev/null 2>&1
        printf "%s\n" "${CHECK_RESULTS[@]}"
    ' _ "$REPO"
}

# Build a config line per protocol and filesystem the tool blacklists, so both
# checks start from a fully-covered baseline, then drop one and re-run.
full_cfg() {
    local mod
    for mod in "${UH_BLACKLIST_PROTOCOLS[@]}" "${UH_BLACKLIST_FILESYSTEMS[@]}"; do
        printf 'blacklist %s\n' "$mod"
    done
}

# Prime the arrays so full_cfg has something to iterate over.
# shellcheck disable=SC1091
source "$REPO/lib/core.sh"; source "$REPO/lib/platform.sh"; source "$REPO/lib/modules.sh"

# Full coverage: both checks pass.
out=$(blacklist_check "$(full_cfg)")
for group in protocols filesystems; do
    grep -qxF "Uncommon ${group} blacklisted|true|" <<< "$out" \
        && pass_msg "Uncommon ${group} passes when all are blacklisted" \
        || fail "Uncommon ${group} should pass: $(grep -F "Uncommon" <<< "$out")"
done

# Drop one protocol from the config (whichever is first in the array).
drop_one=${UH_BLACKLIST_PROTOCOLS[0]}
partial=$(full_cfg | grep -v "^blacklist ${drop_one}$")
out=$(blacklist_check "$partial")
grep -q "^Uncommon protocols blacklisted|false|" <<< "$out" \
    && pass_msg "Uncommon protocols fails when '${drop_one}' is loadable" \
    || fail "Uncommon protocols should fail when '${drop_one}' is missing"
grep -qxF "Uncommon filesystems blacklisted|true|" <<< "$out" \
    && pass_msg "Uncommon filesystems still passes when only a protocol is missing" \
    || fail "Uncommon filesystems should still pass"

# Empty config: both fail.
out=$(blacklist_check "")
for group in protocols filesystems; do
    grep -q "^Uncommon ${group} blacklisted|false|" <<< "$out" \
        && pass_msg "Uncommon ${group} fails on empty modprobe config" \
        || fail "Uncommon ${group} should fail on empty config"
done

# `install mod /bin/true` style no-op must also count as blacklisted (the real
# check matches either `blacklist` or `install`).
only_installs=$(while read -r line; do
    printf 'install %s /bin/true\n' "${line#blacklist }"
done <<< "$(full_cfg)")
out=$(blacklist_check "$only_installs")
for group in protocols filesystems; do
    grep -qxF "Uncommon ${group} blacklisted|true|" <<< "$out" \
        && pass_msg "Uncommon ${group} passes with 'install ... /bin/true' entries" \
        || fail "Uncommon ${group} should pass on install-style entries"
done
finish
