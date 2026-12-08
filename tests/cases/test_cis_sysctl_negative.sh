#!/bin/bash
# Each kernel-parameter compliance check must reject a wrong sysctl value. The scan
# used to only prove checks ran without errors; nothing asserted each specific
# check actually fails when the hardened value is missing. sysctl is stubbed to
# feed each check both a passing value and a failing one, and the result is
# asserted for each. Needs no root.
#
# forwarding_keep_reason is unset so the ip_forward router exemption cannot
# fire: a wrong ip_forward value must fail here, not be waived.
source "${REPO_ROOT:-/repo}/tests/lib/assert.sh"
REPO="${REPO_ROOT:-/repo}"

# $1 = sysctl key, $2 = value sysctl -n should return. Runs the compliance checks and
# prints all CHECK_RESULTS lines.
sysctl_check() {
    local key=$1 value=$2
    KEY="$key" VALUE="$value" bash -c '
        source "$1/lib/core.sh"; source "$1/lib/platform.sh"
        source "$1/lib/modules.sh"; source "$1/lib/cis.sh"
        UH_QUIET_CHECKS=true LOG_FILE=/dev/null
        sysctl() {
            if [[ "$1" == "-n" && "$2" == "$KEY" ]]; then
                printf "%s\n" "$VALUE"
                return 0
            fi
            command sysctl "$@" 2>/dev/null
        }
        unset -f forwarding_keep_reason 2>/dev/null
        run_cis_checks >/dev/null 2>&1
        printf "%s\n" "${CHECK_RESULTS[@]}"
    ' _ "$REPO"
}

# key | hardened value | wrong value | label
declare -a specs=(
    "kernel.randomize_va_space|2|0|ASLR fully enabled"
    "net.ipv4.ip_forward|0|1|IP forwarding disabled"
    "net.ipv4.tcp_syncookies|1|0|TCP SYN cookies enabled"
    "fs.suid_dumpable|0|2|SUID core dumps disabled"
    "kernel.dmesg_restrict|1|0|Kernel log restricted to root"
    "kernel.kptr_restrict|2|0|Kernel pointers hidden"
)
for spec in "${specs[@]}"; do
    IFS="|" read -r key good bad label <<< "$spec"

    out=$(sysctl_check "$key" "$good")
    grep -qxF "${label}|true|" <<< "$out" \
        && pass_msg "$label passes when ${key}=${good}" \
        || fail "$label did not pass on ${key}=${good}: $(grep -F "$label" <<< "$out")"

    out=$(sysctl_check "$key" "$bad")
    grep -q "^${label}|false|" <<< "$out" \
        && pass_msg "$label fails when ${key}=${bad}" \
        || fail "$label did not fail on ${key}=${bad}: $(grep -F "$label" <<< "$out")"
done
finish
