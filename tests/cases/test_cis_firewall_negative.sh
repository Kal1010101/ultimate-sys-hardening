#!/bin/bash
# The "Firewall is active" check must flag false when every backend (nftables,
# ufw, firewalld, pf, and module 3's own nftables table) is inactive. The
# original scan only verified that A backend passing records true; nothing
# proved the check actually fails when none does. is_service_active and the
# ufw/nft commands are stubbed. Needs no root (we stub _cis_running_as_root
# too so the "unchecked" path does not mask the false path).
source "${REPO_ROOT:-/repo}/tests/lib/assert.sh"
REPO="${REPO_ROOT:-/repo}"

# $1 = space-separated list of services that should report active.
# $2 = "active" (or "inactive") for `ufw status`.
# $3 = 0|1 exit code for `nft list chain inet uh_filter input`.
firewall_check() {
    local active=$1 ufw_status=$2 nft_exit=$3
    ACTIVE=" $active " UFW_STATUS="$ufw_status" NFT_EXIT="$nft_exit" bash -c '
        source "$1/lib/core.sh"; source "$1/lib/platform.sh"
        source "$1/lib/modules.sh"; source "$1/lib/cis.sh"
        UH_QUIET_CHECKS=true LOG_FILE=/dev/null
        is_service_active() { [[ "$ACTIVE" == *" $1 "* ]]; }
        _cis_running_as_root() { return 0; }
        ufw() { [[ "$1" == "status" ]] && printf "Status: %s\n" "$UFW_STATUS"; }
        nft() { if [[ "$1 $2" == "list chain" ]]; then return "$NFT_EXIT"; fi; return 0; }
        run_cis_checks >/dev/null 2>&1
        printf "%s\n" "${CHECK_RESULTS[@]}"
    ' _ "$REPO"
}

# nftables service active: passes.
out=$(firewall_check "nftables" "inactive" 1)
grep -qxF "Firewall is active|true|" <<< "$out" \
    && pass_msg "Firewall passes when nftables service is active" \
    || fail "Firewall should pass with nftables active: $(grep -F Firewall <<< "$out")"

# firewalld active: passes.
out=$(firewall_check "firewalld" "inactive" 1)
grep -qxF "Firewall is active|true|" <<< "$out" \
    && pass_msg "Firewall passes when firewalld is active" \
    || fail "Firewall should pass with firewalld active"

# ufw active via `ufw status` saying "active" even while systemctl is not:
out=$(firewall_check "" "active" 1)
grep -qxF "Firewall is active|true|" <<< "$out" \
    && pass_msg "Firewall passes when `ufw status` reports active" \
    || fail "Firewall should pass when ufw status is active"

# module 3's own nftables table loaded (nft list ... succeeds, exit 0):
out=$(firewall_check "" "inactive" 0)
grep -qxF "Firewall is active|true|" <<< "$out" \
    && pass_msg "Firewall passes when module 3's nft table is loaded" \
    || fail "Firewall should pass when nft table is loaded"

# Nothing active anywhere: must fail.
out=$(firewall_check "" "inactive" 1)
grep -q "^Firewall is active|false|" <<< "$out" \
    && pass_msg "Firewall fails when no backend is active" \
    || fail "Firewall should fail when nothing is active: $(grep -F Firewall <<< "$out")"
finish
