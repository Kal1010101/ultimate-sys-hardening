#!/bin/bash
# Module 3 opens the port sshd actually listens on, not 22. Every backend
# hard-coded 22 (ufw's "allow ssh" is 22/tcp from /etc/services), so on a host
# with sshd on another port, enabling the default-deny firewall locked SSH out.
# Seen on an Ubuntu 24.04 dev server with sshd on 22283.
#
# sshd is a stub (_sshd_ports), as are ufw, firewall-cmd and nft. Needs no root.
source "${REPO_ROOT:-/repo}/tests/lib/assert.sh"
REPO="${REPO_ROOT:-/repo}"

W="${TMPDIR:-/tmp}/uh_fwport_$$"; rm -rf "$W"; mkdir -p "$W"
trap 'rm -rf "$W"' EXIT

run_backend() {   # $1 = sshd ports (one per line), $2 = backend function
    : > "$W/calls"; : > "$W/nft_rules"
    bash -c "set -uo pipefail
        source '$REPO/lib/core.sh'; source '$REPO/lib/platform.sh'; source '$REPO/lib/modules.sh'
        DRY_RUN=false; LOG_FILE='$W/run.log'; DISTRO_TYPE=alpine
        UH_NFT_CONF='$W/conf'; UH_NFT_TABLE_FILE='$W/table'; BACKUP_GENESIS_DIR='$W/genesis'
        _sshd_ports() { printf '%s\n' $1; }
        backup_file() { :; }; count_fix() { :; }; enable_service() { :; }; is_service_active() { return 0; }
        is_service_enabled() { return 0; }; enable_service_at_boot() { :; }
        systemctl() { return 1; }; fail2ban-client() { return 0; }
        ufw() { echo \"UFW \$*\" >> '$W/calls'; return 0; }
        firewall-cmd() {
            echo \"FWCMD \$*\" >> '$W/calls'
            case \"\$*\" in --state) echo running ;; --get-default-zone) echo drop ;; esac
            return 0
        }
        nft() {
            local a=\"\$*\"
            echo \"NFT \$a\" >> '$W/calls'
            case \"\$a\" in
                'add rule inet uh_filter input tcp dport '*) printf '\\t\\t%s\\n' \"\${a#add rule inet uh_filter input }\" >> '$W/nft_rules' ;;
                'list chain inet uh_filter input') echo 'policy drop;'; cat '$W/nft_rules' ;;
            esac
            return 0
        }
        $2" > "$W/out" 2>&1
}

calls() { cat "$W/calls"; }

# --- sshd on a non-default port ----------------------------------------------
run_backend 22283 _fw_ufw
assert_output_contains "$(calls)" '^UFW allow 22283/tcp$' "ufw: sshd's port 22283 is allowed"

run_backend 22283 _fw_firewalld
assert_output_contains "$(calls)" '^FWCMD --permanent --add-port=22283/tcp$' "firewalld: sshd's port 22283 is added"

run_backend 22283 _fw_nftables
assert_output_contains "$(calls)" 'add rule inet uh_filter input tcp dport 22283 accept' "nftables: sshd's port 22283 is accepted"
if grep -q 'SSH accept rule did not load' "$W/out"; then
    fail "nftables: the table was removed again, as if the SSH rule had not loaded: $(cat "$W/out")"
else
    pass_msg "nftables: the 22283 rule counts as the SSH accept rule"
fi

# --- two Port lines: both are opened -----------------------------------------
run_backend "22 2222" _fw_ufw
assert_output_contains "$(calls)" '^UFW allow ssh$'       "ufw: port 22 still allowed as ssh"
assert_output_contains "$(calls)" '^UFW allow 2222/tcp$'  "ufw: and the second port 2222"

# --- default port 22 is unchanged --------------------------------------------
run_backend 22 _fw_ufw
assert_output_contains "$(calls)" '^UFW allow ssh$' "ufw: port 22 is allowed as ssh, as before"
if grep -q -- '--add-port' <(run_backend 22 _fw_firewalld; calls); then
    fail "firewalld: port 22 added as a port as well as the ssh service"
else
    pass_msg "firewalld: port 22 only through the ssh service, as before"
fi

finish
