#!/bin/bash
# The account-file checks need the right owner and group as well as the mode:
# a 640 /etc/shadow owned by an ordinary user is not compliant. root:root is
# right for all four files; shadow and gshadow may also be root:shadow, as on
# Debian and Ubuntu. stat is stubbed, so the test needs no root and touches no
# real file.
source "${REPO_ROOT:-/repo}/tests/lib/assert.sh"
REPO="${REPO_ROOT:-/repo}"

# $1 = file, $2 = mode stat reports, $3 = owner:group stat reports.
# Prints the result line of that file's permission check.
perm_result() {
    bash -c '
        source "$1/lib/core.sh"; source "$1/lib/platform.sh"; source "$1/lib/modules.sh"
        source "$1/lib/cis.sh"; UH_QUIET_CHECKS=true LOG_FILE=/dev/null
        FILE=$2 MODE=$3 OWNER=$4
        stat() {
            case "$*" in
                *"%a"*)  [[ "$*" == *"$FILE"* ]] && echo "$MODE" || command stat "$@" ;;
                *"%U:%G"*) [[ "$*" == *"$FILE"* ]] && echo "$OWNER" || command stat "$@" ;;
                *) command stat "$@" ;;
            esac
        }
        run_cis_checks >/dev/null 2>&1
        printf "%s\n" "${CHECK_RESULTS[@]}" | grep -F "$FILE permissions"' _ "$REPO" "$1" "$2" "$3" "$4"
}
expect() {   # $1 = file, $2 = mode, $3 = owner:group, $4 = true|false
    local got; got=$(perm_result "$1" "$2" "$3")
    [[ "$got" == *"|$4|"* ]] && pass_msg "$1 $2 $3 -> $4" || fail "$1 $2 $3 expected $4, got: $got"
}
require_file /etc/passwd; require_file /etc/shadow
expect /etc/passwd 644 root:root true
expect /etc/passwd 644 nobody:root false
expect /etc/passwd 644 root:staff false
expect /etc/shadow 640 root:root true
expect /etc/shadow 640 root:shadow true
expect /etc/shadow 640 root:staff false
expect /etc/shadow 640 bob:shadow false
expect /etc/shadow 660 root:root false
expect /etc/passwd 644 root:shadow false

got=$(perm_result /etc/shadow 640 bob:root)
grep -q 'owned by bob:root' <<< "$got" && pass_msg "the detail names the wrong owner" \
    || fail "detail does not name the owner: $got"
finish
