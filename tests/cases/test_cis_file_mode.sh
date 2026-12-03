#!/bin/bash
# "640 or stricter" means no permission bit beyond 640, not a number that is
# at most 640: 604 is below 640 as a number yet leaves the file readable and
# writable by everyone. stat is stubbed, so the test needs no root.
source "${REPO_ROOT:-/repo}/tests/lib/assert.sh"
REPO="${REPO_ROOT:-/repo}"

# $1 = file, $2 = mode stat reports. Prints that file's permission check.
perm_result() {
    bash -c '
        source "$1/lib/core.sh"; source "$1/lib/platform.sh"; source "$1/lib/modules.sh"
        source "$1/lib/cis.sh"; UH_QUIET_CHECKS=true LOG_FILE=/dev/null
        FILE=$2 MODE=$3
        stat() {
            case "$*" in
                *"%a"*)    [[ "$*" == *"$FILE"* ]] && echo "$MODE" || command stat "$@" ;;
                *"%U:%G"*) [[ "$*" == *"$FILE"* ]] && echo root:root || command stat "$@" ;;
                *) command stat "$@" ;;
            esac
        }
        run_cis_checks >/dev/null 2>&1
        printf "%s\n" "${CHECK_RESULTS[@]}" | grep -F "$FILE permissions"' _ "$REPO" "$1" "$2"
}
expect() {   # $1 = file, $2 = mode, $3 = true|false
    local got; got=$(perm_result "$1" "$2")
    [[ "$got" == *"|$3|"* ]] && pass_msg "$1 mode $2 -> $3" || fail "$1 mode $2 expected $3, got: $got"
}
require_file /etc/passwd; require_file /etc/shadow
expect /etc/passwd 644 true
expect /etc/passwd 600 true
expect /etc/passwd 444 true
expect /etc/passwd 664 false
expect /etc/passwd 646 false
expect /etc/passwd 755 false
expect /etc/shadow 640 true
expect /etc/shadow 600 true
expect /etc/shadow 000 true
expect /etc/shadow 604 false
expect /etc/shadow 644 false
expect /etc/shadow 660 false
expect /etc/shadow 4640 false
finish
