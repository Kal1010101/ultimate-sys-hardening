#!/bin/bash
# detect_platform() maps /etc/os-release to a distro family. A distro whose ID
# is not listed falls through to ID_LIKE, and with no usable ID_LIKE to debian,
# so an Arch derivative that drops ID_LIKE would get apt paths with no warning.
#
# Omarchy (Arch with Hyprland) ships ID=omarchy and ID_LIKE=arch. It worked
# only through ID_LIKE; it is now listed by ID, so it stays arch even if a
# later release drops that line.
#
# UH_OS_RELEASE points detection at a fake os-release. Needs no root.
source "${REPO_ROOT:-/repo}/tests/lib/assert.sh"
REPO="${REPO_ROOT:-/repo}"

export LOG_FILE="${TMPDIR:-/tmp}/uh_detect_ids_$$.log"
fake=$(mktemp) || { echo "mktemp failed" >&2; exit 1; }
trap 'rm -f "$fake" "$LOG_FILE"' EXIT

detect_with() {   # <os-release body> -> the family detect_platform prints
    printf '%s\n' "$1" > "$fake"
    UH_OS_RELEASE="$fake" bash -c "set -euo pipefail
        source '$REPO/lib/core.sh'; source '$REPO/lib/platform.sh'
        uname() { echo Linux; }
        detect_platform" 2>&1
}

expect_family() {   # <want> <os-release body> <what is checked>
    local got; got=$(detect_with "$2")
    if [[ "$got" == "$1" ]]; then
        pass_msg "$3"
    else
        fail "$3: detected as '$got', want $1"
    fi
}

expect_family arch   $'NAME="Omarchy"\nID=omarchy\nID_LIKE=arch'  "Omarchy (ID=omarchy, ID_LIKE=arch) is arch"
expect_family arch   $'NAME="Omarchy"\nID=omarchy'                 "Omarchy without ID_LIKE is still arch, not the debian fallback"
expect_family arch   $'NAME="Arch Linux"\nID=arch'                 "plain Arch is still arch"
expect_family arch   $'NAME="Something"\nID=somethingnew\nID_LIKE=arch' "an unlisted ID still falls through to ID_LIKE"
expect_family debian $'NAME="Debian"\nID=debian'                   "Debian is unchanged"

finish
