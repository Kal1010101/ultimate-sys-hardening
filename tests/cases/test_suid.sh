#!/bin/bash
# SUID hardening must strip non-essential bits but preserve the safe list.
# fusermount is explicitly guarded — stripping it breaks Flatpak and FUSE.
source "${REPO_ROOT:-/repo}/tests/lib/assert.sh"
require_root

# Create a decoy SUID binary that SHOULD be stripped
cp /bin/true /usr/local/bin/uh-decoy 2>/dev/null || skip "cannot create decoy binary"
chmod 4755 /usr/local/bin/uh-decoy

# And a fake fusermount that must NOT be stripped
mkdir -p /usr/bin
cp /bin/true /usr/bin/fusermount 2>/dev/null || true
chmod 4755 /usr/bin/fusermount 2>/dev/null || true

# Helpers the desktop needs, at each distro's own path (Arch and Fedora 42+
# keep unix_chkpwd in /usr/bin): note which ones have SUID before the run.
desktop_helpers=(/usr/bin/unix_chkpwd /usr/sbin/unix_chkpwd /sbin/unix_chkpwd
    /usr/lib/dbus-daemon-launch-helper /usr/lib/dbus-1.0/dbus-daemon-launch-helper
    /usr/libexec/dbus-1/dbus-daemon-launch-helper)
suid_before=()
for h in "${desktop_helpers[@]}"; do
    [[ -f "$h" && ! -L "$h" && -u "$h" ]] && suid_before+=("$h")
done

run_hardening --auto-mode >/dev/null

for h in "${suid_before[@]}"; do
    [[ -u "$h" ]] && pass_msg "$h kept SUID" \
                  || fail "$h lost SUID — the lock screen can no longer check passwords"
done

# Decoy lost its SUID
if [[ -u /usr/local/bin/uh-decoy ]]; then
    fail "decoy binary still has SUID — hardening did not strip it"
else
    pass_msg "decoy binary SUID stripped"
fi

# fusermount kept its SUID (Flatpak regression guard)
if [[ -f /usr/bin/fusermount ]]; then
    if [[ -u /usr/bin/fusermount ]]; then
        pass_msg "fusermount SUID preserved (Flatpak safe)"
    else
        fail "fusermount lost SUID — this breaks Flatpak and FUSE mounts"
    fi
fi

# sudo must never lose SUID — that's an unrecoverable box
if [[ -f /usr/bin/sudo ]]; then
    [[ -u /usr/bin/sudo ]] && pass_msg "sudo SUID preserved" \
                           || fail "sudo lost SUID — system is now unrecoverable"
fi

# Inventory recorded for revert
inv=$(find /root -name 'suid_sgid_original_perms.txt' 2>/dev/null | head -1)
[[ -n "$inv" ]] && pass_msg "SUID inventory recorded" || fail "no SUID inventory written"
finish
