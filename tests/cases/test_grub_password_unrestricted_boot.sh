#!/bin/bash
# Module 16 sets a GRUB superuser. GRUB then asks for the password before it
# runs any menu entry not marked --unrestricted, and Debian/Ubuntu's
# /etc/grub.d/10_linux does not mark its entries. So the default entry waited
# at a password prompt on every boot: a VPS that rebooted unattended (kernel
# update, provider maintenance) stayed down until someone typed the password
# on the provider's console. The module now adds --unrestricted to 10_linux's
# CLASS, so booting the default entries needs no password while editing them
# and the GRUB shell still do.
#
# 10_linux and 40_custom are redirected (UH_GRUB_LINUX, UH_GRUB_CUSTOM) and
# the GRUB tools are stubs, so nothing under /etc or /boot is touched even as
# root. Needs no root.
source "${REPO_ROOT:-/repo}/tests/lib/assert.sh"
REPO="${REPO_ROOT:-/repo}"

W="${TMPDIR:-/tmp}/uh_grubunres_$$"; rm -rf "$W"; mkdir -p "$W/bin"
trap 'rm -rf "$W"' EXIT
export LOG_FILE="$W/run.log"

for c in tee date grep cat sed awk mv rm mktemp chmod stat; do
    ln -s "$(command -v "$c")" "$W/bin/$c"
done
printf '#!/bin/sh\ncat >/dev/null\necho "PBKDF2 hash of your password is grub.pbkdf2.sha512.10000.SALT.HASH"\n' \
    > "$W/bin/grub-mkpasswd-pbkdf2"
chmod 755 "$W/bin/grub-mkpasswd-pbkdf2"

# The CLASS lines of Ubuntu 24.04's /etc/grub.d/10_linux.
new_linux_script() {   # $1 = first CLASS line
    {
        echo '#! /bin/sh'
        echo 'set -e'
        echo "$1"
        echo 'if [ "x${GRUB_DISTRIBUTOR}" = "x" ] ; then'
        echo '  OS=GNU/Linux'
        echo 'else'
        echo '  CLASS="--class $(echo ${GRUB_DISTRIBUTOR} | tr '"'"'A-Z'"'"' '"'"'a-z'"'"') ${CLASS}"'
        echo 'fi'
    } > "$W/10_linux"
    chmod 755 "$W/10_linux"
    rm -f "$W/40_custom" "$W/backed_up"
}

run_mod() {
    bash -c "set -uo pipefail
        source '$REPO/lib/core.sh'; source '$REPO/lib/platform.sh'; source '$REPO/lib/modules.sh'
        PATH='$W/bin'
        DISTRO_TYPE=debian; AUTO_MODE=false; DRY_RUN=false; SKIP_BACKUP=false; BACKUP_DIR='$W'
        UH_GRUB_CUSTOM='$W/40_custom'; UH_GRUB_LINUX='$W/10_linux'
        create_backup_dir() { :; }; count_fix() { :; }; confirm_risky() { return 0; }
        backup_file() { echo \"\$1\" >> '$W/backed_up'; }
        update-grub() { :; }
        apply_grub_password" <<< $'secret\nsecret\n' > "$W/out" 2>&1
}

STOCK='CLASS="--class gnu-linux --class gnu --class os"'

# --- stock Debian/Ubuntu: default entries become unrestricted ----------------
new_linux_script "$STOCK"
run_mod
assert_file_contains "$W/40_custom" '^set superusers="root"$' "the GRUB superuser is set"
assert_file_contains "$W/10_linux" '^CLASS="--class gnu-linux --class gnu --class os --unrestricted"$' \
    "10_linux marks its entries --unrestricted, so the default entry boots without a password"
[[ "$(grep -c -- '--unrestricted' "$W/10_linux")" == 1 ]] && pass_msg "only the first CLASS line is changed (the second builds on it)" \
    || fail "--unrestricted added more than once: $(grep -- '--unrestricted' "$W/10_linux")"
[[ -x "$W/10_linux" ]] && pass_msg "10_linux stays executable (update-grub skips it otherwise)" \
    || fail "10_linux lost its executable bit"
assert_file_contains "$W/backed_up" "^$W/10_linux\$" "10_linux is backed up first, so revert restores it"

# --- second run: not added twice --------------------------------------------
run_mod
[[ "$(grep -c -- '--unrestricted' "$W/10_linux")" == 1 ]] && pass_msg "a second run leaves 10_linux as it is" \
    || fail "a second run added --unrestricted again"

# --- already unrestricted (as Fedora/RHEL ship it): untouched ----------------
new_linux_script 'CLASS="--class gnu-linux --class gnu --class os --unrestricted"'
cp "$W/10_linux" "$W/10_linux.before"
run_mod
[[ "$(<"$W/10_linux")" == "$(<"$W/10_linux.before")" ]] && pass_msg "a 10_linux already marked --unrestricted is not changed" \
    || fail "an already-unrestricted 10_linux was changed"
if grep -qxF "$W/10_linux" "$W/backed_up" 2>/dev/null; then
    fail "an unchanged 10_linux was backed up"
else
    pass_msg "and not backed up"
fi

# --- no 10_linux: the password is still set ---------------------------------
new_linux_script "$STOCK"; rm -f "$W/10_linux"
run_mod
assert_file_contains "$W/40_custom" '^set superusers="root"$' "with no 10_linux the superuser is still set"
assert_output_contains "$(cat "$W/out")" 'boot may wait for the GRUB password' "and the run warns that booting may ask for the password"

finish
