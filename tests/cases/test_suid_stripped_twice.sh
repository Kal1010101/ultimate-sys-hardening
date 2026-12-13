#!/bin/bash
# Module 9 applied again over SUID bits an earlier run already stripped.
# Before 2.9.2 the second inventory recorded the stripped modes as the
# original ones, so revert restored nothing, the menu tag read [disable], and
# a safe-listed file stripped by an older safe list (unix_chkpwd on Arch)
# stayed stripped. find is stubbed to scan a root-owned temp dir instead of /.
source "${REPO_ROOT:-/repo}/tests/lib/assert.sh"
require_root
REPO="${REPO_ROOT:-/repo}"

W="${TMPDIR:-/tmp}/uh_suid2_$$"; t="/uh_suid2_t_$$"
B="$W/backups"
rm -rf "$W" "$t"; mkdir -p "$B" "$t"; chmod 755 "$W" "$B"
trap 'rm -rf "$W" "$t"' EXIT

run() {   # $1 = per-run backup dir name ("" = a fresh session with none yet), $2 = commands
    local dir="$B/${1:-hardening_backup_none}"
    bash -c "set -uo pipefail; umask 022
        source '$REPO/lib/core.sh'; source '$REPO/lib/platform.sh'; source '$REPO/lib/modules.sh'
        source '$REPO/lib/cis.sh'; source '$REPO/lib/menu.sh'
        DRY_RUN=false; SKIP_BACKUP=false; AUTO_MODE=true; LOG_FILE='$W/run.log'
        UH_BACKUP_ROOT='$B'; BACKUP_DIR='$dir'; SUID_BACKUP_FILE='$dir/suid_sgid_original_perms.txt'
        UH_SUID_SAFELIST=('$t/safe')
        create_backup_dir() { mkdir -p \"\$BACKUP_DIR\"; }
        find() { [[ \$1 == / ]] && { shift; set -- '$t' \"\$@\"; }; command find \"\$@\"; }
        $2" >"$W/out" 2>&1
}
mode_of() { stat -c %a "$1"; }
inv2="$B/hardening_backup_2/suid_sgid_original_perms.txt"

for f in plain both safe; do cp /bin/true "$t/$f"; done
chmod 4755 "$t/plain" "$t/safe"; chmod 6755 "$t/both"

# --- first run, then an older safe list's mistake on "safe" -------------------
run hardening_backup_1 apply_suid_hardening
[[ $(mode_of "$t/plain") == 755 && $(mode_of "$t/both") == 2755 && $(mode_of "$t/safe") == 4755 ]] \
    && pass_msg "first apply stripped SUID outside the safe list" \
    || fail "after first apply: plain $(mode_of "$t/plain"), both $(mode_of "$t/both"), safe $(mode_of "$t/safe")"
chmod u-s "$t/safe"

# --- second run in a new session ----------------------------------------------
run hardening_backup_2 apply_suid_hardening
grep -qxF "$t/plain 4755" "$inv2" \
    && pass_msg "file with no special bit left keeps its original mode in the new inventory" \
    || fail "new inventory lost plain's original mode: $(tr '\n' '|' < "$inv2")"
grep -qxF "$t/both 6755" "$inv2" \
    && pass_msg "file found again (SGID left) keeps its original mode" \
    || fail "new inventory recorded both as stripped: $(tr '\n' '|' < "$inv2")"
[[ $(mode_of "$t/safe") == 4755 ]] && grep -q "restored SUID on $t/safe" "$W/out" \
    && pass_msg "safe-listed file an earlier run stripped got SUID back, and it was reported" \
    || fail "safe file is $(mode_of "$t/safe"); output: $(tr '\n' '|' < "$W/out")"

run hardening_backup_2 'echo "tag=$(suid_inventory_state)"'
grep -qx 'tag=on' "$W/out" \
    && pass_msg "menu tag reads on after the second apply" || fail "tag: $(cat "$W/out")"

# --- revert in a fresh session restores from the newest inventory -------------
run "" undo_suid_hardening
[[ $(mode_of "$t/plain") == 4755 && $(mode_of "$t/both") == 6755 ]] \
    && pass_msg "--revert-suid restored both files" \
    || fail "after revert: plain $(mode_of "$t/plain"), both $(mode_of "$t/both")"

# --- an inventory written the old way (stripped modes as originals) -----------
chmod u-s "$t/plain" "$t/both"
mkdir -p "$B/hardening_backup_3"
printf '%s\n' '# uh-suid-inventory v2' "$t/both 2755" > "$B/hardening_backup_3/suid_sgid_original_perms.txt"
run "" undo_suid_hardening
[[ $(mode_of "$t/plain") == 4755 && $(mode_of "$t/both") == 6755 ]] \
    && pass_msg "revert falls back on older inventories when the newest recorded stripped modes" \
    || fail "after revert: plain $(mode_of "$t/plain"), both $(mode_of "$t/both"); $(tr '\n' '|' < "$W/out")"

finish
