#!/bin/bash
# =============================================================================
#  lib/core.sh — shared primitives for all tiers
#
#  Colors, logging, root check, backup directory management, and the guard
#  helpers that keep `set -euo pipefail` from killing a run on a benign
#  non-zero exit.
#
#  Source this first; everything else depends on it.
# =============================================================================

# ------------------------------------------------------------------ version --
UH_VERSION="2.10.0"

# ------------------------------------------------------------------- colors --
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
MAGENTA='\033[0;35m'
WHITE='\033[1;37m'
NC='\033[0m'

# Strip colors when not writing to a terminal (log files, CI, pipes)
if [[ ! -t 1 ]]; then
    RED=''; GREEN=''; YELLOW=''; BLUE=''
    CYAN=''; MAGENTA=''; WHITE=''; NC=''
fi

CHECK_MARK="✅"; CROSS_MARK="❌"; WARNING="⚠️"; INFO="ℹ️"
LOCK="🔒";      SHIELD="🛡️";    GEAR="⚙️";     FIRE="🔥"
ROCKET="🚀";    UNDO="↩️";      CIS_ICON="📊"; DB_ICON="🗄️"; NET_ICON="🌐"

# ------------------------------------------------------------------ globals --
: "${DRY_RUN:=false}"
: "${AUTO_MODE:=false}"
: "${SKIP_BACKUP:=false}"
: "${DISTRO_TYPE:=}"
: "${OS_FAMILY:=linux}"
# Which tier is running. Pro and Enterprise override this immediately after
# sourcing; Free leaves the default. It is stamped into the backup directory
# name and manifest so a later revert can say which tier's run produced the
# backup it is restoring from.
: "${UH_TIER:=free}"

# /var/log is root-only, and the read-only checks run without root, so a
# normal user's run logs under their own state directory instead.
if [[ -z "${LOG_FILE:-}" && "${EUID:-$(id -u)}" -ne 0 && -n "${HOME:-}" ]]; then
    _uh_user_log_dir="${XDG_STATE_HOME:-$HOME/.local/state}/ultimate-hardening"
    if mkdir -p "$_uh_user_log_dir" 2>/dev/null && chmod 700 "$_uh_user_log_dir" 2>/dev/null; then
        LOG_FILE="$_uh_user_log_dir/ultimate_hardening_$(date +%Y%m%d_%H%M%S).log"
    fi
    unset _uh_user_log_dir
fi
: "${LOG_FILE:=/var/log/ultimate_hardening_$(date +%Y%m%d_%H%M%S).log}"

# The run log records every file touched, every service stopped and the full
# SUID inventory. tee creates it with the ambient umask — 0644 on a default
# root shell, i.e. readable by every local account. Created here, restricted
# here, before anything writes to it.
#
# ONLY ever a regular file we created. Callers legitimately point LOG_FILE at
# /dev/null to silence logging — docs/build-terminals.sh does exactly that —
# and an unguarded chmod turned /dev/null into 0600 root:root on a real guest,
# which breaks every program on the host that redirects to it. Found by the VM
# lab, in a test run that then could not copy its own report back.
#
# LOG_FILE is also a predictable path under /var/log, which on Ubuntu the
# syslog group can write. Whoever can write there can plant a symlink at the
# name before the run, or swap one in during it, and every `>>"$LOG_FILE"`
# would then append root's output, partly attacker-chosen (module 9 logs
# setuid file names), to a file of their choosing. So the log is created
# exclusively, or a fresh random name is used, and opened once. LOG_FILE then
# names that open descriptor through /proc, so later writes reach the file this
# run created whatever happens to its name. UH_LOG_PATH keeps the name to show.
UH_LOG_PATH="$LOG_FILE"

# Can this existing path be appended to? Only a regular file, not a symlink,
# owned by us, with no other names (a hard link would be someone else's file).
_uh_log_is_own_file() {
    [[ -f "$1" && ! -L "$1" ]] || return 1
    [[ "$(stat -c '%u %h' "$1" 2>/dev/null)" == "$(id -u) 1" ]]
}

# Creates the log so that nothing already at its path is ever followed.
_uh_create_log() {
    if [[ ! -e "$LOG_FILE" && ! -L "$LOG_FILE" ]]; then
        # noclobber opens with O_EXCL, which also refuses a symlink planted
        # after the test above.
        ( umask 077; set -C; : > "$LOG_FILE" ) 2>/dev/null && return 0
    fi
    _uh_log_is_own_file "$LOG_FILE" && return 0
    local fresh
    fresh=$(umask 077; mktemp "$LOG_FILE.XXXXXX" 2>/dev/null) || return 1
    echo "Warning: $LOG_FILE already existed and is not this run's log; logging to $fresh" >&2
    LOG_FILE="$fresh"
}

_uh_init_log() {
    case "$LOG_FILE" in
        /dev/*|/proc/*/fd/*) return 0 ;;
    esac
    if ! _uh_create_log; then
        echo "Warning: cannot create a safe run log at $LOG_FILE; this run is not logged" >&2
        LOG_FILE=/dev/null; UH_LOG_PATH=/dev/null
        return 0
    fi
    UH_LOG_PATH="$LOG_FILE"
    exec {UH_LOG_FD}>>"$LOG_FILE" || { LOG_FILE=/dev/null; return 0; }
    # Without /proc (macOS) LOG_FILE stays a path; /var/log is root-only there.
    if [[ -d "/proc/$BASHPID/fd" ]]; then
        local expected opened
        expected="$(cd "$(dirname "$LOG_FILE")" && pwd -P)/${LOG_FILE##*/}"
        opened=$(readlink "/proc/$BASHPID/fd/$UH_LOG_FD")
        if [[ "$opened" != "$expected" ]]; then
            echo "Refusing to run: the run log $LOG_FILE was replaced while it was being opened (it now leads to $opened)." >&2
            echo "Someone other than root can write to $(dirname "$LOG_FILE"). Set LOG_FILE to a path only root can write." >&2
            exit 1
        fi
        LOG_FILE="/proc/$BASHPID/fd/$UH_LOG_FD"
    fi
    chmod 600 "$LOG_FILE" 2>/dev/null || true
    return 0
}

# Backup directory name is <timestamp>_<tier>, deliberately timestamp-FIRST:
# find_latest_backup() picks the newest by lexical sort, so putting the tier
# in front would sort "enterprise" before "free" and break "latest".
: "${BACKUP_DIR:=/root/hardening_backup_$(date +%Y%m%d_%H%M%S)_${UH_TIER}}"
: "${SUID_BACKUP_FILE:=$BACKUP_DIR/suid_sgid_original_perms.txt}"

# Persistent, non-timestamped directory holding the FIRST-ever captured copy
# of every file any tier's hardening run has touched on this host. Per-run
# BACKUP_DIR only ever captures "state right before THIS run," which after a
# Free -> Pro -> Enterprise upgrade path is already hardened state, not the
# system's true original. Genesis fixes that: backup_file() seeds it once,
# first write wins, and full_system_revert() restores from it.
: "${BACKUP_GENESIS_DIR:=/root/.ultimate_hardening_genesis}"

# ------------------------------------------------------- hardening profile --
# Two targets for the same engine: "strict" (stricter defaults, for audits and
# locked-down servers) and "modern" (shared/multi-user servers, NIST
# SP 800-63B-4 password guidance). Today they differ in modules 8, 20 and 22
# only.
#
# "strict" was called "cis" in earlier releases. The old name is still
# accepted from --profile, UH_PROFILE and existing host records, and is read
# as strict, so cron jobs and hosts hardened by an older release keep working.
#
# Which profile a run uses, highest first: --profile, the UH_PROFILE
# environment variable, the profile last applied on this host, then strict.
# The host record matters for unattended checks: a host hardened as modern
# and scored nightly by `--check-only` from cron must not be scored as strict.
#
# The record lives next to the genesis backup and is a list of key=profile
# lines: "profile" for the run as a whole, plus one line per profile-dependent
# module (password, umask) naming the profile that applied it, so the menu can
# say a module was hardened under the other profile.
UH_PROFILE_DEFAULT=strict
UH_PROFILE_OLD_STRICT_NAME=cis
UH_PROFILE_RECORD_NAME="profile-record"
: "${UH_PROFILE:=}"
UH_PROFILE_SOURCE=""

is_valid_profile() {
    [[ "${1:-}" == modern || "${1:-}" == strict || "${1:-}" == "$UH_PROFILE_OLD_STRICT_NAME" ]]
}

# canonical_profile <name> — the current name for a valid profile: the old
# name for strict comes back as strict, anything else unchanged.
canonical_profile() {
    if [[ "${1:-}" == "$UH_PROFILE_OLD_STRICT_NAME" ]]; then
        printf 'strict'
    else
        printf '%s' "${1:-}"
    fi
}

# The profile in force. Anything unset or invalid reads as the default, so
# code that sources lib/ without resolve_profile (tests, the paid tiers'
# helpers) still behaves as strict did before profiles existed.
active_profile() {
    if is_valid_profile "$UH_PROFILE"; then
        canonical_profile "$UH_PROFILE"
    else
        printf '%s' "$UH_PROFILE_DEFAULT"
    fi
}

_profile_record_file() { printf '%s' "$BACKUP_GENESIS_DIR/$UH_PROFILE_RECORD_NAME"; }

# recorded_profile [key] — the profile recorded for key ("profile" by default)
# on this host, or nothing. Unreadable (no root) reads as nothing.
# shellcheck disable=SC2120  # the key argument is passed from lib/menu.sh
recorded_profile() {
    local key="${1:-profile}" file value
    file=$(_profile_record_file)
    [[ -r "$file" ]] || return 0
    value=$(awk -F= -v k="$key" '$1 == k { v = $2 } END { print v }' "$file" 2>/dev/null || true)
    is_valid_profile "$value" && canonical_profile "$value"
    return 0
}

# record_profile <key> — store the active profile under key. Never during a
# dry run. A failure to write is a warning: hardening already happened, and
# the only cost is that later unattended checks fall back to strict.
record_profile() {
    local key="$1" file profile
    [[ "${DRY_RUN:-false}" == true ]] && return 0
    file=$(_profile_record_file)
    profile=$(active_profile)
    if ! ( umask 077; mkdir -p "$BACKUP_GENESIS_DIR" ) 2>/dev/null; then
        log_warning "Could not record the ${profile} profile in $BACKUP_GENESIS_DIR — later --check-only runs will assume strict unless given --profile"
        return 0
    fi
    {
        [[ -f "$file" ]] && awk -F= -v k="$key" '$1 != k' "$file"
        printf '%s=%s\n' "$key" "$profile"
    } > "$file.tmp" 2>/dev/null && mv -f "$file.tmp" "$file" 2>/dev/null \
        || log_warning "Could not record the ${profile} profile in $file"
    chmod 600 "$file" 2>/dev/null || true
    return 0
}

# forget_profile <key> — drop key from the record (a module was reverted).
# With no key, drop the whole record (a full revert).
forget_profile() {
    local key="${1:-}" file
    [[ "${DRY_RUN:-false}" == true ]] && return 0
    file=$(_profile_record_file)
    [[ -f "$file" ]] || return 0
    if [[ -z "$key" ]]; then
        rm -f "$file"
        return 0
    fi
    awk -F= -v k="$key" '$1 != k' "$file" > "$file.tmp" 2>/dev/null && mv -f "$file.tmp" "$file"
    return 0
}

# _note_old_profile_name <name> — tell the user, on stderr so JSON and SARIF
# on stdout stay clean, that the old name for strict still works but has a
# new name.
_note_old_profile_name() {
    [[ "${1:-}" == "$UH_PROFILE_OLD_STRICT_NAME" ]] || return 0
    echo "Note: profile '$UH_PROFILE_OLD_STRICT_NAME' is now called 'strict'; the old name still works for now" >&2
}

# Decide the run's profile once, after option parsing. $1 is the --profile
# value (may be empty). Fails with a message for an invalid value, from the
# flag or from the environment, rather than silently hardening as strict.
resolve_profile() {
    local from_flag="${1:-}" recorded
    if [[ -n "$from_flag" ]]; then
        is_valid_profile "$from_flag" || { echo "Invalid --profile '$from_flag': use modern or strict" >&2; return 1; }
        _note_old_profile_name "$from_flag"
        UH_PROFILE=$(canonical_profile "$from_flag"); UH_PROFILE_SOURCE=flag
        return 0
    fi
    if [[ -n "$UH_PROFILE" ]]; then
        is_valid_profile "$UH_PROFILE" || { echo "Invalid UH_PROFILE '$UH_PROFILE': use modern or strict" >&2; return 1; }
        _note_old_profile_name "$UH_PROFILE"
        UH_PROFILE=$(canonical_profile "$UH_PROFILE"); UH_PROFILE_SOURCE="env"
        return 0
    fi
    recorded=$(recorded_profile)
    if [[ -n "$recorded" ]]; then
        UH_PROFILE="$recorded"; UH_PROFILE_SOURCE=host
        return 0
    fi
    UH_PROFILE="$UH_PROFILE_DEFAULT"; UH_PROFILE_SOURCE=default
    return 0
}

FIXES_APPLIED=0
BACKUP_CREATED=false

# ------------------------------------------------------- running as root --
# Everything below runs as root and calls tools by bare name (sed, grep,
# systemctl, apt-get, ufw, …). A PATH with a writable directory ahead of the
# system ones therefore chooses which binaries root executes. sudo's secure_path
# normally prevents that, but this script is also run from cron, from CI, from
# systemd units and by `bash script.sh` where nothing resets PATH.
#
# The system directories are PREPENDED rather than PATH being replaced: a
# replacement would break hosts whose tooling genuinely lives in /opt or
# /usr/local/opt, while prepending is enough — a planted `sed` further down the
# PATH is shadowed by /usr/bin/sed either way.
_uh_harden_path() {
    local d std="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    local new="$std"
    local IFS=':'
    for d in ${PATH:-}; do
        [[ -z "$d" ]] && continue
        case ":$std:" in
            *":$d:"*) continue ;;
        esac
        new="$new:$d"
    done
    PATH="$new"
    export PATH
}
_uh_harden_path
# After the PATH above: _uh_init_log runs id, stat, dirname and readlink by bare
# name, and the caller's PATH may not have them or may shadow them.
_uh_init_log

# Is the library this run just sourced writable by anyone who is not root and
# not the person who invoked it? If so, that party chooses what runs as root
# here. This does NOT refuse to run: `sudo ./src/free/ultimate_hardening.sh`
# from your own checkout is the documented way to use this, and your own files
# are yours to trust. It refuses nothing and warns precisely — group- or
# world-writable, or owned by some third party.
#
# Set UH_TRUST_LIB=1 to silence it (a deliberate "I know, this is a shared
# build host" switch, not a default).
# EUID is readonly in bash, so the effective uid is read through this rather
# than the variable directly — it is the only way the check above can be
# exercised by a test that is not running as root.
_uh_euid() { printf '%s' "${EUID:-$(id -u)}"; }

check_lib_trust() {
    if [[ "${UH_TRUST_LIB:-0}" == "1" ]]; then
        return 0
    fi
    [[ "$(_uh_euid)" -eq 0 ]] || return 0
    local dir="${1:-${LIB_DIR:-}}"
    [[ -n "$dir" && -d "$dir" ]] || return 0

    local invoker="${SUDO_UID:-0}"
    local f owner mode
    local -a risky=()
    for f in "$dir" "$dir"/*.sh; do
        [[ -e "$f" ]] || continue
        owner=$(stat -L -c '%u' "$f" 2>/dev/null) || continue
        # -L: a symlinked lib/ always reads as lrwxrwxrwx, which says nothing
        mode=$(stat -L -c '%A' "$f" 2>/dev/null) || continue
        # group- or world-writable, whoever owns it
        if [[ "$mode" == ?????w???? || "$mode" == ????????w? ]]; then
            risky+=("$f (mode $mode)")
        elif [[ "$owner" != "0" && "$owner" != "$invoker" ]]; then
            risky+=("$f (owned by uid $owner)")
        fi
    done

    if (( ${#risky[@]} )); then
        log_warning "The library this run loaded is writable by someone other than root or you:"
        for f in "${risky[@]}"; do log_warning "    $f"; done
        log_warning "Whoever can write there chooses what runs as root in this session."
        log_warning "Move the checkout somewhere only you can write, or set UH_TRUST_LIB=1 to silence this."
    fi
    return 0
}

# ------------------------------------------------------------------ logging --
log_message() { echo -e "${BLUE}[$(date '+%H:%M:%S')]${NC} $1" | tee -a "$LOG_FILE"; }
log_success() { echo -e "${GREEN}${CHECK_MARK}${NC} $1"        | tee -a "$LOG_FILE"; }
log_warning() { echo -e "${YELLOW}${WARNING}${NC} $1"          | tee -a "$LOG_FILE"; }
log_error()   { echo -e "${RED}${CROSS_MARK}${NC} $1"          | tee -a "$LOG_FILE"; }
log_info()    { echo -e "${CYAN}${INFO}${NC} $1"               | tee -a "$LOG_FILE"; }
log_cis()     { echo -e "${MAGENTA}${CIS_ICON}${NC} $1"        | tee -a "$LOG_FILE"; }
log_dry()     { echo -e "${YELLOW}[DRY-RUN]${NC} $1"           | tee -a "$LOG_FILE"; }

# -------------------------------------------------------- set -e safe guards --
# Bare (( x++ )) returns the PRE-increment value, so incrementing from 0 exits
# non-zero and kills the script under `set -e`. Always use these.
bump()  { local -n __bump_ref__="$1"; __bump_ref__=$(( ${__bump_ref__:-0} + 1 )); return 0; }
count_fix() { bump FIXES_APPLIED; }

# --------------------------------------------------------------------- root --
check_root() {
    if [[ $EUID -ne 0 ]]; then
        echo -e "${RED}${CROSS_MARK} This script must be run as root.${NC}" >&2
        echo -e "${CYAN}Try: sudo $0 $*${NC}" >&2
        exit 1
    fi
}

# Modules and revert call these with 2>/dev/null, so a missing one reads as
# "nothing found" (e.g. no restore points) rather than an error. Refuse to
# start instead. Seen on the rockylinux:8 image, which ships without find.
check_base_tools() {
    local c missing=()
    for c in find awk sed grep sort; do
        command -v "$c" >/dev/null 2>&1 || missing+=("$c")
    done
    (( ${#missing[@]} == 0 )) && return 0
    echo -e "${RED}${CROSS_MARK} Missing required command(s): ${missing[*]}${NC}" >&2
    echo -e "${CYAN}Install them (find is in the findutils package) and re-run.${NC}" >&2
    exit 1
}

# ------------------------------------------------------------------- backup --
create_backup_dir() {
    [[ "$BACKUP_CREATED" == true ]] && return 0

    if [[ "$SKIP_BACKUP" == true ]]; then
        log_warning "Backup skipped (--skip-backup) — revert will not be available"
        return 0
    fi
    if [[ "$DRY_RUN" == true ]]; then
        log_dry "Would create backup directory at $BACKUP_DIR"
        return 0
    fi

    ( umask 077; mkdir -p "$BACKUP_DIR" ) || {
        log_error "Could not create backup directory: $BACKUP_DIR"
        return 1
    }
    chmod 700 "$BACKUP_DIR" 2>/dev/null || true

    # Stamp which tier produced this backup, so a revert months later can say
    # what it is restoring from instead of just printing a bare path.
    {
        echo "tier=${UH_TIER}"
        echo "version=${UH_VERSION}"
        echo "created=$(date '+%Y-%m-%d %H:%M:%S')"
        echo "host=$(hostname 2>/dev/null || echo unknown)"
        echo "platform=${DISTRO_TYPE:-unknown}"
    } > "$BACKUP_DIR/backup_info.txt" 2>/dev/null || true

    BACKUP_CREATED=true
    log_info "Backup directory: $BACKUP_DIR  (${UH_TIER} tier, v${UH_VERSION})"
    prune_old_backups
    return 0
}

# Per-run backup directories had no retention at all — every run left a new
# one behind forever, the same "grows unbounded" shape as the Enterprise
# state DB's runs/intrusion_snapshots tables (fixed separately in the
# commercial repo with db_prune()). Called from create_backup_dir() itself,
# so every real run prunes automatically with no separate cron entry.
#
# Genesis (BACKUP_GENESIS_DIR) is NEVER touched here and never will be: it
# holds the one true pre-hardening original of every file, and full_system_
# revert()/restore_file() both prefer it over any per-run copy. Deleting it
# would permanently remove the "revert to original" guarantee, which is a
# different failure mode entirely from an old per-run directory just taking
# up disk space.
prune_old_backups() {
    local days="${UH_BACKUP_RETENTION_DAYS:-90}"
    [[ "$days" =~ ^[0-9]+$ ]] || { log_warning "UH_BACKUP_RETENTION_DAYS='$days' is not a number — skipping backup prune, using the default next time is safer than guessing"; return 0; }
    local dir pruned=0
    while IFS= read -r dir; do
        [[ "$dir" == "$BACKUP_DIR" ]] && continue   # never prune the one just created
        _materialize_unchanged_copies "$dir"
        rm -rf "$dir" 2>/dev/null && bump pruned
    done < <(find "$UH_BACKUP_ROOT" -maxdepth 1 -type d -name 'hardening_backup_*' -mtime "+${days}" 2>/dev/null)
    (( pruned > 0 )) && log_info "Pruned ${pruned} backup director$( [[ $pruned -eq 1 ]] && echo y || echo ies ) older than ${days} days"
    return 0
}

# Read one field out of a backup directory's manifest. Returns "" when the
# backup predates manifests (anything written before v2.3.0).
backup_info_field() {
    local dir="$1" field="$2"
    [[ -f "$dir/backup_info.txt" ]] || return 0
    local val; val=$(grep -m1 "^${field}=" "$dir/backup_info.txt" 2>/dev/null | cut -d= -f2-)
    printf '%s' "$val"
}

# "Pro tier, v2.3.0, 2026-08-26 20:23:24" — or a best-effort description when
# there is no manifest. Used in revert messages.
describe_backup() {
    local dir="$1"
    local tier; tier=$(backup_info_field "$dir" tier)
    local ver;  ver=$(backup_info_field  "$dir" version)
    local when; when=$(backup_info_field "$dir" created)

    if [[ -z "$tier" ]]; then
        # Fall back to the directory name, which carries the tier from v2.3.0
        # onward even if the manifest is missing.
        case "$dir" in
            *_free)       tier="free" ;;
            *_pro)        tier="pro" ;;
            *_enterprise) tier="enterprise" ;;
            *) printf 'unknown tier — backup predates tier tagging'; return 0 ;;
        esac
    fi

    local out="${tier} tier"
    [[ -n "$ver"  ]] && out+=", v${ver}"
    [[ -n "$when" ]] && out+=", ${when}"
    printf '%s' "$out"
}

# Seed the genesis dir with the CURRENT content of $1, but only if genesis
# doesn't already hold a copy of that path. First capture across the life
# of the host wins, regardless of which tier or which run captured it —
# that's what makes genesis the true "before any hardening ever touched
# this file" snapshot instead of just "before this run."
_seed_genesis() {
    local src="$1"
    local dest="$BACKUP_GENESIS_DIR/files$src"
    [[ -f "$dest" ]] && return 0
    ( umask 077; mkdir -p "$(dirname "$dest")" ) 2>/dev/null || return 1
    # create_backup_dir chmods the per-run directory to 700; genesis holds the
    # same class of content and was inheriting the ambient umask instead —
    # observed as 755 on a real host. Same content, same mode.
    chmod 700 "$BACKUP_GENESIS_DIR" 2>/dev/null || true
    cp -a "$src" "$dest" 2>/dev/null || return 1

    # Genesis is shared across every tier and every run, so record which tier
    # captured each original. Without this, a genesis restore can tell you the
    # file came back to its true pre-hardening state but not which tier's run
    # first touched it.
    printf '%s|%s|v%s|%s\n' \
        "$(date '+%Y-%m-%d %H:%M:%S')" "${UH_TIER}" "${UH_VERSION}" "$src" \
        >> "$BACKUP_GENESIS_DIR/genesis_manifest.txt" 2>/dev/null || true
    return 0
}

# A run that skips a copy because the file is unchanged since an earlier
# backup records which backup holds that copy (path|backup dir), in its own
# directory. Without it, a revert pinned to that run had no copy of the file
# and left it as it is now. A file recorded here is not copied into the same
# run afterwards (see backup_file).
UH_UNCHANGED_RECORD_NAME=unchanged_files.txt

# $1 = path, $2 = the earlier copy it matched ($holder/files$1).
_record_unchanged_copy() {
    local src="$1" holder="${2%/files"$1"}"
    printf '%s|%s\n' "$src" "$holder" >> "$BACKUP_DIR/$UH_UNCHANGED_RECORD_NAME" 2>/dev/null \
        || log_warning "Could not record that $src is unchanged since $holder — a revert to this run will not restore it"
}

# Prints the backup dir that run $1 recorded as holding $2's copy. Only
# genesis or a per-run dir directly under UH_BACKUP_ROOT is accepted, so an
# edited record cannot point a revert at another file.
_unchanged_copy_holder() {
    local run_dir="$1" path="$2" holder
    [[ -f "$run_dir/$UH_UNCHANGED_RECORD_NAME" ]] || return 1
    holder=$(awk -F'|' -v p="$path" '$1 == p { print $2; exit }' "$run_dir/$UH_UNCHANGED_RECORD_NAME")
    [[ -n "$holder" && "$holder" != *..* ]] || return 1
    if [[ "$holder" == "$BACKUP_GENESIS_DIR" ]] \
       || [[ "${holder%/*}" == "$UH_BACKUP_ROOT" && "${holder##*/}" == hardening_backup_* ]]; then
        printf '%s' "$holder"
        return 0
    fi
    return 1
}

# Before $1 is pruned, copy each file another backup's record points into
# it over to that backup, so the backup still restores it.
_materialize_unchanged_copies() {
    local doomed="$1" rec run_dir path holder kept
    while IFS= read -r rec; do
        run_dir="${rec%/*}"
        [[ "$run_dir" == "$doomed" ]] && continue
        kept=""
        while IFS='|' read -r path holder; do
            if [[ "$holder" == "$doomed" && -f "$doomed/files$path" ]] \
               && mkdir -p "$(dirname "$run_dir/files$path")" \
               && cp -a "$doomed/files$path" "$run_dir/files$path"; then
                continue
            fi
            kept+="$path|$holder"$'\n'
        done < "$rec"
        printf '%s' "$kept" > "$rec"
    done < <(find "$UH_BACKUP_ROOT" -mindepth 2 -maxdepth 2 -path '*/hardening_backup_*/'"$UH_UNCHANGED_RECORD_NAME" -type f 2>/dev/null)
}

# Most recently captured copy of $1, across genesis and every EXISTING
# per-run backup (never the one create_backup_dir just made for this run —
# that one is still empty for this path, so it would never match anyway).
# Per-run directories sort correctly by name (timestamp-first, see the
# BACKUP_DIR comment above), so the lexically-last one is the most recent.
_latest_backup_copy() {
    local src="$1" prior
    prior=$(find "$UH_BACKUP_ROOT" -maxdepth 1 -type d -name 'hardening_backup_*' 2>/dev/null \
             | grep -vF "$BACKUP_DIR" | sort | tail -1)
    if [[ -n "$prior" && -f "$prior/files$src" ]]; then
        printf '%s' "$prior/files$src"
        return 0
    fi
    [[ -f "$BACKUP_GENESIS_DIR/files$src" ]] && printf '%s' "$BACKUP_GENESIS_DIR/files$src"
    return 0
}

# True when two files hold the same bytes. cmp is in diffutils, which minimal
# RHEL-family and Arch images lack; without it every compare failed, so each
# run copied every file again. The fallback hashes rather than comparing
# $(< file), which drops trailing newlines and NUL bytes.
_same_bytes() {
    if command -v cmp >/dev/null 2>&1; then
        cmp -s -- "$1" "$2"
        return
    fi
    local first second
    first=$(sha256sum < "$1" 2>/dev/null) || return 1
    second=$(sha256sum < "$2" 2>/dev/null) || return 1
    [[ "$first" == "$second" ]]
}

# Copy a file into the backup tree, preserving its absolute path structure.
backup_file() {
    local src="$1"
    [[ -f "$src" ]] || return 0
    [[ "$SKIP_BACKUP" == true ]] && return 0
    [[ "$DRY_RUN" == true ]] && { log_dry "Would back up $src"; return 0; }

    create_backup_dir || return 1

    # Skip a redundant per-run copy when the file is byte-identical to
    # whatever was captured last — genesis on the very first run ever, the
    # most recent prior per-run backup on every run after that. Restoring
    # from that earlier copy would produce exactly the same bytes a fresh
    # copy would, so making another physical copy is pure duplication. Found:
    # re-running hardening against an already-hardened, unchanged host (a
    # cron'd --auto-mode, or simply running the tool more than once, which
    # this session did heavily) left one full duplicate of every untouched
    # file behind per run — "too many copies of the same file with different
    # dates," reported directly by the user.
    #
    # This check MUST run before _seed_genesis(), not after: seeding first
    # means a file's very first-ever backup finds the genesis copy this same
    # call just created, correctly matches it byte-for-byte, and skips the
    # per-run copy — meaning no per-run copy is EVER created for any file's
    # first capture, on any host. Found via a real "no backup found" test
    # failure against a completely fresh container, where every file was
    # necessarily a first-ever capture.
    local prior skip_copy=false
    prior=$(_latest_backup_copy "$src")
    # Already recorded as unchanged in this run: that record holds the state
    # before the run, which a copy taken now, after a module changed the
    # file, would not.
    _unchanged_copy_holder "$BACKUP_DIR" "$src" >/dev/null && return 0
    [[ -n "$prior" ]] && _same_bytes "$src" "$prior" && skip_copy=true

    _seed_genesis "$src" || log_warning "Could not seed genesis backup for $src (revert-to-original may be incomplete for this file)"

    if [[ "$skip_copy" == true ]]; then
        _record_unchanged_copy "$src" "$prior"
        return 0
    fi

    local dest="$BACKUP_DIR/files$src"
    mkdir -p "$(dirname "$dest")" 2>/dev/null || return 1
    cp -a "$src" "$dest" 2>/dev/null || {
        log_warning "Could not back up $src"
        return 1
    }
    return 0
}

# Some config paths are symlinks into a package's own files: Fedora ships
# /etc/issue.net -> ../usr/lib/issue.net, owned by fedora-release-common.
# Writing through the link edited that package file under /usr, with no backup,
# so revert never restored it and the next package update quietly replaced it.
# backup_file() cannot help: cp -a stores the link itself, and every restore
# path only looks for regular files. So the link is recorded in genesis
# instead (path|target, first capture wins) and removed, and the module writes
# a regular file in its place. Revert puts the link back.
_genesis_symlink_target() {
    local rec="$BACKUP_GENESIS_DIR/symlinks.txt"
    [[ -f "$rec" ]] || return 1
    awk -F'|' -v p="$1" '$1 == p { print $2; found = 1; exit } END { exit !found }' "$rec"
}

# Call instead of backup_file() right before a module rewrites a file wholesale.
backup_file_for_rewrite() {
    local f="$1" t
    [[ "$DRY_RUN" == true ]] && { log_dry "Would back up $f"; return 0; }
    if [[ -L "$f" ]]; then
        t=$(readlink "$f")
        if [[ "$SKIP_BACKUP" != true ]] && ! _genesis_symlink_target "$f" >/dev/null; then
            ( umask 077; mkdir -p "$BACKUP_GENESIS_DIR" ) 2>/dev/null && chmod 700 "$BACKUP_GENESIS_DIR" 2>/dev/null
            printf '%s|%s\n' "$f" "$t" >> "$BACKUP_GENESIS_DIR/symlinks.txt" 2>/dev/null \
                || log_warning "Could not record the original symlink $f -> $t (revert will not restore it)"
            printf '%s|%s|v%s|%s (symlink to %s)\n' \
                "$(date '+%Y-%m-%d %H:%M:%S')" "${UH_TIER}" "${UH_VERSION}" "$f" "$t" \
                >> "$BACKUP_GENESIS_DIR/genesis_manifest.txt" 2>/dev/null || true
        fi
        rm -f "$f" 2>/dev/null || { log_warning "Could not replace the symlink $f"; return 1; }
        return 0
    fi
    # A regular file standing where genesis recorded a link is our own earlier
    # output; backing it up would seed genesis with hardened content.
    _genesis_symlink_target "$f" >/dev/null && return 0
    backup_file "$f"
}

# cp -a carries the backup copy's SELinux label into /etc, and a daemon
# confined to its own config type then cannot read the file.
relabel_path() {
    command -v restorecon >/dev/null 2>&1 || return 0
    restorecon "$@" >/dev/null 2>&1 || true
}

# Put back a link recorded by backup_file_for_rewrite(). Returns 1 when none
# was recorded for $1, so callers fall through to the normal file restore.
restore_recorded_symlink() {
    local f="$1" t
    t=$(_genesis_symlink_target "$f") || return 1
    [[ "$DRY_RUN" == true ]] && { log_dry "Would restore $f as a symlink to $t"; return 0; }
    if rm -f "$f" 2>/dev/null && ln -s "$t" "$f" 2>/dev/null; then
        relabel_path "$f"
        log_success "Restored: $f (symlink to $t)"
    else
        log_warning "Could not restore $f as a symlink to $t"
    fi
    return 0
}

# Restore a file previously captured by backup_file. Prefers the genesis
# copy (the true original) and falls back to the current-run BACKUP_DIR
# copy only if genesis has nothing for this path (e.g. a host that ran
# hardening before this fix existed).
restore_file() {
    local target="$1"
    local gsrc="$BACKUP_GENESIS_DIR/files$target"
    local src="$BACKUP_DIR/files$target"
    [[ -f "$gsrc" ]] && src="$gsrc"
    [[ -f "$src" ]] || return 1
    [[ "$DRY_RUN" == true ]] && { log_dry "Would restore $target"; return 0; }
    cp -a "$src" "$target" 2>/dev/null || return 1
    relabel_path "$target"
    log_success "Restored: $target"
    return 0
}

# Revert one file to its TRUE ORIGINAL, without needing a specific
# BACKUP_DIR context the way restore_file() does — built for reverting a
# single module from the menu, standalone, not mid-run or as part of a full
# system revert.
#
# Deliberately NOT _latest_backup_copy() (the dedup helper above): that one
# exists to answer "what's the most recent thing captured," which is right
# for skipping a redundant copy but wrong here — on a host with a long
# history, the most recent per-run capture is often itself an
# ALREADY-hardened snapshot (caught by testing this for real: reverting SSH
# hardening on a heavily-tested guest silently restored an already-hardened
# sshd_config, because the "most recent" backup had been made moments
# earlier, mid-testing, from an already-hardened live file — PermitRootLogin
# stayed "no" instead of going back to "yes"). Genesis is the one place
# guaranteed to hold the true pre-hardening state (first capture ever,
# first write wins — see _seed_genesis() above), so prefer it unconditionally,
# same as restore_file() and full_system_revert() both already do. Only
# without a genesis copy at all (a host hardened before genesis tracking
# existed) does this fall back to the OLDEST per-run capture, not the
# newest, for the same reason.
#
# Files a module WROTE rather than modified never had a genuine "before"
# to go back to. The obvious signal — no backup exists anywhere — turned
# out NOT to be reliable for these on a host with real run history: the
# module's own apply function calls backup_file() on the path right before
# regenerating it wholesale (`backup_file "$f"; cat > "$f"`), so on the
# SECOND run ever (after the first run's own `cat >` already created the
# file), backup_file() sees the file exists and seeds genesis with THAT —
# already-hardened — content, permanently. There is never a run where
# genesis captures a genuine "doesn't exist yet" state for these paths,
# because backup_file() only ever fires once the file is already there.
# Caught by testing for real: reverting module 6 (kernel) restored
# `/etc/sysctl.d/99-hardening.conf` from genesis, and `kernel.dmesg_restrict`
# stayed hardened — genesis held this session's OWN earlier output, not a
# true original, because this guest has been kernel-hardened many times
# before genesis ever got a chance to see it absent.
#
# full_system_revert() already knew about this shape of problem — its own
# revert doesn't trust backup/genesis lookups for these paths at all, it
# just unconditionally `rm -f`s this list. Same fix here,
# generalized: a path known to be entirely module-output, not a modified
# pre-existing file, is always deleted, and genesis/per-run backups are
# never even consulted for it — no lookup to get poisoned by.
UH_TOOL_CREATED_PATHS=(
    "/etc/sysctl.d/99-hardening.conf"
    "/etc/audit/rules.d/99-hardening.rules"
    "/etc/modprobe.d/99-hardening-usb.conf"
    "/etc/modprobe.d/disable-unused-protocols.conf"
    "/etc/modprobe.d/disable-unused-filesystems.conf"
    "/etc/modprobe.d/disable-unused-hardware.conf"
    "/etc/profile.d/hardening-umask.sh"
    "/etc/fail2ban/filter.d/alpine-sshd.local"
    "/etc/ssh/sshd_config.d/00-ultimate-hardening.conf"
    "/etc/nftables-uh_filter.nft"
    "/etc/fail2ban/jail.d/99-ultimate-hardening.local"
    "/etc/sudoers.d/50-ultimate-hardening"
)

# Files a module also rewrites whole, but under a name an admin may already
# have used before the first run. One is removed only while it still holds
# exactly the module's output and no earlier version of it was ever kept;
# otherwise it is restored or left alone like any other file.
UH_SHARED_WRITTEN_PATHS=(
    "/etc/fail2ban/jail.local"
    "/etc/docker/daemon.json"
    "/etc/issue.net"
)

# $1 = live file, $2 = the backup a revert would restore (may be empty).
_holds_only_tool_output() {
    local target="$1" src="${2:-}" ours p shared=false
    for p in "${UH_SHARED_WRITTEN_PATHS[@]}"; do
        [[ "$target" == "$p" ]] && shared=true
    done
    [[ "$shared" == true && -f "$target" ]] || return 1
    ours=$(tool_written_content "$target" 2>/dev/null) || return 1
    [[ "$(cat "$target")" == "$ours" ]] || return 1
    [[ -z "$src" || "$(cat "$src")" == "$ours" ]]
}

_is_tool_created_path() {
    local target="$1" p
    for p in "${UH_TOOL_CREATED_PATHS[@]}"; do
        [[ "$target" == "$p" ]] && return 0
    done
    return 1
}

revert_backed_up_file() {
    local target="$1"
    [[ -f "$target" ]] || return 0   # nothing to revert
    restore_recorded_symlink "$target" && return 0
    [[ "$DRY_RUN" == true ]] && { log_dry "Would revert $target"; return 0; }

    if _is_tool_created_path "$target"; then
        rm -f "$target" 2>/dev/null && { log_success "Removed (created by hardening, no earlier version existed): $target"; return 0; }
        log_warning "Could not remove $target"
        return 1
    fi

    local src="$BACKUP_GENESIS_DIR/files$target"
    if [[ ! -f "$src" ]]; then
        src=""
        local d
        while IFS= read -r d; do
            if [[ -f "$d/files$target" ]]; then src="$d/files$target"; break; fi
        done < <(find "$UH_BACKUP_ROOT" -maxdepth 1 -type d -name 'hardening_backup_*' 2>/dev/null | sort)
    fi

    if _holds_only_tool_output "$target" "$src"; then
        rm -f "$target" 2>/dev/null && { log_success "Removed (created by hardening, no earlier version existed): $target"; return 0; }
        log_warning "Could not remove $target"
        return 1
    fi

    if [[ -n "$src" ]]; then
        cp -a "$src" "$target" 2>/dev/null && { relabel_path "$target"; log_success "Restored: $target"; return 0; }
        log_warning "Could not restore $target"
        return 1
    fi

    # No known-tool-created match AND no backup anywhere either. Found the
    # hard way this is NOT safe to treat as "must be tool-created, delete
    # it": on a host where the module was never actually applied — the
    # compliance check simply read the system as already matching (Rocky
    # ships SELinux enforcing by default, so module 13's SELinux branch
    # never ran, never called backup_file, and genesis was never seeded) —
    # this path deleted a real, in-use `/etc/selinux/config` outright.
    # backup_file() being silent tells you nothing changed; it does not
    # tell you the file was tool-created. Only UH_TOOL_CREATED_PATHS
    # (checked above) is an actual claim about provenance — anything else
    # with no backup is left alone, not guessed at.
    log_info "Nothing to revert for $target — no backup was ever taken, most likely because this module never actually changed it on this host (already compliant by default). Left untouched."
    return 2
}

# Locate the most recent backup when reverting in a fresh session.
# Where per-run backup directories live. A variable so tests can point it at a
# fixture instead of /root.
: "${UH_BACKUP_ROOT:=/root}"
if [[ "$UH_BACKUP_ROOT" != /?* ]]; then
    log_warning "UH_BACKUP_ROOT='${UH_BACKUP_ROOT}' is not an absolute path below / — using /root"
    UH_BACKUP_ROOT=/root
fi

find_latest_backup() {
    local latest
    latest=$(find "$UH_BACKUP_ROOT" -maxdepth 1 -type d -name 'hardening_backup_*' 2>/dev/null | sort | tail -1)
    [[ -n "$latest" ]] || return 1
    echo "$latest"
}

# Every restore point, NEWEST FIRST, one per line as "<path>\t<label>".
# Genesis (the true pre-hardening original) is listed last, as the oldest state.
list_backup_points() {
    local d
    while IFS= read -r d; do
        [[ -n "$d" ]] || continue
        printf '%s\t%s\n' "$d" "$(describe_backup "$d")"
    done < <(find "$UH_BACKUP_ROOT" -maxdepth 1 -type d -name 'hardening_backup_*' 2>/dev/null | sort -r)
    [[ -d "$BACKUP_GENESIS_DIR/files" ]] && \
        printf '%s\t%s\n' "$BACKUP_GENESIS_DIR" "original pre-hardening state (genesis)"
    return 0
}

# Resolve a --revert-to value to a backup directory path.
#   ""|latest   -> most recent per-run backup
#   genesis|original -> the genesis directory
#   /abs/path   -> that directory if it exists
#   <text>      -> newest per-run backup whose name contains <text>
#                  (so a date like 20260921 or a full timestamp both work)
# Prints the path, or nothing (return 1) if no match.
resolve_revert_target() {
    local t="$1" hit
    case "$t" in
        ""|latest)         find_latest_backup ;;
        genesis|original)  [[ -d "$BACKUP_GENESIS_DIR/files" ]] && echo "$BACKUP_GENESIS_DIR" || return 1 ;;
        /*)                [[ -d "$t" ]] && echo "$t" || return 1 ;;
        *)  local t_safe="${t//\*/}"; t_safe="${t_safe//\?/}"
            t_safe="${t_safe//\[/}";  t_safe="${t_safe//\]/}"
            hit=$(find "$UH_BACKUP_ROOT" -maxdepth 1 -type d -name "hardening_backup_*${t_safe}*" 2>/dev/null | sort | tail -1)
            [[ -n "$hit" ]] && echo "$hit" || return 1 ;;
    esac
}

# Interactive restore-point chooser. Draws the menu to STDERR and echoes only
# the chosen target token to STDOUT, so it is safe inside $(...). Returns 1 if
# the user cancels.
choose_backup_point() {
    local -a paths=() labels=()
    local p l
    while IFS=$'\t' read -r p l; do paths+=("$p"); labels+=("$l"); done < <(list_backup_points)
    (( ${#paths[@]} )) || { echo "genesis"; return 0; }
    {
        echo ""
        echo "Restore points, newest first:"
        local i
        for i in "${!paths[@]}"; do printf '  %2d) %s\n' "$((i+1))" "${labels[$i]}"; done
        echo "   0) original pre-hardening state (default)"
        echo "   q) cancel"
    } >&2
    local ans=""
    read -r -p "  Revert to which? [0]: " ans </dev/tty 2>/dev/null || ans=""
    case "$ans" in
        ""|0)      echo "genesis" ;;
        q|Q)       return 1 ;;
        *[!0-9]*)  echo "genesis" ;;
        *)         if (( ans >= 1 && ans <= ${#paths[@]} )); then echo "${paths[$((ans-1))]}"; else echo "genesis"; fi ;;
    esac
    return 0
}

# Print the restore points for --list-backups, then return.
list_backups_cli() {
    local any=false p l n=0
    log_info "Available restore points (newest first):"
    while IFS=$'\t' read -r p l; do
        any=true; n=$((n+1))
        printf '  %2d) %s\n      %s\n' "$n" "$l" "$p"
    done < <(list_backup_points)
    [[ "$any" == true ]] || log_warning "No backups found under $UH_BACKUP_ROOT and no genesis directory."
    return 0
}

# --------------------------------------------------------------- confirmation --
# Returns 0 to proceed. Auto-mode always proceeds; interactive asks.
confirm() {
    local prompt="$1"
    local default="${2:-N}"
    [[ "$AUTO_MODE" == true ]] && return 0

    local hint="(y/N)"
    [[ "$default" == "Y" ]] && hint="(Y/n)"

    local reply
    read -r -p "$(echo -e "${YELLOW}${prompt} ${hint}: ${NC}")" reply
    reply="${reply:-$default}"
    [[ "$reply" =~ ^[Yy] ]]
}

# High-risk modules require typing "yes" in full, even in interactive mode.
confirm_risky() {
    local prompt="$1"
    [[ "$AUTO_MODE" == true ]] && return 0
    local reply
    read -r -p "$(echo -e "${RED}${prompt} (type 'yes'): ${NC}")" reply
    [[ "$reply" == "yes" ]]
}

# ------------------------------------------------------------------- idempotent --
# Append a line to a file only if it isn't already present.
append_once() {
    local line="$1" file="$2"
    [[ "$DRY_RUN" == true ]] && { log_dry "Would append to $file: $line"; return 0; }
    [[ -f "$file" ]] || touch "$file" 2>/dev/null || return 1
    grep -qxF "$line" "$file" 2>/dev/null && return 0
    echo "$line" >> "$file" 2>/dev/null || return 1
    return 0
}

# Inverse of append_once() — remove an exact line if present, no-op otherwise.
remove_line() {
    local line="$1" file="$2" tmp
    [[ -f "$file" ]] || return 0
    [[ "$DRY_RUN" == true ]] && { log_dry "Would remove from $file: $line"; return 0; }
    grep -qxF "$line" "$file" 2>/dev/null || return 0
    tmp=$(umask 077; mktemp) || return 1
    grep -vxF "$line" "$file" > "$tmp" && cat "$tmp" > "$file"
    rm -f "$tmp"
}

# UH_SKIP_SETTINGS lists settings every module leaves as they are, so one
# conflicting rule does not mean skipping its whole module: sshd keywords,
# login.defs keys or sysctl keys, separated by spaces or commas. Shell
# patterns work (net.ipv6.*). Names are compared without regard to case, as
# sshd does.
UH_SETTINGS_SKIPPED_COUNT=0

setting_skipped() {
    local key="${1,,}" pattern list="${UH_SKIP_SETTINGS:-}"
    [[ -n "$list" ]] || return 1
    local -a patterns
    read -ra patterns <<< "${list//,/ }"
    for pattern in "${patterns[@]}"; do
        # shellcheck disable=SC2053  # the right side is a pattern on purpose
        [[ "$key" == ${pattern,,} ]] && return 0
    done
    return 1
}

# The setting name a "key value" or "key = value" line sets; empty for
# comments, blank lines and indented lines.
_setting_line_key() {
    local line="$1"
    [[ "$line" == [A-Za-z]* ]] || return 0
    printf '%s' "${line%%[[:space:]=]*}"
}

# Filters generated config on stdin: lines setting a skipped key are dropped.
drop_skipped_settings() {
    local line key
    while IFS= read -r line; do
        key=$(_setting_line_key "$line")
        [[ -n "$key" ]] && setting_skipped "$key" && continue
        printf '%s\n' "$line"
    done
}

# Prints the skipped keys that generated config on stdin would have set,
# space separated, for the log.
skipped_settings_in() {
    local line key found=""
    while IFS= read -r line; do
        key=$(_setting_line_key "$line")
        [[ -n "$key" ]] && setting_skipped "$key" && found+="$key "
    done
    printf '%s' "${found% }"
}

# Set key/value in a config file, replacing an existing line or appending.
# Only the global section is touched: from the first active Match line on,
# settings belong to a Match block (sshd_config) and are the admin's to keep.
# A key with no global line goes in above that Match line, since below it
# the setting would apply only inside the block.
# A key listed in UH_SKIP_SETTINGS is left as it is.
set_config() {
    local key="$1" value="$2" file="$3" sep="${4:- }" tmp rc
    if setting_skipped "$key"; then
        log_info "  Left $key as it is in $file (UH_SKIP_SETTINGS)"
        bump UH_SETTINGS_SKIPPED_COUNT
        return 0
    fi
    [[ "$DRY_RUN" == true ]] && { log_dry "Would set $key${sep}$value in $file"; return 0; }
    [[ -f "$file" ]] || touch "$file" 2>/dev/null || return 1
    # The key is spliced into an awk regex; awk -v would strip any escaping.
    [[ "$key" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || { log_error "set_config: refusing key '${key}'"; return 1; }
    tmp=$(umask 077; mktemp) || return 1
    # Pass 1 reads the global section, pass 2 rewrites. With no active line,
    # only the first commented default is replaced; later ones can sit inside
    # a commented-out example block, such as sshd_config's Match stanza.
    awk -v active="^[[:space:]]*${key}[[:space:]=]" \
        -v commented="^[[:space:]]*#[[:space:]]*${key}[[:space:]=]" \
        -v match_re="^[[:space:]]*[Mm][Aa][Tt][Cc][Hh][[:space:]]" \
        -v line="${key}${sep}${value}" '
        FNR == NR {
            if ($0 ~ match_re) inblock = 1
            if (!inblock && $0 ~ active) has_active = 1
            if (!inblock && $0 ~ commented) has_commented = 1
            next
        }
        FNR == 1 { inblock = 0 }
        !inblock && $0 ~ match_re {
            inblock = 1
            if (!has_active && !has_commented) { print line; done = 1 }
        }
        !inblock && has_active && $0 ~ active { print line; next }
        !inblock && !has_active && !done && $0 ~ commented { print line; done = 1; next }
        { print }
        END { if (!has_active && !done) print line }
    ' "$file" "$file" > "$tmp" && cat "$tmp" > "$file"
    rc=$?
    rm -f "$tmp"
    return "$rc"
}
