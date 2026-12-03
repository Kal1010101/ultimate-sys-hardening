#!/bin/bash
# Every --option the arg parser handles must appear in --help. Nothing checks
# this today, so a new flag could ship without being mentioned there: users
# then have no way to discover it short of reading the source. Catches the
# regression at the moment a new case label lands without a usage() line.
#
# Resolves issue #8.
source "${REPO_ROOT:-/repo}/tests/lib/assert.sh"

REPO="${REPO_ROOT:-/repo}"
SCRIPT="$REPO/src/free/ultimate_hardening.sh"

# Collect every --option from the case labels in the arg-parsing while loop.
# Short aliases (-h) and value-form aliases (--profile=*) are skipped:
# both are forms of a long option already in the list, not options of their
# own.
options=()
in_loop=false
while IFS= read -r line; do
    if [[ "$line" == 'while [[ $# -gt 0 ]]; do' ]]; then
        in_loop=true
        continue
    fi
    $in_loop || continue
    [[ "$line" == 'done' ]] && break
    [[ "$line" =~ ^[[:space:]]+(-[A-Za-z0-9=\|_*-]+)\) ]] || continue
    IFS='|' read -ra parts <<< "${BASH_REMATCH[1]}"
    for opt in "${parts[@]}"; do
        [[ "$opt" == --?* && "$opt" != *=\* ]] && options+=("$opt")
    done
done < "$SCRIPT"

[[ ${#options[@]} -gt 0 ]] \
    || fail "no --options parsed from $SCRIPT — the extractor is broken"

pass_msg "the parser handles ${#options[@]} --options"

# --help is in the read-only passthrough at the top of the script, so this
# runs without root and without touching anything.
help=$("$SCRIPT" --help 2>/dev/null) \
    || fail "$SCRIPT --help failed"

# A substring match is enough: no option name is a prefix of another in this
# script, and the help text wraps so an option can be on a line of its own.
missing=()
for opt in "${options[@]}"; do
    grep -qF -- "$opt" <<< "$help" || missing+=("$opt")
done

if [[ ${#missing[@]} -eq 0 ]]; then
    pass_msg "every parsed --option is listed in --help"
else
    fail "parsed but missing from --help: ${missing[*]}"
fi

finish
