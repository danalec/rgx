#!/usr/bin/env bash
# stamp-count.sh -- stamp passing/ignored test counts into AGENTS.md and .github/workflows/ci.yml.
# Unix counterpart of scripts/stamp-count.ps1.
#
# Usage:
#   bash scripts/stamp-count.sh --agents AGENTS.md --workflow .github/workflows/ci.yml \
#       --passed 2569 --ignored 8 [--date 2026-10-25] [--note "summary without colons"]
set -u

tmp=""

die() { echo "$1" >&2; exit 2; }

# The file that is being written, and the file that is not there while it
# is written: a script that dies in the middle leaves nothing behind.
cleanup() { [ -n "$tmp" ] && rm -f "$tmp"; }
trap cleanup EXIT

# Format integer with invariant ASCII comma thousands separators (portable across GNU/BSD awk).
thousands() {
    printf '%s' "$1" | awk '{
        n = $0
        out = ""
        while (length(n) > 3) {
            out = "," substr(n, length(n) - 2) out
            n = substr(n, 1, length(n) - 3)
        }
        printf "%s%s", n, out
    }'
}

# Splice replacement by byte offset so existing CRLF/LF line endings stay untouched.
replace_first() {
    file=$1
    pattern=$2
    literal=$3
    hit=$(grep -bo -m1 -E "$pattern" "$file" | head -1)
    [ -n "$hit" ] || return 1
    at=${hit%%:*}
    found=${hit#*:}
    len=$(printf '%s' "$found" | wc -c | tr -d ' ')
    tmp="$file.stamp.$$"
    {
        head -c "$at" "$file"
        printf '%s' "$literal"
        tail -c +$((at + len + 1)) "$file"
    } > "$tmp" || return 1
    mv -f "$tmp" "$file" || return 1
    tmp=""
}

# The header of the newest clause, byte by byte. The header can hold more
# than one line, so the colon that ends it is looked for in the bytes that
# follow it and not in a line of its own.
stamp_clause() {
    file=$1
    on=$2
    what=$3
    open=$(grep -bo -m1 -E '\(re-snapped [0-9]{4}-[0-9]{2}-[0-9]{2}' "$file" | head -1 | cut -d: -f1)
    [ -n "$open" ] || die "the notes have no clause to stamp: no (re-snapped YYYY-MM-DD"
    colon=$(tail -c +$((open + 1)) "$file" | grep -bo -m1 ':' | head -1 | cut -d: -f1)
    [ -n "$colon" ] || die "the clause of the notes has no colon to end its header"
    at=$((open + 1 + colon))
    tmp="$file.stamp.$$"
    {
        head -c "$open" "$file"
        printf '(re-snapped %s, after %s landed:' "$on" "$what"
        tail -c +$((at + 1)) "$file"
    } > "$tmp" || die "the notes could not be written"
    mv -f "$tmp" "$file" || die "the notes could not be replaced"
    tmp=""
}

agents=""
workflow=""
passed=""
ignored=""
day=$(date +%Y-%m-%d)
note=""

while [ $# -gt 0 ]; do
    case "$1" in
        --agents) agents=${2:-}; shift 2 ;;
        --workflow) workflow=${2:-}; shift 2 ;;
        --passed) passed=${2:-}; shift 2 ;;
        --ignored) ignored=${2:-}; shift 2 ;;
        --date) day=${2:-}; shift 2 ;;
        --note) note=${2:-}; shift 2 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

[ -n "$agents" ] || die "the notes file is missing"
[ -n "$workflow" ] || die "the workflow file is missing"
[ -n "$passed" ] || die "the count of the tests is missing"
[ -n "$ignored" ] || die "the count of the ignored tests is missing"
[ -f "$agents" ] || die "the notes file is not there: $agents"
[ -f "$workflow" ] || die "the workflow file is not there: $workflow"

# the newline, kept: a command substitution would strip it, and a pattern
# that holds nothing matches every note.
nl=$'\n'
case "$note" in
    *:*) die "the note cannot hold a colon: it ends the header of the clause" ;;
    *"$nl"*) die "the note cannot hold a newline: it is one clause" ;;
esac

formatted=$(thousands "$passed")

# The count of the tests, in the notes and in the workflow.
replace_first "$agents" '\*\*[0-9,]+ tests pass, [0-9]+ fail, [0-9]+ ignored\*\*' "**$formatted tests pass, 0 fail, $ignored ignored**" \
    || die "the notes have no count of tests to stamp"
replace_first "$workflow" 'the [0-9,]+ tests in the workspace' "the $formatted tests in the workspace" \
    || die "the workflow has no count of tests to stamp"

if [ -n "$note" ]; then
    stamp_clause "$agents" "$day" "$note"
fi

echo "stamped: $formatted tests pass, $ignored ignored, on $day"
