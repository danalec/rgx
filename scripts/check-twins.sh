#!/usr/bin/env bash
# check-twins.sh -- the installer twins, side by side, and diffed.
#
# WHY THIS EXISTS. The tree's rule is that every .ps1 has a .sh beside it
# and the two are twins: the same text, on the same input, with the same
# exit code. The test for that is to RUN BOTH and diff the result -- not to
# compare exit codes, not to read the code and believe it.
#
# The pair this checks is install.sh and install.ps1: the same installer in
# two languages, one for the unix platforms and one for Windows. A diff is
# the only thing that shows a twin drifting, because a drifted twin still
# looks like a working installer on the machine it drifted on.
#
# TWO PROBES.
#
#   1. THE REFUSAL. An option no installer knows. Both must refuse it with
#      the same sentence and the same exit code, before anything is
#      touched. The refusal is the first thing the installers do, and an
#      installer that cannot refuse an option it does not know is an
#      installer that ran something else.
#
#      This probe runs on every host: the refusal comes before the platform
#      check, so the Windows box compares the twins as well.
#
#   2. THE PLAN. --dry-run prints what the installer decided -- the channel,
#      the asset, the URL, the digest and the install directory -- and the
#      two must reach the same decisions: the same keys, in the same order,
#      with the same words. The values that name a platform's own artifact
#      are normalized away, because the asset, the URL and the digest are
#      different files on the two sides by design and not by drift.
#
#      This probe needs the unix twin on a platform it serves, so it is
#      skipped where the unix installer refuses to run: the plan of a Linux
#      installer on Windows is not a question with an answer. The refusal
#      is a property of the installer; the plan is a property of the
#      platform.
#
# The plan probe also checks that a dry run touches nothing: the install
# directory it names must not exist afterwards. An installer that creates
# the directory and then decides not to install has done half of an install
# it was asked not to do.
#
# WHAT IT NEEDS. bash and pwsh on the same host. The GitHub runners carry
# both, and the box has both.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# Where pwsh lives. The GitHub runners ship it, and the box has it.
PWSH="${PWSH:-pwsh}"

if ! command -v "$PWSH" >/dev/null 2>&1; then
    echo "pwsh is not on the PATH: the twins cannot be compared without it" >&2
    exit 1
fi

# The option neither installer knows.
PROBE="--rgx-nonsense"

# The channel both installers know, and the install directory both are
# asked about. The directory is a path neither of them creates: the plan
# probe checks that it is still not there afterwards.
CHANNEL="avx2"
PROBE_DIR="$(mktemp -d)/rgx-install-probe"

echo "the repo:   $ROOT"
echo "the probe:  $PROBE (an option no installer knows)"
echo "the twins:  bash and $($PWSH -NoProfile -Command '$PSVersionTable.PSVersion.ToString()')"
echo

# The text a refusal prints, with the ANSI escapes the tools add taken off,
# so a colour cannot be the only difference between the two.
normalize_refusal() {
    sed -e 's/\x1b\[[0-9;]*[A-Za-z]//g' \
        -e "s#$ROOT#<repo>#g" \
        -e 's/[[:space:]]*$//'
}

# The plan, with the values that name a platform's own artifact taken out.
# What is left is what the two must agree on: the keys, their order, and
# the words around them.
normalize_plan() {
    sed -e 's/^asset: .*/asset: <platform-artifact>/' \
        -e 's/^url: .*/url: <platform-artifact>/' \
        -e 's/^digest: .*/digest: <platform-artifact>/' \
        -e 's/[[:space:]]*$//'
}

fail=0

# --- probe 1: the refusal ---------------------------------------------------
sh_out="$(bash install.sh "$PROBE" 2>&1)"
sh_rc=$?
ps_out="$("$PWSH" -NoProfile -File install.ps1 "$PROBE" 2>&1)"
ps_rc=$?

a="$(printf '%s' "$sh_out" | normalize_refusal)"
b="$(printf '%s' "$ps_out" | normalize_refusal)"

if [ "$a" = "$b" ] && [ "$sh_rc" = "$ps_rc" ]; then
    verdict="ok"
else
    verdict="DIVERGE"
    fail=1
fi

printf '  %-34s rc %s/%s  %s\n' "the refusal" "$sh_rc" "$ps_rc" "$verdict"

if [ "$verdict" = "DIVERGE" ]; then
    echo "=== the refusal: the twins do not agree"
    echo "--- the .sh says (exit $sh_rc):"
    printf '%s\n' "$a"
    echo "--- the .ps1 says (exit $ps_rc):"
    printf '%s\n' "$b"
    echo
fi

# --- probe 2: the plan ------------------------------------------------------
#
# The unix installer serves Linux, macOS, and FreeBSD. Everywhere else it refuses,
# and a refusal is not a plan.
case "$(uname -s 2>/dev/null)" in
    Linux|FreeBSD|Darwin)
        sh_out="$(bash install.sh --dry-run --channel "$CHANNEL" --install-dir "$PROBE_DIR" 2>&1)"
        sh_rc=$?
        ps_out="$("$PWSH" -NoProfile -File install.ps1 --dry-run --channel "$CHANNEL" --install-dir "$PROBE_DIR" 2>&1)"
        ps_rc=$?

        a="$(printf '%s' "$sh_out" | normalize_plan)"
        b="$(printf '%s' "$ps_out" | normalize_plan)"

        if [ "$a" = "$b" ] && [ "$sh_rc" = "$ps_rc" ]; then
            verdict="ok"
        else
            verdict="DIVERGE"
            fail=1
        fi

        printf '  %-34s rc %s/%s  %s\n' "the plan" "$sh_rc" "$ps_rc" "$verdict"

        if [ "$verdict" = "DIVERGE" ]; then
            echo "=== the plan: the twins do not agree"
            echo "--- the .sh says (exit $sh_rc):"
            printf '%s\n' "$a"
            echo "--- the .ps1 says (exit $ps_rc):"
            printf '%s\n' "$b"
            echo
        fi

        # --- probe 3: default auto channel plan -----------------------------
        sh_auto="$(bash install.sh --dry-run --install-dir "$PROBE_DIR" 2>&1)"
        sh_arc=$?
        ps_auto="$("$PWSH" -NoProfile -File install.ps1 --dry-run --install-dir "$PROBE_DIR" 2>&1)"
        ps_arc=$?

        aa="$(printf '%s' "$sh_auto" | sed -e 's/^channel: .*/channel: <platform-channel>/' | normalize_plan)"
        ba="$(printf '%s' "$ps_auto" | sed -e 's/^channel: .*/channel: <platform-channel>/' | normalize_plan)"

        if [ "$aa" = "$ba" ] && [ "$sh_arc" = "$ps_arc" ]; then
            auto_verdict="ok"
        else
            auto_verdict="DIVERGE"
            fail=1
        fi

        printf '  %-34s rc %s/%s  %s\n' "the auto plan" "$sh_arc" "$ps_arc" "$auto_verdict"

        if [ "$auto_verdict" = "DIVERGE" ]; then
            echo "=== the auto plan: the twins do not agree"
            echo "--- the .sh says (exit $sh_arc):"
            printf '%s\n' "$aa"
            echo "--- the .ps1 says (exit $ps_arc):"
            printf '%s\n' "$ba"
            echo
        fi

        # A dry run touches nothing. The directory it names must not be
        # there afterwards, on either side.
        if [ -e "$PROBE_DIR" ]; then
            echo "=== the plan: a dry run created $PROBE_DIR" >&2
            fail=1
        fi
        ;;
    *)
        printf '  %-34s rc %s/%s  %s\n' "the plan" "-" "-" "skipped (this host is not a platform the unix installer serves)"
        ;;
esac

# --- result -----------------------------------------------------------------
echo
if [ "$fail" -eq 0 ]; then
    echo "the twins agree"
    exit 0
fi

echo "the twins do not agree" >&2
exit 1
