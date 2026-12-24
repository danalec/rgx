#!/usr/bin/env bash
# check-vendoring.sh -- verify vendoring rules across workspace manifests and vendored trees.
# Unix counterpart of scripts/check-vendoring.ps1.
#
# Checks:
#   1. No `vendored from` reference in Cargo.toml, Cargo.lock, or .cargo/config.toml code.
#   2. No `[patch]` section in .cargo/config.toml.
#   3. Root module of each vendored tree declares upstream provenance.
#   4. Every non-path external dependency is explicitly allowlisted.
set -u

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/.." && pwd)
cd "$repo"

failures=0
fail_log=$(mktemp)
trap 'rm -f "$fail_log"' EXIT

fail() {
    echo "  FAIL: $1"
    echo "FAIL" >> "$fail_log"
}

echo "checking vendoring rules in $repo"

# --- 1. no upstream reference in any manifest ---------------------------------
echo ""
echo "[1/4] no upstream in manifests"

manifests=$(find . -type d -name target -prune -o \
    \( -name 'Cargo.toml' -o -name 'Cargo.lock' \) -type f -print | sort)
config=$(find . -type d -name target -prune -o -path '*/.cargo/config.toml' -type f -print | sort)
manifests="$manifests
$config"
manifests=$(printf '%s\n' "$manifests" | sed '/^[[:space:]]*$/d')

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT

for f in $manifests; do
    rel=${f#./}
    # drop comments: a full-line '#' and any trailing ' #'
    grep -in 'vendored from' "$f" 2>/dev/null | while IFS= read -r line; do
        n=${line%%:*}
        text=${line#*:}
        # Only the code part of the line counts: a comment that mentions
        # the provenance is allowed.
        code=${text%%#*}
        if printf '%s' "$code" | grep -qi 'vendored from'; then
            echo "VIOLATION|$rel:$n|$text"
        fi
    done
done > "$tmp"

violations=$(grep -c '^VIOLATION|' "$tmp" || true)
if [ "$violations" -gt 0 ]; then
    grep '^VIOLATION|' "$tmp" | while IFS='|' read -r _ where text; do
        fail "$where references upstream source in manifest code: $text"
    done
else
    n=$(printf '%s\n' "$manifests" | wc -l | tr -d ' ')
    echo "  ok: $n manifests clean"
fi
rm -f "$tmp"
# --- 2. no [patch] in .cargo/config.toml ----------------------------------
echo ""
echo "[2/4] no [patch] redirects"
cfg="$repo/.cargo/config.toml"
if [ -f "$cfg" ]; then
    if grep -Eq '^[[:space:]]*\[patch' "$cfg"; then
        fail ".cargo/config.toml has a [patch] section; it could redirect a dependency to a local checkout"
    else
        echo "  ok: no [patch] section"
    fi
else
    echo "  ok: no .cargo/config.toml"
fi

# --- 3. vendored trees declare provenance ---------------------------------
echo ""
echo "[3/4] vendored trees declare provenance"
vendored_roots="crates/rgx-adapters-archive/src/sevenz crates/rar-codec/src crates/rgx-core/src/memmap2"
checked=0
for vroot in $vendored_roots; do
    dir="$repo/$vroot"
    [ -d "$dir" ] || continue
    root_name=""
    for candidate in mod.rs lib.rs; do
        if [ -f "$dir/$candidate" ]; then
            root_name=$candidate
            break
        fi
    done
    if [ -z "$root_name" ]; then
        fail "$vroot has no mod.rs or lib.rs to carry tree-level provenance"
        continue
    fi
    checked=$((checked + 1))
    # A vendored tree must name its upstream source. The accepted markers
    # are `vendored from` (legacy trees) or `independent reimplementation`
    # (current trees); if neither is present the tree has no provenance to
    # audit.
    if head -25 "$dir/$root_name" | grep -Eqi '(vendored from|independent reimplementation)'; then
        n=$(find "$dir" -maxdepth 1 -name '*.rs' -type f | wc -l | tr -d ' ')
        echo "  ok: $vroot/$root_name declares provenance for $n files"
    else
        fail "$vroot/$root_name does not name its upstream source; add a tree-level provenance header (vendored from / independent reimplementation)"
    fi
done
if [ "$checked" -eq 0 ]; then
    echo "  ok: no vendored trees configured yet"
fi

# --- 4. no unexpected external crates -------------------------------------
declare -A known_external=(
    [tanukijson]="author's #![no_std] + std SIMD JSON engine"
    [bpath]="author's #![no_std] shortest-path & graph engine"
    [bpath-simd]="author's #![no_std] runtime-SIMD shortest-path & graph engine"
    [mimalloc]="optional Windows-only allocator (--features mimalloc, off by default)"
    [regex]="dev-dependency differential oracle for rgx-core syntax and searcher tests"
    [ignore]="dev-dependency differential oracle for tests/walk_diff.rs"
    [flate2]="dev-dependency for test fixtures"
    [zip]="dev-dependency for test fixtures"
    [libfuzzer-sys]="fuzz harness only; not part of a shipped build"
)

echo ""
echo "[4/4] no unexpected external crates"

# A dependency section is any [..dependencies] table, including
# target-specific ones. Everything else is not a dependency list.
external=$(for f in $manifests; do
    case "$f" in
        *Cargo.toml) ;;
        *) continue ;;
    esac
    rel=${f#./}
    awk -v rel="$rel" '
        /^[[:space:]]*\[/ {
            line = $0
            sub(/^[[:space:]]*\[+/, "", line)
            sub(/\]+[[:space:]]*$/, "", line)
            gsub(/^[ \t]+|[ \t]+$/, "", line)
            section = tolower(line)
            dep = (section ~ /(^|\.)(dev-|build-)?dependencies$/)
            next
        }
        dep {
            code = $0
            sub(/#.*/, "", code)
            gsub(/^[ \t]+|[ \t]+$/, "", code)
            if (code !~ /^[A-Za-z0-9_-]+[ \t]*=/) next
            name = code
            sub(/[ \t]*=.*$/, "", name)
            # path = ... is an in-tree crate; workspace = true inherits one.
            if (code ~ /(^|[^A-Za-z0-9_])path[ \t]*=/) next
            if (code ~ /(^|[^A-Za-z0-9_])workspace[ \t]*=/) next
            print rel ":" NR ":" name
        }
    ' "$f"
done)

# The count is per name, not per occurrence: a crate listed in ten
# manifests is one crate to remove, and reporting it ten times makes the
# number a worse metric.
seen=""
unexpected=""
for entry in $external; do
    name=$(printf '%s' "$entry" | awk -F: '{print $3}')
    case " $seen " in
        *" $name "*) continue ;;
    esac
    seen="$seen $name"
    if [ -z "${known_external[$name]+x}" ]; then
        unexpected="$unexpected
$entry"
    fi
done

if [ -n "$unexpected" ]; then
    printf '%s\n' "$unexpected" | while IFS= read -r entry; do
        [ -n "$entry" ] || continue
        where=$(printf '%s' "$entry" | cut -d: -f1,2)
        name=$(printf '%s' "$entry" | cut -d: -f3)
        fail "$where: external dependency '$name' is not in the known-remaining list; either it is in-tree (use path =) or add it with what replaces it"
    done
else
    echo "  ok: no unlisted external crates"
fi

# Report what is still outstanding. This is the number to drive to zero.
remaining=0
remaining_list=""
for name in $seen; do
    if [ -n "${known_external[$name]+x}" ]; then
        remaining=$((remaining + 1))
        remaining_list="$remaining_list
    - $name (${known_external[$name]})"
    fi
done
if [ "$remaining" -gt 0 ]; then
    echo "  $remaining known external dependenc(ies) still to remove:"
    printf '%s\n' "$remaining_list"
else
    echo "  zero external dependencies: the invariant holds"
fi

# --- result ----------------------------------------------------------------
echo ""
failures=$(grep -c '^FAIL$' "$fail_log" || true)
if [ "$failures" -gt 0 ]; then
    echo "vendoring check FAILED: $failures violation(s)" >&2
    exit 1
fi
echo "vendoring check passed"
exit 0
