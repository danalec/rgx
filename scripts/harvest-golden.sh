#!/usr/bin/env bash
# harvest-golden.sh -- copy local real-world samples into gitignored tests/golden/ and write manifest.tsv.
# Unix counterpart of scripts/harvest-golden.ps1; verifies each pattern against the built rgx binary.
#
# Usage:
#   bash scripts/harvest-golden.sh [--out-dir DIR] [--pdf-dir DIR]
set -u

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/.." && pwd)

out_dir=""
pdf_dir="$HOME/Documents"

while [ $# -gt 0 ]; do
    case "$1" in
        --out-dir) out_dir=${2:-}; shift 2 ;;
        --pdf-dir) pdf_dir=${2:-}; shift 2 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

[ -n "$out_dir" ] || out_dir="$repo/tests/golden"
mkdir -p "$out_dir"

rgx="$repo/target/release/rgx.exe"
[ -x "$rgx" ] || rgx="$repo/target/release/rgx"
have_rgx=0
[ -x "$rgx" ] && have_rgx=1

manifest="$out_dir/manifest.tsv"
: > "$manifest"
count=0

# add_golden <name> <source> <pattern>
#
# Copies the sample in, and records it only if the pattern really is in
# it. The pattern is a fixed-string match: the samples are binary, and a
# regex over a JPEG's bytes is a way to lose the sample to a surprise.
add_golden() {
    local name="$1" source="$2" pattern="$3"

    if [ ! -f "$source" ]; then
        echo "skip (not found): $source"
        return
    fi

    cp -f "$source" "$out_dir/$name"

    if [ "$have_rgx" = 1 ]; then
        if ! "$rgx" -l -F "$pattern" "$out_dir/$name" > /dev/null 2>&1; then
            echo "skip (pattern not in the sample): $name <- $source"
            rm -f "$out_dir/$name"
            return
        fi
    else
        echo "note: no rgx binary, the pattern of $name is unverified"
    fi

    printf '%s\t%s\n' "$name" "$pattern" >> "$manifest"
    echo "golden: $name <- $source"
    count=$((count + 1))
}

# media: a font's name table (the table tag is ASCII in the table
# directory, which is what a byte-oriented search can see).
font=$(find /usr/share/fonts /usr/local/share/fonts -name '*.ttf' -type f 2>/dev/null | sort | head -1)
if [ -n "$font" ]; then
    add_golden "font.ttf" "$font" "cmap"
else
    echo "skip: no ttf under /usr/share/fonts"
fi

# media: a JPEG with its own header.
jpeg=$(find /usr/share /usr/local/share -name '*.jpg' -type f 2>/dev/null | sort | head -1)
if [ -n "$jpeg" ]; then
    add_golden "wallpaper.jpg" "$jpeg" "JFIF|Exif"
else
    echo "skip: no jpg under /usr/share"
fi

# inspect: a real ELF shared object from the system.
so=$(find /usr/lib /lib -name 'libc.so.6' -type f 2>/dev/null | sort | head -1)
if [ -n "$so" ]; then
    add_golden "libc.so" "$so" "GLIBC"
else
    echo "skip: no libc.so.6 under /usr/lib"
fi

# tabular: a real SQLite database from the user's own tree.
db=$(find "$HOME/.local/share" "$HOME/.config" -name '*.db' -type f 2>/dev/null | sort | head -1)
if [ -n "$db" ]; then
    add_golden "real.sqlite.db" "$db" "SQLite format 3"
else
    echo "skip: no .db under ~/.local/share or ~/.config"
fi

# docs: a real PDF from the user's corpus.
pdf=$(find "$pdf_dir" -maxdepth 2 -name '*.pdf' -type f 2>/dev/null | sort | head -1)
if [ -n "$pdf" ]; then
    add_golden "real.pdf" "$pdf" "."
else
    echo "skip: no pdf in $pdf_dir"
fi

echo ""
echo "harvested $count samples -> $out_dir"
echo "run 'cargo test --release --test golden' to verify against them"
