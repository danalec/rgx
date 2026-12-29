#!/usr/bin/env bash
# publish-homebrew.sh -- publish Formula/rgx.rb to the personal Homebrew tap (danalec/homebrew-rgx).
#
#   ./scripts/publish-homebrew.sh [--version 0.7.0] [--dry-run]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

VERSION=""
FORMULA="rgx"
DRY_RUN=0
TAP_REPO="danalec/homebrew-rgx"

while [ $# -gt 0 ]; do
    case "$1" in
        --version) VERSION=${2:-}; shift 2 ;;
        --formula) FORMULA=${2:-}; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

formula_file="Formula/$FORMULA.rb"
if [ ! -f "$formula_file" ]; then
    echo "no formula at $formula_file" >&2
    exit 1
fi

if [ -z "$VERSION" ]; then
    VERSION=$(sed -n 's/^ *version "\(.*\)"/\1/p' "$formula_file" | head -1)
fi
[ -n "$VERSION" ] || { echo "no version in $formula_file" >&2; exit 1; }

url=$(sed -n 's/^ *url "\(.*\)"/\1/p' "$formula_file" | head -1)
sha=$(sed -n 's/^ *sha256 "\(.*\)"/\1/p' "$formula_file" | head -1)
[ -n "$url" ] || { echo "no url in $formula_file" >&2; exit 1; }
[ -n "$sha" ] || { echo "no sha256 in $formula_file" >&2; exit 1; }
case "$sha" in
    *[!0-9a-fA-F]*) echo "the sha256 in $formula_file is not a digest: $sha" >&2; exit 1 ;;
esac
[ "${#sha}" -eq 64 ] || { echo "the sha256 in $formula_file is not 64 characters: $sha" >&2; exit 1; }
case "$sha" in
    *[!0]*) : ;;
    *) echo "the sha256 in $formula_file is a placeholder: $sha" >&2; exit 1 ;;
esac

echo ">> $FORMULA $VERSION"
echo ">> url    $url"
echo ">> sha256 $sha"

echo ">> checking the release"
if ! curl -fsSLI "$url" > /dev/null 2>&1; then
    echo "the release artifact is not there yet: $url" >&2
    echo "publish the release first (scripts/release-all.sh), then run this" >&2
    exit 1
fi

# --- 2. the tap -------------------------------------------------------------
if ! gh repo view "$TAP_REPO" > /dev/null 2>&1; then
    if [ "$DRY_RUN" -eq 1 ]; then
        echo "[dry-run] would create the tap $TAP_REPO"
    else
        echo ">> creating the tap $TAP_REPO"
        gh repo create "$TAP_REPO" --public \
            --description "Homebrew tap for rgx (search inside everything)"
    fi
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
echo ">> cloning $TAP_REPO"
git clone --quiet "https://github.com/$TAP_REPO.git" "$work/tap" 2>/dev/null || {
    # A tap created moments ago can be empty; init it on main.
    mkdir -p "$work/tap"
    git -C "$work/tap" init --quiet -b main
    git -C "$work/tap" remote add origin "https://github.com/$TAP_REPO.git"
}
mkdir -p "$work/tap/Formula"
cp "$formula_file" "$work/tap/$formula_file"

# --- 3. the commit ----------------------------------------------------------
git -C "$work/tap" add "$formula_file"
# A formula whose bytes did not change is a release that was already
# published to the tap; do not make an empty commit for it.
if ! git -C "$work/tap" -c user.name="danalec" -c user.email="danalec@gmail.com" \
    commit --quiet -m "$FORMULA $VERSION"; then
    echo ">> the tap already carries this formula; nothing to publish"
    exit 0
fi

if [ "$DRY_RUN" -eq 1 ]; then
    echo "[dry-run] would push $FORMULA $VERSION to $TAP_REPO main"
    git -C "$work/tap" show --stat --oneline HEAD
    exit 0
fi

echo ">> pushing $FORMULA $VERSION to $TAP_REPO main"
git -C "$work/tap" push --quiet "https://github.com/$TAP_REPO.git" HEAD:main

echo ""
echo ">> published to https://github.com/$TAP_REPO"
echo ">> install: brew tap danalec/rgx && brew install $FORMULA"
