#!/usr/bin/env bash
# publish-homebrew.sh -- publish the formula to the personal Homebrew tap.
#
#   ./scripts/publish-homebrew.sh [--version 0.1.0] [--dry-run]
#
# The tap is danalec/homebrew-rgx, NOT Homebrew/homebrew-core. The latter is
# Homebrew's own source repository; a formula submitted there is a pull
# request to somebody else's project, with their review, their CI and their
# template -- a template that requires a human author and a local Mac build,
# and a bot that closes a PR which does not fill it. The rgx formula is the
# rgx project's own, so it lives in a tap the project owns and is pushed
# straight to its main branch. The sibling rgy does the same with
# danalec/homebrew-rgy.
#
#   1. check that the release the formula names actually exists, and that
#      the formula carries a real digest and not a placeholder
#   2. clone the tap (shallow: it is one formula and a README)
#   3. put the formula -- the one this repository carries, with the url,
#      the sha256 and the version the release flow just rewrote -- into it
#   4. commit and push to main
#
# No fork, no pull request, no macOS CI of somebody else's repository. The
# formula is verified against the published release before it is pushed.
#
# The formula is called rgx, the way the crate is called rgx-search: the
# two registries took different names for the same binary, and the binary
# itself is rgx on both.
#
# Requires git, curl and gh (authenticated). The tap is created if it is
# not there yet.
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

# The version comes from the formula, and the formula's url and sha256
# come from the release flow: they are the release's own data, rewritten
# when the release was published.
if [ -z "$VERSION" ]; then
    VERSION=$(sed -n 's/^ *version "\(.*\)"/\1/p' "$formula_file" | head -1)
fi
[ -n "$VERSION" ] || { echo "no version in $formula_file" >&2; exit 1; }

url=$(sed -n 's/^ *url "\(.*\)"/\1/p' "$formula_file" | head -1)
sha=$(sed -n 's/^ *sha256 "\(.*\)"/\1/p' "$formula_file" | head -1)
[ -n "$url" ] || { echo "no url in $formula_file" >&2; exit 1; }
[ -n "$sha" ] || { echo "no sha256 in $formula_file" >&2; exit 1; }
# The formula carries placeholders until the release flow rewrites them,
# and a digest of zeros is not a digest: a formula that carries one is a
# formula that installs nothing and says nothing about why.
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

# --- 1. the release has to exist --------------------------------------------
# A formula that names a URL that answers with something other than the
# file is a formula that installs nothing. The check is here, before the
# tap is touched.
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
