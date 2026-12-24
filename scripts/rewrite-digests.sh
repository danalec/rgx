#!/usr/bin/env bash
# rewrite-digests.sh -- rewrite pinned SHA-256 digests and version tag in install.sh and install.ps1.
#
#   ./scripts/rewrite-digests.sh [tag]                  # from .dist/
#   ./scripts/rewrite-digests.sh --from-release [tag]   # download from GitHub release
#   ./scripts/rewrite-digests.sh --check [tag]          # verify current pins without modifying files
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

FROM_RELEASE=0
CHECK=0
TAG=""
for arg in "$@"; do
  case "$arg" in
    --from-release) FROM_RELEASE=1 ;;
    --check) CHECK=1 ;;
    -*) echo "unknown option: $arg" >&2; exit 2 ;;
    *) TAG="$arg" ;;
  esac
done

VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"
[ -n "$TAG" ] || TAG="rgx-v$VERSION"

PYTHON_BIN="$(command -v python3 || command -v python || true)"
[ -n "$PYTHON_BIN" ] || { echo "python3 or python not found" >&2; exit 1; }

sha256() { # sha256 <file>
  "$PYTHON_BIN" -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest().upper())' "$1"
}

# The directory the artifacts are read from. `--from-release` fills it from
# the release, and the temporary one goes when the script does.
WORK=""
if [ "$FROM_RELEASE" = 1 ]; then
  command -v gh > /dev/null 2>&1 || {
    echo "gh not found: --from-release reads the artifacts from the release" >&2
    exit 1
  }
  WORK="$(mktemp -d)"
  trap 'rm -rf "$WORK"' EXIT
  gh release download "$TAG" --repo danalec/rgx --dir "$WORK" --pattern "$TAG-*.tar.gz" --pattern "$TAG-*.zip" || {
    echo "the assets of $TAG could not be downloaded" >&2
    exit 1
  }
  DIST="$WORK"
else
  DIST=".dist"
fi

# Where the installers are written. `--check` writes to copies, so the
# answer costs the working tree nothing.
INSTALLERS="$ROOT"
if [ "$CHECK" = 1 ]; then
  INSTALLERS="$(mktemp -d)"
  trap 'rm -rf "$WORK" "$INSTALLERS"' EXIT
  cp install.sh install.ps1 "$INSTALLERS/"
fi
PS1="$INSTALLERS/install.ps1"
SH="$INSTALLERS/install.sh"

# --- the Windows four (x64, avx2, znver4, arm64) -------------------------------
SHA_X64="$(sha256 "$DIST/$TAG-x86_64-windows.zip")"
SHA_AVX2="$(sha256 "$DIST/$TAG-avx2-windows.zip")"
SHA_ZN="$(sha256 "$DIST/$TAG-znver4-windows.zip")"
SHA_ARM64="$(sha256 "$DIST/$TAG-aarch64-windows.zip")"
sed -i \
  -e "s/^\( *'x64' *{ *'\)[A-F0-9]\{64\}\(' *}\)$/\1$SHA_X64\2/" \
  -e "s/^\( *'avx2' *{ *'\)[A-F0-9]\{64\}\(' *}\)$/\1$SHA_AVX2\2/" \
  -e "s/^\( *'znver4' *{ *'\)[A-F0-9]\{64\}\(' *}\)$/\1$SHA_ZN\2/" \
  -e "s/^\( *'arm64' *{ *'\)[A-F0-9]\{64\}\(' *}\)$/\1$SHA_ARM64\2/" \
  "$PS1"
grep -q "$SHA_X64"   "$PS1" || { echo "install.ps1 x64 digest not rewritten" >&2; exit 1; }
grep -q "$SHA_AVX2"  "$PS1" || { echo "install.ps1 avx2 digest not rewritten" >&2; exit 1; }
grep -q "$SHA_ZN"    "$PS1" || { echo "install.ps1 znver4 digest not rewritten" >&2; exit 1; }
grep -q "$SHA_ARM64" "$PS1" || { echo "install.ps1 arm64 digest not rewritten" >&2; exit 1; }
echo ">> install.ps1: x64 $SHA_X64, avx2 $SHA_AVX2, znver4 $SHA_ZN, arm64 $SHA_ARM64"

# --- the unix nine --------------------------------------------------------------
for chan in gnu musl avx2 znver4 arm64-gnu arm64-musl macos-arm64 macos-x64 freebsd; do
  case "$chan" in
    gnu)         art="$DIST/$TAG-x86_64-linux-gnu.tar.gz" ;;
    musl)        art="$DIST/$TAG-x86_64-linux-musl.tar.gz" ;;
    avx2)        art="$DIST/$TAG-avx2-linux.tar.gz" ;;
    znver4)      art="$DIST/$TAG-znver4-linux.tar.gz" ;;
    arm64-gnu)   art="$DIST/$TAG-aarch64-linux.tar.gz" ;;
    arm64-musl)  art="$DIST/$TAG-aarch64-linux-musl.tar.gz" ;;
    macos-arm64) art="$DIST/$TAG-aarch64-macos.tar.gz" ;;
    macos-x64)   art="$DIST/$TAG-x86_64-macos.tar.gz" ;;
    freebsd)     art="$DIST/$TAG-x86_64-freebsd.tar.gz" ;;
  esac
  if [ ! -f "$art" ]; then
    echo "install.sh $chan digest not rewritten: no $art" >&2
    exit 1
  fi
  sha="$(sha256 "$art")"
  sed -i -e "s/^\( *${chan}) *echo \)\"[A-F0-9]\{64\}\"\( ;;\)$/\1\"$sha\"\2/" "$SH"
  grep -q "$sha" "$SH" || { echo "install.sh $chan digest not rewritten" >&2; exit 1; }
done
echo ">> install.sh: gnu, musl, avx2, znver4, arm64-gnu, arm64-musl, macos-arm64, macos-x64, freebsd"

# --- the pinned version ---------------------------------------------------------
# The two installers pin the version as well as the digest, and the pin is
# release data in the same way the digest is: a hand-maintained version is a
# version that is wrong on the day after the release. Worse than wrong -- a
# rewrite of the digest alone leaves an installer that downloads the OLD
# release and expects the NEW digest, which is a mismatch at every user's
# machine.
sed -i -e "s|^version=\"rgx-v[^\"]*\"|version=\"$TAG\"|" "$SH"
sed -i -e "s|^\([[:space:]]*\)\[string\]\$Version = 'rgx-v[^']*'|\1[string]\$Version = '$TAG'|" "$PS1"
# Same guard as the digests: a sed that matched nothing leaves an installer
# that installs the release before this one.
grep -q "^version=\"$TAG\"\$" "$SH" || { echo "install.sh version not rewritten" >&2; exit 1; }
grep -q "\[string\]\$Version = '$TAG'" "$PS1" || { echo "install.ps1 version not rewritten" >&2; exit 1; }
echo ">> installers: version $TAG"

# --- the check ------------------------------------------------------------------
# The copies were rewritten and the originals were not: if the two agree,
# the originals already named this release, and the tree needs nothing. If
# they do not, the pins are the previous release's and the diff says which.
if [ "$CHECK" = 1 ]; then
  stale=0
  for pair in "install.sh:install.sh" "install.ps1:install.ps1"; do
    name="${pair%%:*}"
    if ! cmp -s "$INSTALLERS/$name" "$ROOT/$name"; then
      echo "the pins in $name do not name $TAG:" >&2
      diff -u "$ROOT/$name" "$INSTALLERS/$name" | sed -n '1,24p' >&2 || true
      stale=1
    fi
  done
  if [ "$stale" = 0 ]; then
    echo ">> the pins name $TAG"
    exit 0
  fi
  echo "run scripts/rewrite-digests.sh $TAG --from-release, and commit the installers" >&2
  exit 1
fi

echo ">> installer pins rewritten for $TAG"
