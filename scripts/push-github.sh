#!/usr/bin/env bash
# push-github.sh — mirror the rgx release to GitHub, one command, in bash.
#
#   ./scripts/push-github.sh              # dry-run: print every step, touch nothing
#   ./scripts/push-github.sh --push       # do it (Forgejo is pushed FIRST)
#   ./scripts/push-github.sh --push --public   # create the GitHub repo public
#   ./scripts/push-github.sh --push --public --flat  # one commit, no history
#
# The Forgejo instance is the development upstream; GitHub is the public
# mirror. This script:
#   1. re-points the winget manifests at the GitHub release URLs (commit)
#   2. moves the rgx-v<version> tag onto that commit and pushes Forgejo first
#   3. creates danalec/rgx on GitHub (--public or private) and pushes
#   4. creates the GitHub release with the 15 assets already in .dist/
#   5. re-runs winget validate on the re-pointed manifests
#
# --flat pushes a mirror with one commit -- the tree as it is -- so a clone
# of it reads like a project that started today. The history stays on the
# Forgejo.
#
# Requires: gh (authenticated), the release tag present locally, and .dist/
# populated by a previous release-all.sh run.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

PUSH=0; PUBLIC="--private"; FLAT=0
while [ $# -gt 0 ]; do
  case "$1" in
    --push) PUSH=1 ;;
    --public) PUBLIC="--public" ;;
    --flat) FLAT=1 ;;
    *) echo "unknown flag: $1"; exit 2 ;;
  esac
  shift
done

VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"
TAG="rgx-v$VERSION"
GH_REPO="danalec/rgx"
GH="https://github.com/$GH_REPO"

# The assets the release carries, by name. The list is explicit because
# .dist/ also holds the working files of whoever built the release -- a
# corpus, a samples directory, a handful of probe scripts -- and a glob
# over it would upload all of that to the world.
ASSETS=(
  "$TAG-x86_64-windows.zip"
  "$TAG-avx2-windows.zip"
  "$TAG-znver4-windows.zip"
  "$TAG-x86_64-linux-gnu.tar.gz"
  "$TAG-x86_64-linux-musl.tar.gz"
  "$TAG-x86_64-freebsd.tar.gz"
  "$TAG-avx2-linux.tar.gz"
  "$TAG-znver4-linux.tar.gz"
  "rgx_${VERSION}_amd64.deb"
  "rgx-${VERSION}-1.x86_64.rpm"
  "rgx_${VERSION}_x86_64.apk"
  "rgx-${VERSION}-1-x86_64.pkg.tar.zst"
)

OPTIONAL_ASSETS=(
  "rgx-${VERSION}-x86_64-setup.exe"
  "rgx-${VERSION}-aarch64-setup.exe"
  "rgx-${VERSION}-x86_64.msi"
  "rgx-${VERSION}-aarch64.msi"
  "$TAG-aarch64-windows.zip"
  "$TAG-aarch64-linux.tar.gz"
  "$TAG-aarch64-linux-musl.tar.gz"
  "$TAG-riscv64-linux-gnu.tar.gz"
  "$TAG-armv7-linux-gnueabihf.tar.gz"
  "$TAG-powerpc64le-linux-gnu.tar.gz"
  "$TAG-s390x-linux-gnu.tar.gz"
  "$TAG-aarch64-android.tar.gz"
  "$TAG-x86_64-android.tar.gz"
  "$TAG-universal-macos.tar.gz"
  "$TAG-aarch64-macos.tar.gz"
  "$TAG-x86_64-macos.tar.gz"
  "$TAG-x86_64-freebsd.pkg"
  "$TAG-x86_64-openbsd.tar.gz"
  "$TAG-x86_64-netbsd.tar.gz"
  "$TAG-x86_64-dragonfly.tar.gz"
  "$TAG-x86_64-illumos.tar.gz"
  "$TAG-x86_64-haiku.tar.gz"
  "$TAG-x86_64-haiku.hpkg"
  "rgx_${VERSION}_arm64.deb"
  "rgx-${VERSION}-1.aarch64.rpm"
  "rgx_${VERSION}_aarch64.apk"
  "rgx-${VERSION}-1-aarch64.pkg.tar.zst"
  "rgx-${VERSION}_1.x86_64.xbps"
  "rgx-${VERSION}_1.aarch64.xbps"
  "rgx-ripgrep-compat_${VERSION}_all.deb"
  "rgx-ripgrep-compat-${VERSION}-1.noarch.rpm"
  "rgx-ripgrep-compat_${VERSION}_noarch.apk"
  "rgx-ripgrep-compat-${VERSION}-1-any.pkg.tar.zst"
  "rgx-ripgrep-compat-${VERSION}_1.noarch.xbps"
  "rgx-${VERSION}-x86_64.AppImage"
  "rgx-${VERSION}-aarch64.AppImage"
)

# The Homebrew formula archives in exact formula order (on_macos: arm, intel;
# on_linux: arm, intel). The CI builds the macOS and aarch64-linux ones on
# its runners; the local pipeline builds x86_64-linux-gnu, so the release is
# a joint act. A release without all four archives cannot rewrite the formula
# cleanly without leaving stale digests behind.
FORMULA_ASSETS=(
  "$TAG-aarch64-macos.tar.gz"
  "$TAG-x86_64-macos.tar.gz"
  "$TAG-aarch64-linux.tar.gz"
  "$TAG-x86_64-linux-gnu.tar.gz"
)
CI_FORMULA_ASSETS=(
  "$TAG-aarch64-macos.tar.gz"
  "$TAG-x86_64-macos.tar.gz"
  "$TAG-aarch64-linux.tar.gz"
)

# The formula the release repository holds and that
# scripts/publish-homebrew.sh pushes to the danalec/homebrew-rgx tap.
formula="Formula/rgx.rb"

# The digest of a file.
#
# MSYS2's sha256sum puts a backslash in front of a digest it computed in
# binary mode, and the mode follows the name of the file: a path with a
# backslash in it gets one. The digest is the digest, so the marker is
# taken off -- a digest with a backslash in it is a digest of nothing, and
# a backslash in a regular expression is an invalid back reference.
sha256() { # sha256 <file>
  sha256sum "$1" | cut -d' ' -f1 | tr -d '\\'
}

run() { # run <description> <command...>
  local desc="$1"; shift
  if [ "$PUSH" = 1 ]; then
    echo ">> $desc"
    "$@"
  else
    echo "[dry-run] $desc: $*"
  fi
}

# --- preflight ------------------------------------------------------------------
git rev-parse "$TAG" >/dev/null 2>&1 || { echo "tag $TAG not found — run release-all.sh first"; exit 1; }
gh auth status >/dev/null 2>&1 || { echo "gh not authenticated"; exit 1; }
N_ASSETS="$(ls .dist 2>/dev/null | wc -l | tr -d ' ')"
[ "$N_ASSETS" -ge 15 ] || { echo ".dist/ has $N_ASSETS assets, expected 15 — run release-all.sh first"; exit 1; }

echo ">> rgx $VERSION ($TAG) -> $GH"

# --- 0. the CI-built archives for Homebrew & expanded platforms ----------------
# The CI run of this tag builds the macOS and aarch64-linux archives (and
# FreeBSD .pkg), so any missing files are fetched from it when it has produced
# them. A machine without those archives has no digest to write for them.
missing_ci=0
for a in "${CI_FORMULA_ASSETS[@]}"; do
  [ -f ".dist/$a" ] || missing_ci=1
done
if [ "$missing_ci" = 1 ] && [ "$PUSH" = 1 ]; then
  echo ">> CI formula archives: incomplete in .dist/, asking the CI run of $TAG"
  run_id="$(gh run list --repo "$GH_REPO" --workflow release.yml --event push --limit 50 \
    --json databaseId,headBranch --jq ".[] | select(.headBranch == \"$TAG\") | .databaseId" 2>/dev/null | head -1 || true)"
  if [ -n "$run_id" ]; then
    gh run download "$run_id" --repo "$GH_REPO" --name "$TAG-macos" --dir .dist || true
    for a in "${CI_FORMULA_ASSETS[@]}" "$TAG-x86_64-freebsd.pkg"; do
      name="${a%.tar.gz}"
      name="${name%.pkg}"
      [ -f ".dist/$a" ] || gh run download "$run_id" --repo "$GH_REPO" --name "$name" --dir .dist || true
    done
  else
    echo ">> no CI run for $TAG: the tag has to be on GitHub before the archives exist" >&2
  fi
fi

formula_assets=""
ci_count=0
formula_count=0
for a in "${CI_FORMULA_ASSETS[@]}"; do
  [ -f ".dist/$a" ] && ci_count=$((ci_count + 1))
done
for a in "${FORMULA_ASSETS[@]}"; do
  if [ -f ".dist/$a" ]; then
    formula_assets="$formula_assets .dist/$a"
    formula_count=$((formula_count + 1))
  fi
done

if [ "$ci_count" -eq 0 ]; then
  echo ">> brew formula: no CI archives yet -- the brew formula is not touched"
  formula_assets=""
else
  formula_urls=$(grep -c '^[[:space:]]*url "' "$formula" || true)
  if [ "$formula_urls" -ne "$formula_count" ]; then
    echo ">> brew formula: $formula_count archive(s) present for $formula_urls url(s) in the formula" >&2
    echo ">> publish all macOS and Linux archives referenced by $formula, then run this again" >&2
    exit 1
  fi
  for f in $formula_assets; do echo ">> brew archive: $f"; done
fi

# --- 1. winget manifests point at GitHub ---------------------------------------
echo ">> winget manifests: re-point installer/release URLs at $GH"
if [ "$PUSH" = 1 ]; then
  sed -i \
    -e "s|^\([[:space:]]*\)ReleaseNotesUrl: .*|\1ReleaseNotesUrl: $GH/releases/tag/$TAG|" \
    .winget/danalec.rgx.locale.en-US.yaml
  MSI_X64="rgx-$VERSION-x86_64.msi"
  MSI_ARM64="rgx-$VERSION-aarch64.msi"
  if [ -f ".dist/$MSI_X64" ] && [ -f ".dist/$MSI_ARM64" ]; then
    SHA_MSI_X64="$(sha256 ".dist/$MSI_X64" | tr '[:lower:]' '[:upper:]')"
    SHA_MSI_ARM64="$(sha256 ".dist/$MSI_ARM64" | tr '[:lower:]' '[:upper:]')"
    python3 - ".winget/danalec.rgx.installer.yaml" "$VERSION" "$TAG" "$GH" "$SHA_MSI_X64" "$SHA_MSI_ARM64" "$(date +%F)" <<'PY'
import re, sys
path, ver, tag, gh, sha_x64, sha_arm64, today = sys.argv[1:]
text = open(path, encoding="utf-8").read()
text = re.sub(r"^PackageVersion: .*", f"PackageVersion: {ver}", text, flags=re.M)
text = re.sub(r"^ReleaseDate: .*", f"ReleaseDate: {today}", text, flags=re.M)
for arch, fname, sha in [("x64", f"rgx-{ver}-x86_64.msi", sha_x64), ("arm64", f"rgx-{ver}-aarch64.msi", sha_arm64)]:
    pat = rf"(  - Architecture: {arch}\n    InstallerUrl: )[^\n]+(\n    InstallerSha256: )[A-F0-9]{{64}}"
    repl = rf"\1{gh}/releases/download/{tag}/{fname}\2{sha}"
    text, n = re.subn(pat, repl, text)
    assert n == 1, f"failed to rewrite {arch} MSI entry in {path}"
open(path, "w", encoding="utf-8", newline="").write(text)
PY
    echo ">> winget MSI hashes: x64=$SHA_MSI_X64 arm64=$SHA_MSI_ARM64"
  else
    sed -i -e "s|^\([[:space:]]*\)ReleaseDate: .*|\1ReleaseDate: $(date +%F)|" .winget/danalec.rgx.installer.yaml
    echo ">> winget: MSI files not in .dist/, updated ReleaseDate only"
  fi
  # The two installers pin the digests of the assets they are allowed to
  # install, and both refuse a download that does not match. The pins are
  # rewritten from the assets this release carries: an artifact rebuilt
  # outside the release flow leaves the pins naming an artifact that is no
  # longer published, and the installer then throws "SHA256 mismatch" at
  # every user who runs it.
  bash scripts/rewrite-digests.sh "$TAG"
  # --- the brew formula -----------------------------------------------------
  # The formula names the macOS and Linux archives, so its digests are the
  # digests of the files that are about to be published. A machine without the
  # CI-built archives has no digest to write, and skips rewriting instead of
  # carrying a digest of nothing.
  #
  # The formula lists the archives in the order they appear in it -- on_macos
  # (arm, intel), then on_linux (arm, intel) -- and the rewrite follows that
  # order: the n-th url line gets the n-th archive's URL, the n-th sha256 line
  # its digest.
  if [ -z "$formula_assets" ]; then
    echo ">> brew formula: not touched (incomplete archive set)"
  else
    names=""
    shas=""
    for f in $formula_assets; do
      names="$names${names:+,}$(basename "$f")"
      shas="$shas${shas:+,}$(sha256 "$f")"
    done
    awk -v names="$names" -v shas="$shas" -v base="$GH/releases/download/$TAG" -v ver="$VERSION" '
      BEGIN { split(names, N, ","); split(shas, S, ","); ui = 1; si = 1; vi = 0 }
      $0 ~ /^[[:space:]]*url "/ {
        match($0, /^[[:space:]]*/)
        printf "%surl \"%s/%s\"\n", substr($0, 1, RLENGTH), base, N[ui++]; next
      }
      $0 ~ /^[[:space:]]*sha256 "/ {
        match($0, /^[[:space:]]*/)
        printf "%ssha256 \"%s\"\n", substr($0, 1, RLENGTH), S[si++]; next
      }
      $0 ~ /^[[:space:]]*version "/ && vi++ == 0 {
        match($0, /^[[:space:]]*/)
        printf "%sversion \"%s\"\n", substr($0, 1, RLENGTH), ver; next
      }
      { print }
    ' "$formula" > "$formula.tmp"
    # A rewrite that does not move is a refusal and not a warning.
    ok=1
    grep -qF "version \"$VERSION\"" "$formula.tmp" || {
      echo ">> brew formula: the version was not rewritten" >&2; ok=0; }
    for f in $formula_assets; do
      b="$(basename "$f")"
      d="$(sha256 "$f")"
      grep -qF "releases/download/$TAG/$b\"" "$formula.tmp" || {
        echo ">> brew formula: the url of $b was not rewritten" >&2; ok=0; }
      grep -qF "\"$d\"" "$formula.tmp" || {
        echo ">> brew formula: the digest of $b was not rewritten" >&2; ok=0; }
    done
    if [ "$ok" != 1 ]; then
      rm -f "$formula.tmp"
      exit 1
    fi
    mv "$formula.tmp" "$formula"
    echo ">> brew formula: version $VERSION"
    for f in $formula_assets; do
      echo "    $(sha256 "$f")  $(basename "$f")"
    done
  fi
  git add .winget install.sh install.ps1 Formula
  git commit -m "port: point the winget manifests, the installer pins and the brew formula at the GitHub release, with the path the archive holds and the date the release was published on" || true
  WINGET="$LOCALAPPDATA/Microsoft/WindowsApps/winget.exe"
  [ -x "$WINGET" ] && "$WINGET" validate --manifest .winget && echo ">> winget validate: ok"
fi

# --- 2. Forgejo first ------------------------------------------------------------
# The forgejo is the development upstream, so it goes first -- but a mirror
# that is down must not hold the public one hostage: the push is reported
# and the port goes ahead.
if ! run "push forgejo main" git push forgejo main; then
  echo ">> the forgejo did not take the push; the public mirror goes ahead anyway"
fi
if ! run "move tag $TAG onto the port commit + push forgejo" bash -c "git tag -f '$TAG' && git push -f forgejo '$TAG'"; then
  echo ">> the forgejo did not take the tag; the public mirror goes ahead anyway"
fi

# --- 3. GitHub repo + push --------------------------------------------------------
if [ "$FLAT" = 1 ]; then
  # The mirror carries one commit: the tree as it is now. The history stays
  # on the forgejo, which is the development upstream, and a clone of the
  # mirror reads like a project that started today.
  echo ">> flat mirror: one commit, the tree as it is"
  FLAT_DIR="$(mktemp -d)"
  git archive HEAD | tar -x -C "$FLAT_DIR"
  (
    cd "$FLAT_DIR"
    git init -q -b main
    # The file set is the source tree's, and it comes from its index. A
    # plain `git add -A` applies the .gitignore rules and drops the files
    # the tree tracks on purpose -- tests/fixtures/.gitignore is one of
    # them -- while the rules that keep the legacy corpus out are the same
    # rules. So the paths come from the index, added with the rules out of
    # the way.
    git -C "$ROOT" ls-files -z | xargs -0 -r git add -f --
    # The modes come from the source tree's index too. A fresh `git add` on
    # Windows records what the filesystem says, and the filesystem there has
    # no exec bit to say: the archive extraction leaves some files with it
    # and some without, and a script that lost it answers "Permission
    # denied" when it is called directly, which is what the CI does with
    # `scripts/package-linux.sh`. So every mode is set here, to the one the
    # source tree has.
    while IFS= read -r -d '' entry; do
      meta="${entry%%$'\t'*}"
      path="${entry#*$'\t'}"
      mode="${meta%% *}"
      if [ "$mode" = "100755" ]; then
        git update-index --chmod=+x -- "$path"
      else
        git update-index --chmod=-x -- "$path"
      fi
    done < <(git -C "$ROOT" ls-files -s -z)
    git commit -q -m "rgx $VERSION"
    git tag "$TAG"
  )
  if ! gh repo view "$GH_REPO" >/dev/null 2>&1; then
    run "create GitHub repo ($PUBLIC)" gh repo create "$GH_REPO" $PUBLIC
  fi
  (
    cd "$FLAT_DIR"
    git remote add github "$GH.git" 2>/dev/null || true
    git remote set-url github "$GH.git"
    git push -f -u github main
    git push -f github "$TAG"
  )
  rm -rf "$FLAT_DIR"
else
  if gh repo view "$GH_REPO" >/dev/null 2>&1; then
    echo ">> repo $GH_REPO already exists"
  else
    run "create GitHub repo ($PUBLIC)" gh repo create "$GH_REPO" $PUBLIC --source . --remote github
  fi
  git remote get-url github >/dev/null 2>&1 || \
    run "add github remote" git remote add github "$GH.git"
  run "push github main" git push -u github main
  run "push github tag" git push -f github "$TAG"
fi

# --- 4. GitHub release with the 15 assets, plus the macOS ones -----------------
BASE_DL="$GH/releases/download/$TAG"
BODY="Search inside everything — PDFs, Office documents, archives, 3D models, LLM checkpoints, databases, e-mail — with adapters running **in-process**.

### Quick Install

| Platform | Recommended (one-click download or command) | Notes |
|---|---|---|
| **Windows** | **[Download Installer (64-bit)]($BASE_DL/rgx-$VERSION-x86_64-setup.exe)** · [ARM64]($BASE_DL/rgx-$VERSION-aarch64-setup.exe) · [MSI (x64)]($BASE_DL/rgx-$VERSION-x86_64.msi) / [MSI (ARM64)]($BASE_DL/rgx-$VERSION-aarch64.msi)<br>or \`winget install danalec.rgx\`<br>or \`irm https://raw.githubusercontent.com/danalec/rgx/main/install.ps1 \| iex\` | Just run the installer — automatically picks the fastest build for your CPU (\`znver4\`, \`avx2\`, or \`portable\`) and adds \`rgx\` to \`PATH\` |
| **macOS** | **[Download Universal (.tar.gz)]($BASE_DL/$TAG-universal-macos.tar.gz)**<br>or \`brew install danalec/rgx/rgx\`<br>or \`curl -fsSL https://raw.githubusercontent.com/danalec/rgx/main/install.sh \| bash\` | Works natively on both Apple Silicon (M1–M4) and Intel Macs |
| **Linux & FreeBSD** | \`curl -fsSL https://raw.githubusercontent.com/danalec/rgx/main/install.sh \| bash\`<br>Direct downloads: [Debian/Ubuntu (.deb)]($BASE_DL/rgx_${VERSION}_amd64.deb) · [Fedora/RHEL (.rpm)]($BASE_DL/rgx-$VERSION-1.x86_64.rpm) · [AppImage (x64)]($BASE_DL/rgx-$VERSION-x86_64.AppImage) · [FreeBSD (.pkg)]($BASE_DL/$TAG-x86_64-freebsd.pkg) | Installer auto-detects \`x86_64\`/\`arm64\`, \`glibc\`/\`musl\`, and best CPU tier |
| **Haiku/Renku** | **[Download Package (.hpkg)]($BASE_DL/$TAG-x86_64-haiku.hpkg)** · [Tarball (.tar.gz)]($BASE_DL/$TAG-x86_64-haiku.tar.gz) | Native Haiku/Renku \`x86_64\` package — double-click \`.hpkg\` or run \`pkgman install\` |

<details>
<summary>All standalone archives, distro packages (.deb, .rpm, .apk, .pkg.tar.zst, .xbps, AppImage), and additional architectures</summary>

- **Distro packages (x86_64 & aarch64)**: \`.deb\` (Debian/Ubuntu), \`.rpm\` (Fedora/RHEL/Rocky/openSUSE), \`.apk\` (Alpine), \`.pkg.tar.zst\` (Arch), \`.xbps\` (Void), plus portable \`.AppImage\`s — built against \`glibc 2.31+\` and install-tested in containers.
- **Optional \`ripgrep\` drop-in shim (\`rgx-ripgrep-compat\`)**: separate arch-independent \`.deb\`/\`.rpm\`/\`.apk\`/\`.pkg.tar.zst\`/\`.xbps\` (and AUR) package that depends on \`rgx\`, provides \`ripgrep\`, and symlinks \`/usr/bin/rg -> rgx\`.
- **x86_64 tuned tiers (power users / CI)**: \`$TAG-avx2-{linux.tar.gz,windows.zip}\` (x86-64-v3) and \`$TAG-znver4-{linux.tar.gz,windows.zip}\` (AMD Zen 4/5). Every portable build also selects AVX2/AVX-512BW/SHA/PCLMULQDQ kernels at runtime.
- **Other platforms**: \`riscv64-linux-gnu\`, \`armv7-linux-gnueabihf\`, \`powerpc64le-linux-gnu\`, \`s390x-linux-gnu\`, Android/Termux (\`aarch64\`, \`x86_64\`), FreeBSD (\`.tar.gz\` + \`.pkg\`), OpenBSD, NetBSD, DragonFly BSD, illumos, and **Haiku/Renku** (\`.tar.gz\` + \`.hpkg\`).
- Also on crates.io as \`rgx-search\`, which installs the same \`rgx\` binary.

</details>

Apache-2.0."

if [ "$PUSH" = 1 ]; then
  if gh release view "$TAG" --repo "$GH_REPO" >/dev/null 2>&1; then
    # The repository is named here because the local clone has no GitHub
    # remote to infer it from -- the mirror is pushed from a scratch
    # directory, and the tree this script runs in knows the forgejo and
    # nothing else. Without it `gh` looks for a GitHub remote, does not find
    # one, and the delete fails on a release the script is about to
    # recreate: the port then stops with the old release still published.
    gh release delete "$TAG" --repo "$GH_REPO" --yes
  fi
  FILES=()
  for a in "${ASSETS[@]}"; do
    [ -f ".dist/$a" ] || { echo "missing asset: .dist/$a"; exit 1; }
    FILES+=(".dist/$a")
  done
  for a in "${OPTIONAL_ASSETS[@]}"; do
    [ -f ".dist/$a" ] || continue
    dup=0
    for existing in "${FILES[@]}"; do
      [ "$existing" = ".dist/$a" ] && { dup=1; break; }
    done
    [ "$dup" = 0 ] && FILES+=(".dist/$a")
  done
  gh release create "$TAG" "${FILES[@]}" --repo "$GH_REPO" --title "rgx v$VERSION" --notes "$BODY"
  echo ">> github release: $GH/releases/tag/$TAG"
else
  echo "[dry-run] gh release create $TAG (${#ASSETS[@]} assets)"
fi

echo ">> port complete: $GH/releases/tag/$TAG"
