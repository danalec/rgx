#!/usr/bin/env bash
# package-linux.sh — turn already-built Linux binaries into release
# artifacts: tarballs, distro packages (deb/rpm/apk/pacman/xbps), AppImage,
# each install-verified in a container of its own distro. Requires only docker.
#
#   ./package-linux.sh <src-dir> <gnu-bin> <musl-bin> <znver4-bin> <version> <out-dir> [<avx2-bin>] [<v2-bin>] [<v4-bin>] [<arm64-gnu-bin>] [<arm64-musl-bin>]
#
# The optional trailing binaries add the instruction-set tuned tarballs:
# <avx2-bin> (x86-64-v3), <v2-bin> (x86-64-v2) and <v4-bin> (x86-64-v4),
# plus the ARM64 glibc binary (<arm64-gnu-bin>, or RGX_ARM64_GNU_BIN env var)
# for .deb/.rpm/.pkg.tar.zst/.xbps ARM64 packages and the ARM64 static musl
# binary (<arm64-musl-bin>, or RGX_ARM64_MUSL_BIN env var) for Alpine .apk
# and ARM64 AppImage.
# The CI's packages job passes six positional args + RGX_ARM64_*_BIN and
# stays on the distro binaries; the local docker release ships every archive.
#
# <src-dir> must contain the docs that ship beside the binary
# (README.md COPYING LICENSE-AGPL-3.0 NOTICE).
#
# The verify step is not decorative: glibc and dynamic-linking regressions
# only appear on real installs (fedora's missing libbz2, bookworm's older
# glibc both escaped `cargo build` and were caught here).
set -euo pipefail

SRC_DIR="$(cd "${1:?usage: package-linux.sh <src-dir> <gnu-bin> <musl-bin> <znver4-bin> <version> <out-dir> [<avx2-bin>] [<v2-bin>] [<v4-bin>] [<arm64-gnu-bin>] [<arm64-musl-bin>]}" && pwd)"
GNU_BIN="${2:?missing gnu binary}"
MUSL_BIN="${3:?missing musl binary}"
ZNV_BIN="${4:?missing znver4 binary}"
VERSION="${5:?missing version}"
OUT_DIR="${6:?missing out-dir}"
AVX2_BIN="${7:-}"
V2_BIN="${8:-}"
V4_BIN="${9:-}"
ARM64_BIN="${10:-${RGX_ARM64_GNU_BIN:-}}"
ARM64_MUSL_BIN="${11:-${RGX_ARM64_MUSL_BIN:-}}"
mkdir -p "$OUT_DIR"; OUT_DIR="$(cd "$OUT_DIR" && pwd)"
TAG="rgx-v$VERSION"

GEM_IMG="ruby:3.3-slim"
VOID_IMG="ghcr.io/void-linux/void-glibc-full:latest"
RUNTIME_URL="https://github.com/AppImage/type2-runtime/releases/download/continuous/runtime-x86_64"
RUNTIME_ARM64_URL="https://github.com/AppImage/type2-runtime/releases/download/continuous/runtime-aarch64"
WORK="$(mktemp -d /tmp/rgx-pkg.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT
PKG="$WORK/pkgs"; mkdir -p "$PKG"

# The containers' networking. Docker's bridge needs the `veth` driver, and
# a virtualised kernel can be built without it -- the CachyOS bench host is
# one, and there the containers have to share the host's network namespace
# instead (RGX_DOCKER_NET=host). The public resolver is only asked for when
# the bridge is in use: with the host's namespace the host's own resolver
# does the name lookup.
DOCKER_NET_ARGS=(--dns 8.8.8.8)
if [ -n "${RGX_DOCKER_NET:-}" ]; then
  DOCKER_NET_ARGS=(--network "$RGX_DOCKER_NET")
fi

for b in "$GNU_BIN" "$MUSL_BIN" "$ZNV_BIN"; do
  [ -x "$b" ] || { echo "missing or not executable: $b"; exit 1; }
done
for b in "$AVX2_BIN" "$V2_BIN" "$V4_BIN" "$ARM64_BIN" "$ARM64_MUSL_BIN"; do
  if [ -n "$b" ]; then
    [ -x "$b" ] || { echo "missing or not executable: $b"; exit 1; }
  fi
done
echo ">> binaries present"

# --- tarballs ----------------------------------------------------------------
stage_docs() {
  mkdir -p "$1"
  cp "$2" "$1/rgx"
  cp "$SRC_DIR/README.md" "$SRC_DIR/COPYING" "$SRC_DIR/LICENSE-AGPL-3.0" "$SRC_DIR/LICENSE-COMMERCIAL.md" \
     "$SRC_DIR/NOTICE" "$1/"
}
stage_docs "$PKG/$TAG-x86_64-linux-gnu" "$GNU_BIN"
stage_docs "$PKG/$TAG-x86_64-linux-musl" "$MUSL_BIN"
if [ -n "$V2_BIN" ]; then
  stage_docs "$PKG/$TAG-v2-linux" "$V2_BIN"
fi
if [ -n "$AVX2_BIN" ]; then
  stage_docs "$PKG/$TAG-avx2-linux" "$AVX2_BIN"
fi
if [ -n "$V4_BIN" ]; then
  stage_docs "$PKG/$TAG-v4-linux" "$V4_BIN"
fi
stage_docs "$PKG/$TAG-znver4-linux" "$ZNV_BIN"
for d in "$PKG"/*/; do
  (cd "$PKG" && tar -czf "$(basename "$d").tar.gz" "$(basename "$d")")
done

# --- distro packages (fpm + AppImage) ----------------------------------------
DESC="Search inside everything: ripgrep-compatible search with in-process adapters for PDF, Office, archives, 3D models, LLM checkpoints, databases, e-mail"
# This one lands inside the .deb/.rpm/.apk/.xbps metadata, so it is what a
# consumer reads with `dpkg -s` or `rpm -qi`: the public project URL, never
# the LAN address of the forgejo the release is pushed to.
URL="https://github.com/danalec/rgx"

COMP_DIR="$WORK/completions"
mkdir -p "$COMP_DIR"
"$GNU_BIN" --completions bash > "$COMP_DIR/rgx.bash"
"$GNU_BIN" --completions zsh > "$COMP_DIR/_rgx"
"$GNU_BIN" --completions fish > "$COMP_DIR/rgx.fish"

make_stage() {
  mkdir -p "$2/usr/bin" "$2/usr/share/doc/rgx" \
           "$2/usr/share/bash-completion/completions" \
           "$2/usr/share/zsh/site-functions" \
           "$2/usr/share/fish/vendor_completions.d"
  cp "$1" "$2/usr/bin/rgx"
  chmod 0755 "$2/usr/bin/rgx"
  cp "$SRC_DIR/README.md" "$SRC_DIR/COPYING" "$SRC_DIR/LICENSE-AGPL-3.0" "$SRC_DIR/LICENSE-COMMERCIAL.md" \
     "$SRC_DIR/NOTICE" "$2/usr/share/doc/rgx/"
  cp "$COMP_DIR/rgx.bash" "$2/usr/share/bash-completion/completions/rgx"
  cp "$COMP_DIR/_rgx" "$2/usr/share/zsh/site-functions/_rgx"
  cp "$COMP_DIR/rgx.fish" "$2/usr/share/fish/vendor_completions.d/rgx.fish"
  chmod 0644 "$2/usr/share/bash-completion/completions/rgx" \
             "$2/usr/share/zsh/site-functions/_rgx" \
             "$2/usr/share/fish/vendor_completions.d/rgx.fish"
}

S_GNU="$WORK/stage-gnu"; make_stage "$GNU_BIN" "$S_GNU"
S_MUSL="$WORK/stage-musl"; make_stage "$MUSL_BIN" "$S_MUSL"

S_COMPAT="$WORK/stage-compat"
mkdir -p "$S_COMPAT/usr/bin" "$S_COMPAT/usr/share/doc/rgx-ripgrep-compat"
ln -s rgx "$S_COMPAT/usr/bin/rg"
cp "$SRC_DIR/README.md" "$SRC_DIR/COPYING" "$SRC_DIR/LICENSE-AGPL-3.0" "$SRC_DIR/LICENSE-COMMERCIAL.md" \
   "$SRC_DIR/NOTICE" "$S_COMPAT/usr/share/doc/rgx-ripgrep-compat/"
COMPAT_DESC="Drop-in ripgrep compatibility shim: symlinks /usr/bin/rg to rgx and satisfies ripgrep dependencies"

FPM_MOUNTS=(-v "$S_GNU":/stage-gnu:ro -v "$S_MUSL":/stage-musl:ro -v "$S_COMPAT":/stage-compat:ro -v "$PKG":/out)
if [ -n "$ARM64_BIN" ]; then
  S_ARM64="$WORK/stage-arm64"; make_stage "$ARM64_BIN" "$S_ARM64"
  FPM_MOUNTS+=(-v "$S_ARM64":/stage-arm64:ro)
fi
if [ -n "$ARM64_MUSL_BIN" ]; then
  S_ARM64_MUSL="$WORK/stage-arm64-musl"; make_stage "$ARM64_MUSL_BIN" "$S_ARM64_MUSL"
  FPM_MOUNTS+=(-v "$S_ARM64_MUSL":/stage-arm64-musl:ro)
fi

echo ">> fpm deb/rpm/pacman/apk + rgx-ripgrep-compat + AppImage"
docker pull "$GEM_IMG" >/dev/null 2>&1 || true
docker run --rm "${DOCKER_NET_ARGS[@]}" "${FPM_MOUNTS[@]}" "$GEM_IMG" bash -c "
  set -euo pipefail
  export DEBIAN_FRONTEND=noninteractive
  if ! command -v fpm >/dev/null || ! command -v mksquashfs >/dev/null; then
    apt-get update -qq >/dev/null
    apt-get install -y -qq rpm zstd binutils libarchive-tools squashfs-tools curl ca-certificates >/dev/null 2>&1
    if ! command -v fpm >/dev/null; then
      for i in 1 2 3 4 5; do
        gem install fpm --no-document >/dev/null 2>&1 && break
        sleep 5
        [ \$i = 5 ] && { echo 'gem install fpm failed'; exit 1; }
      done
    fi
  fi
  cd /out

  for fmt in deb rpm pacman; do
    fpm -t \"\$fmt\" -s dir -n rgx -v '$VERSION' \
        --license 'AGPL-3.0-only' --vendor danalec --maintainer danalec \
        --architecture x86_64 --description \"$DESC\" --url '$URL' \
        -C /stage-gnu usr 2>&1 | tail -1
  done
  fpm -t apk -s dir -n rgx -v '$VERSION' \
      --license 'AGPL-3.0-only' --vendor danalec --maintainer danalec \
      --architecture x86_64 --description \"$DESC\" --url '$URL' \
      -C /stage-musl usr 2>&1 | tail -1

  echo '>> fpm rgx-ripgrep-compat (deb/rpm/pacman/apk)'
  fpm -t deb -s dir -n rgx-ripgrep-compat -v '$VERSION' \
      --license 'AGPL-3.0-only' --vendor danalec --maintainer danalec \
      --architecture all --depends rgx --provides ripgrep --conflicts ripgrep --replaces ripgrep \
      --description \"$COMPAT_DESC\" --url '$URL' \
      -C /stage-compat usr 2>&1 | tail -1
  fpm -t rpm -s dir -n rgx-ripgrep-compat -v '$VERSION' \
      --license 'AGPL-3.0-only' --vendor danalec --maintainer danalec \
      --architecture noarch --depends rgx --provides ripgrep --conflicts ripgrep \
      --description \"$COMPAT_DESC\" --url '$URL' \
      -C /stage-compat usr 2>&1 | tail -1
  fpm -t pacman -s dir -n rgx-ripgrep-compat -v '$VERSION' \
      --license 'AGPL-3.0-only' --vendor danalec --maintainer danalec \
      --architecture any --depends rgx --provides ripgrep --conflicts ripgrep \
      --description \"$COMPAT_DESC\" --url '$URL' \
      -C /stage-compat usr 2>&1 | tail -1
  fpm -t apk -s dir -n rgx-ripgrep-compat -v '$VERSION' \
      --license 'AGPL-3.0-only' --vendor danalec --maintainer danalec \
      --architecture noarch --depends rgx --depends '!ripgrep' --provides \"ripgrep=$VERSION\" \
      --description \"$COMPAT_DESC\" --url '$URL' \
      -C /stage-compat usr 2>&1 | tail -1

  compat_deb_info=\$(dpkg-deb -I \"/out/rgx-ripgrep-compat_${VERSION}_all.deb\")
  printf '%s\n' \"\$compat_deb_info\" | grep -q 'Architecture: all'
  printf '%s\n' \"\$compat_deb_info\" | grep -q 'Depends: rgx'
  printf '%s\n' \"\$compat_deb_info\" | grep -q 'Provides: ripgrep'
  printf '%s\n' \"\$compat_deb_info\" | grep -q 'Conflicts: ripgrep'
  printf '%s\n' \"\$compat_deb_info\" | grep -q 'Replaces: ripgrep'
  rpm -qp --provides \"/out/rgx-ripgrep-compat-${VERSION}-1.noarch.rpm\" | grep -q '^ripgrep'
  rpm -qp --conflicts \"/out/rgx-ripgrep-compat-${VERSION}-1.noarch.rpm\" | grep -q '^ripgrep'
  rpm -qp --requires \"/out/rgx-ripgrep-compat-${VERSION}-1.noarch.rpm\" | grep -q '^rgx'
  pac_pkginfo=\$(bsdtar -xOf \"/out/rgx-ripgrep-compat-${VERSION}-1-any.pkg.tar.zst\" .PKGINFO)
  printf '%s\n' \"\$pac_pkginfo\" | grep -q '^depend = rgx'
  printf '%s\n' \"\$pac_pkginfo\" | grep -q '^provides = ripgrep'
  printf '%s\n' \"\$pac_pkginfo\" | grep -q '^conflict = ripgrep'

  if [ -d /stage-arm64 ]; then
    echo '>> fpm deb/rpm/pacman (arm64/aarch64 payload)'
    fpm -t deb -s dir -n rgx -v '$VERSION' \
        --license 'AGPL-3.0-only' --vendor danalec --maintainer danalec \
        --architecture arm64 --description \"$DESC\" --url '$URL' \
        -C /stage-arm64 usr 2>&1 | tail -1
    fpm -t rpm -s dir -n rgx -v '$VERSION' \
        --license 'AGPL-3.0-only' --vendor danalec --maintainer danalec \
        --architecture aarch64 --description \"$DESC\" --url '$URL' \
        -C /stage-arm64 usr 2>&1 | tail -1
    fpm -t pacman -s dir -n rgx -v '$VERSION' \
        --license 'AGPL-3.0-only' --vendor danalec --maintainer danalec \
        --architecture aarch64 --description \"$DESC\" --url '$URL' \
        -C /stage-arm64 usr 2>&1 | tail -1

    deb_info=\$(dpkg-deb -I \"/out/rgx_${VERSION}_arm64.deb\")
    printf '%s\n' \"\$deb_info\" | grep -q 'Architecture: arm64'
    deb_list=\$(dpkg-deb -c \"/out/rgx_${VERSION}_arm64.deb\")
    printf '%s\n' \"\$deb_list\" | grep -q 'usr/bin/rgx'
    printf '%s\n' \"\$deb_list\" | grep -q 'usr/share/doc/rgx/LICENSE-AGPL-3.0'
    printf '%s\n' \"\$deb_list\" | grep -q 'usr/share/doc/rgx/LICENSE-COMMERCIAL.md'
    rpm_info=\$(rpm -qpi \"/out/rgx-${VERSION}-1.aarch64.rpm\")
    printf '%s\n' \"\$rpm_info\" | grep -q 'Architecture *: aarch64'
    rpm_list=\$(rpm -qpl \"/out/rgx-${VERSION}-1.aarch64.rpm\")
    printf '%s\n' \"\$rpm_list\" | grep -q '/usr/bin/rgx'
    printf '%s\n' \"\$rpm_list\" | grep -q '/usr/share/doc/rgx/LICENSE-AGPL-3.0'
    printf '%s\n' \"\$rpm_list\" | grep -q '/usr/share/doc/rgx/LICENSE-COMMERCIAL.md'
    pac_list=\$(bsdtar -tf \"/out/rgx-${VERSION}-1-aarch64.pkg.tar.zst\")
    printf '%s\n' \"\$pac_list\" | grep -q 'usr/bin/rgx'
    printf '%s\n' \"\$pac_list\" | grep -q 'usr/share/doc/rgx/LICENSE-AGPL-3.0'
    printf '%s\n' \"\$pac_list\" | grep -q 'usr/share/doc/rgx/LICENSE-COMMERCIAL.md'
  fi

  build_appimage() {
    local arch=\"\$1\" stage=\"\$2\" url=\"\$3\" out=\"\$4\"
    local appdir=\"/tmp/AppDir-\$arch\" sqfs=\"/tmp/rgx-\$arch.squashfs\" rt=\"/tmp/runtime-\$arch\"
    echo \">> build AppImage (\$arch musl payload)\"
    rm -rf \"\$appdir\" \"\$sqfs\" \"\$rt\"
    mkdir -p \"\$appdir/usr/bin\" \"\$appdir/usr/share/doc/rgx\"
    cp \"\$stage/usr/bin/rgx\" \"\$appdir/usr/bin/rgx\"
    chmod 0755 \"\$appdir/usr/bin/rgx\"
    cp \"\$stage/usr/share/doc/rgx/\"* \"\$appdir/usr/share/doc/rgx/\"
    ln -sf usr/bin/rgx \"\$appdir/AppRun\"
    cat >\"\$appdir/rgx.desktop\" <<'EOF'
[Desktop Entry]
Type=Application
Name=rgx
Exec=rgx
Icon=rgx
Categories=Utility;ConsoleOnly;
Terminal=true
EOF
    cat >\"\$appdir/rgx.svg\" <<'EOF'
<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 64 64\">
  <rect width=\"64\" height=\"64\" rx=\"12\" fill=\"#111827\"/>
  <text x=\"32\" y=\"41\" text-anchor=\"middle\" font-family=\"monospace\" font-size=\"24\" fill=\"#f9fafb\">rgx</text>
</svg>
EOF
    mksquashfs \"\$appdir\" \"\$sqfs\" -root-owned -noappend -comp gzip >/dev/null
    curl -fsSL --retry 5 --retry-delay 2 \"\$url\" -o \"\$rt\"
    local magic
    magic=\$(head -c 4 \"\$rt\" | od -An -tx1 | tr -d ' \n')
    [ \"\$magic\" = '7f454c46' ] || { echo \"invalid AppImage runtime header: \$magic\"; exit 1; }
    cat \"\$rt\" \"\$sqfs\" > \"\$out\"
    chmod 0755 \"\$out\"
  }

  build_appimage x86_64 /stage-musl '$RUNTIME_URL' \"/out/rgx-${VERSION}-x86_64.AppImage\"

  if [ -d /stage-arm64-musl ]; then
    echo '>> fpm apk (arm64/aarch64 musl payload)'
    fpm -t apk -s dir -n rgx -v '$VERSION' \
        --license 'AGPL-3.0-only' --vendor danalec --maintainer danalec \
        --architecture aarch64 --description \"$DESC\" --url '$URL' \
        -C /stage-arm64-musl usr 2>&1 | tail -1
    build_appimage aarch64 /stage-arm64-musl '$RUNTIME_ARM64_URL' \"/out/rgx-${VERSION}-aarch64.AppImage\"
  fi
"

# --- Void Linux (.xbps) ------------------------------------------------------
echo ">> xbps (Void Linux)"
docker pull "$VOID_IMG" >/dev/null 2>&1 || true
VOID_MOUNTS=(-v "$S_GNU":/stage-gnu:ro -v "$S_COMPAT":/stage-compat:ro -v "$PKG":/out)
if [ -n "$ARM64_BIN" ]; then
  VOID_MOUNTS+=(-v "$S_ARM64":/stage-arm64:ro)
fi
docker run --rm "${DOCKER_NET_ARGS[@]}" "${VOID_MOUNTS[@]}" "$VOID_IMG" sh -c "
  set -eu
  cd /out
  xbps-create -A x86_64 -n 'rgx-${VERSION}_1' \
    -s 'Search inside everything: ripgrep-compatible search with in-process adapters' \
    -l 'AGPL-3.0-only' -H '$URL' -m 'danalec' /stage-gnu
  [ -f '/out/rgx-${VERSION}_1.x86_64.xbps' ]
  xbps-create -A noarch -n 'rgx-ripgrep-compat-${VERSION}_1' \
    -D 'rgx>=0' -P 'ripgrep-${VERSION}_1' -C 'ripgrep>=0' \
    -s \"$COMPAT_DESC\" -l 'AGPL-3.0-only' -H '$URL' -m 'danalec' /stage-compat
  [ -f '/out/rgx-ripgrep-compat-${VERSION}_1.noarch.xbps' ]
  if [ -d /stage-arm64 ]; then
    xbps-create -A aarch64 -n 'rgx-${VERSION}_1' \
      -s 'Search inside everything: ripgrep-compatible search with in-process adapters' \
      -l 'AGPL-3.0-only' -H '$URL' -m 'danalec' /stage-arm64
    [ -f '/out/rgx-${VERSION}_1.aarch64.xbps' ]
    mkdir -p /tmp/arm64-repo
    cp '/out/rgx-${VERSION}_1.aarch64.xbps' /tmp/arm64-repo/
    XBPS_TARGET_ARCH=aarch64 xbps-rindex -a '/tmp/arm64-repo/rgx-${VERSION}_1.aarch64.xbps' >/dev/null
    xbps_list=\$(XBPS_TARGET_ARCH=aarch64 xbps-query -i --repository=/tmp/arm64-repo -f rgx)
    printf '%s\n' \"\$xbps_list\" | grep -q 'usr/bin/rgx'
    printf '%s\n' \"\$xbps_list\" | grep -q 'usr/share/doc/rgx/LICENSE-AGPL-3.0'
    printf '%s\n' \"\$xbps_list\" | grep -q 'usr/share/doc/rgx/LICENSE-COMMERCIAL.md'
  fi
"

# --- install smoke tests, one container per distro ---------------------------
verify() {
  local img="$1" inst_rgx="$2" inst_compat="$3" rm_compat="$4"
  echo ">> verify $img"
  docker pull "$img" >/dev/null 2>&1 || true
  docker run --rm "${DOCKER_NET_ARGS[@]}" -v "$PKG":/p "$img" bash -c "
    set -e
    $inst_rgx >/dev/null 2>&1
    [ ! -e /usr/bin/rg ]
    rgx --version
    echo smoke > /tmp/x && rgx smoke /tmp/x
    $inst_compat >/dev/null 2>&1
    [ -L /usr/bin/rg ]
    rg --version
    rg smoke /tmp/x
    $rm_compat >/dev/null 2>&1
    [ ! -e /usr/bin/rg ]
    rgx --version" \
    || { echo "VERIFY FAILED: $img"; exit 1; }
}

verify_arm64() {
  local img="$1" inst_rgx="$2" inst_compat="$3" rm_compat="$4"
  echo ">> verify (arm64) $img"
  docker pull --platform linux/arm64 "$img" >/dev/null 2>&1 || true
  docker run --rm --platform linux/arm64 "${DOCKER_NET_ARGS[@]}" -v "$PKG":/p "$img" bash -c "
    set -e
    $inst_rgx >/dev/null 2>&1
    [ ! -e /usr/bin/rg ]
    rgx --version
    echo smoke > /tmp/x && rgx smoke /tmp/x
    $inst_compat >/dev/null 2>&1
    [ -L /usr/bin/rg ]
    rg --version
    rg smoke /tmp/x
    $rm_compat >/dev/null 2>&1
    [ ! -e /usr/bin/rg ]
    rgx --version" \
    || { echo "VERIFY FAILED (arm64): $img"; exit 1; }
}

verify debian:bookworm-slim \
  "dpkg -i /p/rgx_${VERSION}_amd64.deb" \
  "dpkg -i /p/rgx-ripgrep-compat_${VERSION}_all.deb" \
  "dpkg -r rgx-ripgrep-compat"
verify ubuntu:20.04 \
  "dpkg -i /p/rgx_${VERSION}_amd64.deb" \
  "dpkg -i /p/rgx-ripgrep-compat_${VERSION}_all.deb" \
  "dpkg -r rgx-ripgrep-compat"
verify ubuntu:24.04 \
  "dpkg -i /p/rgx_${VERSION}_amd64.deb" \
  "dpkg -i /p/rgx-ripgrep-compat_${VERSION}_all.deb" \
  "dpkg -r rgx-ripgrep-compat"
verify fedora:41 \
  "rpm -i /p/rgx-${VERSION}-1.x86_64.rpm" \
  "rpm -i /p/rgx-ripgrep-compat-${VERSION}-1.noarch.rpm" \
  "rpm -e rgx-ripgrep-compat"
verify rockylinux:9 \
  "rpm -i /p/rgx-${VERSION}-1.x86_64.rpm" \
  "rpm -i /p/rgx-ripgrep-compat-${VERSION}-1.noarch.rpm" \
  "rpm -e rgx-ripgrep-compat"
verify opensuse/leap:15.6 \
  "rpm -i /p/rgx-${VERSION}-1.x86_64.rpm" \
  "rpm -i /p/rgx-ripgrep-compat-${VERSION}-1.noarch.rpm" \
  "rpm -e rgx-ripgrep-compat"
verify archlinux:base \
  "pacman -U --noconfirm /p/rgx-${VERSION}-1-x86_64.pkg.tar.zst" \
  "pacman -U --noconfirm /p/rgx-ripgrep-compat-${VERSION}-1-any.pkg.tar.zst" \
  "pacman -R --noconfirm rgx-ripgrep-compat"

echo ">> verify alpine:3.20"
docker pull alpine:3.20 >/dev/null 2>&1 || true
docker run --rm "${DOCKER_NET_ARGS[@]}" -v "$PKG":/p alpine:3.20 sh -c "
  set -e
  apk add --allow-untrusted --no-network /p/rgx_${VERSION}_x86_64.apk >/dev/null
  [ ! -e /usr/bin/rg ]
  rgx --version && echo smoke > /tmp/x && rgx smoke /tmp/x
  apk add --allow-untrusted --no-network /p/rgx-ripgrep-compat_${VERSION}_noarch.apk >/dev/null
  apk info -R rgx-ripgrep-compat | grep -q '^rgx$'
  apk info -P rgx-ripgrep-compat | grep -q 'ripgrep'
  [ -L /usr/bin/rg ]
  rg --version && rg smoke /tmp/x
  apk del --no-network rgx-ripgrep-compat >/dev/null
  [ ! -e /usr/bin/rg ]
  rgx --version" \
  || { echo "VERIFY FAILED: alpine"; exit 1; }

echo ">> verify $VOID_IMG"
docker run --rm "${DOCKER_NET_ARGS[@]}" -v "$PKG":/p "$VOID_IMG" sh -c "
  set -eu
  mkdir -p /tmp/repo
  cp /p/rgx-${VERSION}_1.x86_64.xbps /p/rgx-ripgrep-compat-${VERSION}_1.noarch.xbps /tmp/repo/
  xbps-rindex -a /tmp/repo/rgx-${VERSION}_1.x86_64.xbps /tmp/repo/rgx-ripgrep-compat-${VERSION}_1.noarch.xbps >/dev/null
  xbps-install -y -i -R /tmp/repo rgx >/dev/null
  [ ! -e /usr/bin/rg ]
  rgx --version
  echo smoke > /tmp/x && rgx smoke /tmp/x
  xbps-install -y -i -R /tmp/repo rgx-ripgrep-compat >/dev/null
  [ -L /usr/bin/rg ]
  rg --version && rg smoke /tmp/x
  xbps-remove -y rgx-ripgrep-compat >/dev/null
  [ ! -e /usr/bin/rg ]
  rgx --version" \
  || { echo "VERIFY FAILED: void"; exit 1; }

echo ">> verify AppImage (debian:bookworm-slim)"
docker run --rm "${DOCKER_NET_ARGS[@]}" -v "$PKG":/p debian:bookworm-slim bash -c "
  set -e
  APPIMAGE_EXTRACT_AND_RUN=1 /p/rgx-${VERSION}-x86_64.AppImage --version
  echo smoke > /tmp/x
  APPIMAGE_EXTRACT_AND_RUN=1 /p/rgx-${VERSION}-x86_64.AppImage smoke /tmp/x" \
  || { echo "VERIFY FAILED: AppImage"; exit 1; }

if [ -n "$ARM64_BIN" ] || [ -n "$ARM64_MUSL_BIN" ]; then
  docker pull --platform linux/arm64 alpine:3.20 >/dev/null 2>&1 || true
  if docker run --rm --platform linux/arm64 alpine:3.20 true >/dev/null 2>&1; then
    if [ -n "$ARM64_BIN" ]; then
      verify_arm64 debian:bookworm-slim \
        "dpkg -i /p/rgx_${VERSION}_arm64.deb" \
        "dpkg -i /p/rgx-ripgrep-compat_${VERSION}_all.deb" \
        "dpkg -r rgx-ripgrep-compat"
      verify_arm64 fedora:41 \
        "rpm -i /p/rgx-${VERSION}-1.aarch64.rpm" \
        "rpm -i /p/rgx-ripgrep-compat-${VERSION}-1.noarch.rpm" \
        "rpm -e rgx-ripgrep-compat"
      verify_arm64 rockylinux:9 \
        "rpm -i /p/rgx-${VERSION}-1.aarch64.rpm" \
        "rpm -i /p/rgx-ripgrep-compat-${VERSION}-1.noarch.rpm" \
        "rpm -e rgx-ripgrep-compat"
      verify_arm64 opensuse/leap:15.6 \
        "rpm -i /p/rgx-${VERSION}-1.aarch64.rpm" \
        "rpm -i /p/rgx-ripgrep-compat-${VERSION}-1.noarch.rpm" \
        "rpm -e rgx-ripgrep-compat"
    fi
    if [ -n "$ARM64_MUSL_BIN" ]; then
      echo ">> verify (arm64) alpine:3.20"
      docker run --rm --platform linux/arm64 "${DOCKER_NET_ARGS[@]}" -v "$PKG":/p alpine:3.20 sh -c "
        set -e
        apk add --allow-untrusted --no-network /p/rgx_${VERSION}_aarch64.apk >/dev/null
        [ ! -e /usr/bin/rg ]
        rgx --version && echo smoke > /tmp/x && rgx smoke /tmp/x
        apk add --allow-untrusted --no-network /p/rgx-ripgrep-compat_${VERSION}_noarch.apk >/dev/null
        [ -L /usr/bin/rg ]
        rg --version && rg smoke /tmp/x
        apk del --no-network rgx-ripgrep-compat >/dev/null
        [ ! -e /usr/bin/rg ]
        rgx --version" \
        || { echo "VERIFY FAILED (arm64): alpine"; exit 1; }
      echo ">> verify (arm64) AppImage (debian:bookworm-slim)"
      docker pull --platform linux/arm64 debian:bookworm-slim >/dev/null 2>&1 || true
      setup_app=""
      app_bin="/p/rgx-${VERSION}-aarch64.AppImage"
      if [ "$(uname -m)" != "aarch64" ]; then
        # AppImage Type-2 stamps "AI\x02" into ELF e_ident[8..10], which stops
        # x86_64 binfmt_misc from dispatching to qemu-aarch64; verify the real
        # header and test execution via a temporary copy with those 3 bytes zeroed.
        setup_app="head_hex=\$(od -An -tx1 -N 20 '/p/rgx-${VERSION}-aarch64.AppImage' | tr -d ' \n')
          [ \"\$head_hex\" = '7f454c460201010041490200000000000300b700' ]
          cp '/p/rgx-${VERSION}-aarch64.AppImage' /tmp/app.AppImage
          dd if=/dev/zero of=/tmp/app.AppImage bs=1 seek=8 count=3 conv=notrunc status=none
          chmod +x /tmp/app.AppImage"
        app_bin="/tmp/app.AppImage"
      fi
      docker run --rm --platform linux/arm64 "${DOCKER_NET_ARGS[@]}" -v "$PKG":/p debian:bookworm-slim bash -c "
        set -e
        $setup_app
        APPIMAGE_EXTRACT_AND_RUN=1 '$app_bin' --version
        echo smoke > /tmp/x
        APPIMAGE_EXTRACT_AND_RUN=1 '$app_bin' smoke /tmp/x" \
        || { echo "VERIFY FAILED (arm64): AppImage"; exit 1; }
    fi
  else
    echo ">> arm64 container execution unavailable on this host; verified package metadata/layout only"
  fi
fi

shopt -s nullglob
for ext in tar.gz deb rpm apk pkg.tar.zst xbps AppImage; do
  files=("$PKG"/*."$ext")
  if [ ${#files[@]} -gt 0 ]; then
    cp "${files[@]}" "$OUT_DIR/"
  fi
done
echo ">> done. artifacts in $OUT_DIR:"
ls -la "$OUT_DIR"
