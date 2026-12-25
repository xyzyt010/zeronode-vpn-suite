#!/usr/bin/env bash
# Builds distributable Linux artifacts for the ZeroNode Slint desktop client:
#   - portable tar.gz
#   - .deb (Debian/Ubuntu)
#   - .rpm (Fedora/openSUSE/RHEL)
#   - .AppImage (universal, desktop-integrated)
# The binary is read from target/release/vpn-client-slint (already built).
set -euo pipefail

VERSION="${VERSION:-$(grep -m1 '^version' Cargo.toml | sed -E 's/.*"([^"]+)".*/\1/')}"
ARCH="${ARCH:-$(uname -m)}"
case "$ARCH" in
  x86_64|amd64) ARCH="x86_64"; DEB_ARCH="${DEB_ARCH:-amd64}"; APPIMAGE_TOOL="${APPIMAGE_TOOL:-appimagetool-x86_64.AppImage}" ;;
  aarch64|arm64) ARCH="aarch64"; DEB_ARCH="${DEB_ARCH:-arm64}"; APPIMAGE_TOOL="${APPIMAGE_TOOL:-appimagetool-aarch64.AppImage}" ;;
  *) DEB_ARCH="${DEB_ARCH:-$ARCH}"; APPIMAGE_TOOL="${APPIMAGE_TOOL:-appimagetool-x86_64.AppImage}" ;;
esac

ROOT="$(pwd)"
BIN="$ROOT/target/release/vpn-client-slint"
test -x "$BIN" || { echo "missing release binary: $BIN" >&2; exit 1; }

OUT="$ROOT/dist/slint"
BUILD="$ROOT/build/slint"
rm -rf "$OUT" "$BUILD"
mkdir -p "$OUT" "$BUILD/stage"

# --- staged filesystem layout (used by deb / rpm / AppImage) -----------------
STAGE="$BUILD/stage"
install -Dm755 "$BIN" "$STAGE/usr/bin/vpn-client-slint"
mkdir -p "$STAGE/usr/bin/assets/flags" "$STAGE/usr/share/vpn-suite/flags"
cp -a "$ROOT/apps/client/assets/flags/." "$STAGE/usr/bin/assets/flags/"
cp -a "$ROOT/apps/client/assets/flags/." "$STAGE/usr/share/vpn-suite/flags/"
install -Dm644 "$ROOT/tools/packaging/io.zeronode.vpn.desktop" "$STAGE/usr/share/applications/io.zeronode.vpn.desktop"
install -Dm644 "$ROOT/assets/icon.png" "$STAGE/usr/share/icons/hicolor/512x512/apps/io.zeronode.vpn.png"

# --- 1. portable tarball -----------------------------------------------------
TARROOT="$BUILD/zeronode-vpn-slint-${VERSION}-linux-${ARCH}"
mkdir -p "$TARROOT"
cp -a "$STAGE/usr/bin/vpn-client-slint" "$TARROOT/vpn-client-slint"
mkdir -p "$TARROOT/assets"
cp -a "$STAGE/usr/bin/assets/flags" "$TARROOT/assets/flags"
cp "$ROOT/tools/packaging/io.zeronode.vpn.desktop" "$TARROOT/io.zeronode.vpn.desktop"
cp "$ROOT/assets/icon.png" "$TARROOT/io.zeronode.vpn.png"
cat > "$TARROOT/README.txt" <<'TXT'
ZeroNode VPN — Slint desktop client
Run: ./vpn-client-slint
The assets/flags directory must stay next to the binary.
Desktop entry: copy io.zeronode.vpn.desktop to ~/.local/share/applications/
Icon: copy io.zeronode.vpn.png to ~/.local/share/icons/hicolor/512x512/apps/
TXT
tar -C "$BUILD" -czf "$OUT/zeronode-vpn-slint-${VERSION}-linux-${ARCH}.tar.gz" "zeronode-vpn-slint-${VERSION}-linux-${ARCH}"
echo "built tar.gz"

# --- 2. Debian package -------------------------------------------------------
DEBROOT="$BUILD/debroot"
mkdir -p "$DEBROOT/DEBIAN"
cp -a "$STAGE/." "$DEBROOT/"
cat > "$DEBROOT/DEBIAN/control" <<CTRL
Package: zeronode-vpn-slint
Version: ${VERSION}
Architecture: ${DEB_ARCH}
Maintainer: ZeroNode <support@zeronode.local>
Section: net
Priority: optional
Depends: libc6, libxkbcommon0, libwayland-client0, libwayland-cursor0, libwayland-egl1, libx11-6, libx11-xcb1, libxcb1, libxcb-render0, libxcb-shape0, libxcb-xfixes0, libxcb-randr0, libxcb-icccm4, libxcb-keysyms1, libxcb-shm0, libgl1, libegl1, libfontconfig1, libfreetype6, libxrandr2, libxcursor1, libxi6
Description: ZeroNode VPN — native Rust/Slint desktop client
 Native Slint desktop frontend with Rust backend, offline vector map, 3D globe,
 tile maps (OSM/Esri/EOX/NASA/Cesium ion), Tor/VPN protocols and per-app isolation.
CTRL
dpkg-deb --build --root-owner-group "$DEBROOT" "$OUT/zeronode-vpn-slint_${VERSION}_${DEB_ARCH}.deb" >/dev/null
echo "built deb"

# --- 3. RPM package ----------------------------------------------------------
if command -v rpmbuild >/dev/null 2>&1; then
  TOP="$BUILD/rpmbuild"
  mkdir -p "$TOP/SPECS" "$TOP/RPMS" "$TOP/SOURCES" "$TOP/BUILD" "$TOP/BUILDROOT"
  cat > "$TOP/SPECS/zeronode-vpn-slint.spec" <<SPEC
Name:           zeronode-vpn-slint
Version:        ${VERSION}
Release:        1
Summary:        ZeroNode VPN native Slint desktop client
License:        MIT
BuildArch:      ${ARCH}
AutoReqProv:    no
%description
Native Slint desktop frontend with Rust backend, offline vector map, 3D globe,
tile maps (OSM/Esri/EOX/NASA/Cesium ion), Tor/VPN protocols and per-app isolation.
%install
mkdir -p %{buildroot}/usr/bin %{buildroot}/usr/share/vpn-suite %{buildroot}/usr/share/applications %{buildroot}/usr/share/icons/hicolor/512x512/apps
install -Dm755 ${STAGE}/usr/bin/vpn-client-slint %{buildroot}/usr/bin/vpn-client-slint
cp -a ${STAGE}/usr/bin/assets %{buildroot}/usr/bin/assets
cp -a ${STAGE}/usr/share/vpn-suite/flags %{buildroot}/usr/share/vpn-suite/flags
install -Dm644 ${STAGE}/usr/share/applications/io.zeronode.vpn.desktop %{buildroot}/usr/share/applications/io.zeronode.vpn.desktop
install -Dm644 ${STAGE}/usr/share/icons/hicolor/512x512/apps/io.zeronode.vpn.png %{buildroot}/usr/share/icons/hicolor/512x512/apps/io.zeronode.vpn.png
%files
/usr/bin/vpn-client-slint
/usr/bin/assets/flags
/usr/share/vpn-suite/flags
/usr/share/applications/io.zeronode.vpn.desktop
/usr/share/icons/hicolor/512x512/apps/io.zeronode.vpn.png
SPEC
  rpmbuild --define "_topdir $TOP" --define "debug_package %{nil}" -bb "$TOP/SPECS/zeronode-vpn-slint.spec" >/dev/null 2>&1 || echo "rpmbuild failed (non-fatal)"
  RPMFILE=$(find "$TOP/RPMS" -name '*.rpm' | head -1)
  if [ -n "$RPMFILE" ]; then
    cp "$RPMFILE" "$OUT/zeronode-vpn-slint-${VERSION}-1.${ARCH}.rpm"
    echo "built rpm"
  fi
else
  echo "rpmbuild not installed; skipping rpm"
fi

# --- 4. AppImage -------------------------------------------------------------
APPDIR="$BUILD/AppDir"
mkdir -p "$APPDIR/usr"
cp -a "$STAGE/usr/." "$APPDIR/usr/"
install -Dm644 "$ROOT/tools/packaging/io.zeronode.vpn.desktop" "$APPDIR/io.zeronode.vpn.desktop"
install -Dm644 "$ROOT/assets/icon.png" "$APPDIR/io.zeronode.vpn.png"
cat > "$APPDIR/AppRun" <<'APPRUN'
#!/bin/sh
HERE="$(dirname "$(readlink -f "$0")")"
export APPDIR="${APPDIR:-$HERE}"
export PATH="$HERE/usr/bin:$PATH"
exec "$HERE/usr/bin/vpn-client-slint" "$@"
APPRUN
chmod +x "$APPDIR/AppRun"
TOOL="$BUILD/$APPIMAGE_TOOL"
URL="https://github.com/AppImage/appimagetool/releases/download/continuous/${APPIMAGE_TOOL}"
if curl -fsSL --retry 3 -o "$TOOL" "$URL"; then
  chmod +x "$TOOL"
  OUTNAME="io.zeronode.vpn-${VERSION}-${ARCH}.AppImage"
  if ARCH="$ARCH" APPIMAGE_EXTRACT_AND_RUN=1 "$TOOL" --appimage-extract-and-run "$APPDIR" "$OUT/$OUTNAME" 2>"$BUILD/appimage.err"; then
    echo "built AppImage $OUTNAME"
  elif ARCH="$ARCH" "$TOOL" "$APPDIR" "$OUT/$OUTNAME" 2>>"$BUILD/appimage.err"; then
    echo "built AppImage $OUTNAME"
  else
    echo "AppImage build failed:"; tail -n 20 "$BUILD/appimage.err" || true
    exit 1
  fi
else
  echo "could not download appimagetool" >&2; exit 1
fi

ls -l "$OUT"
