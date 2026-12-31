#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

ARCH="$(uname -m)"
if [ "$ARCH" = "arm64" ]; then
    DMG_ARCH="arm64"
else
    DMG_ARCH="x86_64"
fi

echo "[1/5] Generating assets/max_ip_finder.icns..."
ICONSET="$ROOT/build/max_ip_finder.iconset"
rm -rf "$ICONSET"
mkdir -p "$ICONSET"
SRC_PNG="$ROOT/assets/logo_256.png"
for sz in 16 32 128 256; do
    sips -z "$sz" "$sz" "$SRC_PNG" --out "$ICONSET/icon_${sz}x${sz}.png" >/dev/null
    sz2=$((sz * 2))
    if [ "$sz2" -le 512 ]; then
        sips -z "$sz2" "$sz2" "$SRC_PNG" --out "$ICONSET/icon_${sz}x${sz}@2x.png" >/dev/null
    fi
done
iconutil -c icns "$ICONSET" -o "$ROOT/assets/max_ip_finder.icns"

echo "[2/5] Building PyInstaller macOS .app bundle ($DMG_ARCH)..."
python3 -m PyInstaller --noconfirm --clean MaxIpFinder_mac.spec

APP_PATH="$ROOT/dist/Max Ip Finder.app"
if [ ! -d "$APP_PATH" ]; then
    echo "ERROR: $APP_PATH was not created." >&2
    exit 1
fi

if [ -n "${APPLE_SIGN_IDENTITY:-}" ]; then
    echo "[3/5] Signing .app bundle with Apple Developer ID ($APPLE_SIGN_IDENTITY)..."
    codesign --force --deep --options runtime --timestamp --sign "$APPLE_SIGN_IDENTITY" "$APP_PATH"
    codesign --verify --deep --strict --verbose=2 "$APP_PATH"
else
    echo "[3/5] Ad-hoc code signing .app bundle (set APPLE_SIGN_IDENTITY for Gatekeeper-trusted builds)..."
    codesign --force --deep --sign - "$APP_PATH"
fi

echo "[4/5] Running self-test inside bundled .app..."
ST_OUT="$ROOT/build/selftest_mac.json"
rm -f "$ST_OUT"
"$APP_PATH/Contents/MacOS/Max Ip Finder" --self-test --selftest-out "$ST_OUT"
cat "$ST_OUT"

echo "[5/5] Packaging drag-to-Applications DMG..."
mkdir -p "$ROOT/release"
DMG_STAGE="$ROOT/build/dmg_stage"
rm -rf "$DMG_STAGE"
mkdir -p "$DMG_STAGE"
cp -R "$APP_PATH" "$DMG_STAGE/Max Ip Finder.app"
ln -s /Applications "$DMG_STAGE/Applications"

DMG_OUT="$ROOT/release/Max-Ip-Finder-macOS-${DMG_ARCH}.dmg"
rm -f "$DMG_OUT"
hdiutil create -volname "Max Ip Finder" -srcfolder "$DMG_STAGE" -ov -format UDZO "$DMG_OUT"

if [ -n "${APPLE_SIGN_IDENTITY:-}" ]; then
    codesign --force --timestamp --sign "$APPLE_SIGN_IDENTITY" "$DMG_OUT"
fi

if [ -n "${APPLE_ID:-}" ] && [ -n "${APPLE_TEAM_ID:-}" ] && [ -n "${APPLE_APP_PASSWORD:-}" ]; then
    echo "Submitting DMG for Apple notarization..."
    xcrun notarytool submit "$DMG_OUT" \
        --apple-id "$APPLE_ID" \
        --team-id "$APPLE_TEAM_ID" \
        --password "$APPLE_APP_PASSWORD" \
        --wait
    xcrun stapler staple "$DMG_OUT"
    echo "Apple notarization & stapling complete."
fi

echo "Done!"
ls -lh "$DMG_OUT"
