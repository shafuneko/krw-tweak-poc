#!/usr/bin/env bash
# Build the three Krwtweak.dylib signing variants and copy them into the app
# bundle (or a destination directory).
#
# Usage:
#   _tools/build_tweak.sh [output_dir]
#   _tools/build_tweak.sh --app /path/to/KRWEngine.app
#
# Variants:
#   Krwtweak-unsigned.dylib        no LC_CODE_SIGNATURE at all
#   Krwtweak-adhoc.dylib           ldid -S (ad-hoc signature, no entitlements)
#   Krwtweak-codesign-adhoc.dylib  codesign -s - (ad-hoc flag 0x2, no entitlements)
#   Krwtweak-entitled.dylib        ldid -S with tweak/entitlements.plist
#
# Requires macOS with Xcode (xcrun clang, codesign, otool) and `ldid`
# (`brew install ldid`).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT=""
if [[ "${1:-}" == "--app" ]]; then
  [[ -n "${2:-}" ]] || { echo "usage: $0 --app /path/to/App.app" >&2; exit 2; }
  OUT="$2/Krwtweak"
elif [[ -n "${1:-}" ]]; then
  OUT="$1"
else
  OUT="$ROOT/build/Krwtweak"
fi
mkdir -p "$OUT"

if ! command -v xcrun >/dev/null 2>&1; then
  echo "xcrun not found; this script must run on macOS with Xcode" >&2
  exit 1
fi
HAVE_LDID=0
if command -v ldid >/dev/null 2>&1; then
  HAVE_LDID=1
elif [[ "$(uname -m)" == "arm64" ]] && command -v brew >/dev/null 2>&1; then
  echo "== installing ldid via brew =="
  if brew install ldid; then
    HAVE_LDID=1
  else
    echo "== WARNING: brew install ldid failed; falling back to codesign for adhoc/entitled variants =="
  fi
else
  echo "== ldid not preinstalled on $(uname -m); using codesign fallback for adhoc/entitled variants (skips slow brew source build) =="
fi
# Minimal M1 builds do not inject the dylib yet. Keep the CI packaging contract
# working on runners where brew cannot install ldid (e.g. Intel macOS 15) by
# signing those variants with Xcode's codesign instead.
sign_adhoc_fallback() {
  codesign --force --sign - --timestamp=none "$1" >/dev/null 2>&1
}
sign_entitled_fallback() {
  codesign --force --sign - --timestamp=none \
    --entitlements "$ROOT/tweak/entitlements.plist" "$1" >/dev/null 2>&1
}

SDKROOT="$(xcrun --sdk iphoneos --show-sdk-path)"
STAGE="$(mktemp -d "${TMPDIR:-/tmp}/krwtweak.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT

echo "== compiling Krwtweak =="
xcrun --sdk iphoneos clang -arch arm64e -miphoneos-version-min=16.0 \
  -isysroot "$SDKROOT" -dynamiclib -fobjc-arc -O2 \
  -framework Foundation -framework UIKit -framework CoreGraphics \
  -install_name /usr/lib/Krwtweak.dylib \
  "$ROOT/tweak/Krwtweak.m" \
  -o "$STAGE/Krwtweak-raw.dylib"

# 1) Unsigned: strip the linker's ad-hoc signature entirely.
cp "$STAGE/Krwtweak-raw.dylib" "$STAGE/Krwtweak-unsigned.dylib"
codesign --remove-signature "$STAGE/Krwtweak-unsigned.dylib" >/dev/null 2>&1 || true

# 2) Ad-hoc (ldid -S).
cp "$STAGE/Krwtweak-raw.dylib" "$STAGE/Krwtweak-adhoc.dylib"
if [[ "$HAVE_LDID" == "1" ]]; then
  ldid -S "$STAGE/Krwtweak-adhoc.dylib"
else
  sign_adhoc_fallback "$STAGE/Krwtweak-adhoc.dylib"
fi

# 3) True ad-hoc via codesign (sets CodeDirectory flag CS_ADHOC = 0x2).
cp "$STAGE/Krwtweak-raw.dylib" "$STAGE/Krwtweak-codesign-adhoc.dylib"
codesign --force --sign - --timestamp=none \
  "$STAGE/Krwtweak-codesign-adhoc.dylib"

# 4) Ad-hoc + entitlements (platform-application, get-task-allow, ...).
cp "$STAGE/Krwtweak-raw.dylib" "$STAGE/Krwtweak-entitled.dylib"
if [[ "$HAVE_LDID" == "1" ]]; then
  ldid -S"$ROOT/tweak/entitlements.plist" "$STAGE/Krwtweak-entitled.dylib"
else
  sign_entitled_fallback "$STAGE/Krwtweak-entitled.dylib"
fi

for variant in unsigned adhoc codesign-adhoc entitled; do
  src="$STAGE/Krwtweak-$variant.dylib"
  cp "$src" "$OUT/Krwtweak-$variant.dylib"
  echo "== Krwtweak-$variant.dylib =="
  lipo -info "$OUT/Krwtweak-$variant.dylib"
  ls -l "$OUT/Krwtweak-$variant.dylib"
  if otool -l "$OUT/Krwtweak-$variant.dylib" | grep -q LC_CODE_SIGNATURE; then
    echo "  LC_CODE_SIGNATURE: present"
    codesign -dvvv "$OUT/Krwtweak-$variant.dylib" 2>&1 | sed 's/^/  /' || true
    echo "  entitlements:"
    if [[ "$HAVE_LDID" == "1" ]]; then
      ldid -e "$OUT/Krwtweak-$variant.dylib" 2>/dev/null | sed 's/^/    /' || true
    else
      codesign -d --entitlements :- "$OUT/Krwtweak-$variant.dylib" 2>/dev/null | sed 's/^/    /' || true
    fi
  else
    echo "  LC_CODE_SIGNATURE: absent (unsigned)"
  fi
done

echo "== built Krwtweak variants in $OUT =="
ls -l "$OUT"
