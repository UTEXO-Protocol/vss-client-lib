#!/bin/sh
# Build dist/VssClient.xcframework.zip and its .sha256. The framework is dynamic and exports only vss_*.
set -eu
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
OUT=$ROOT/target/xcframework
rm -rf "$OUT" && mkdir -p "$OUT" "$ROOT/dist"
cd "$ROOT"
export IPHONEOS_DEPLOYMENT_TARGET=13.0
# The header names each export. Each name gets the Mach-O _ prefix. A cargo cdylib also exports symbols of secp256k1.
SYMS=$(grep -oE 'vss_[a-z_]+\(' bindings/native/include/vss_client.h | tr -d '(' | sort -u | sed 's/^/_/')
EXPORTS=$(for s in $SYMS; do printf ' -Wl,-u,%s -Wl,-exported_symbol,%s' "$s" "$s"; done)
# Build the static library of $3 and link it for the SDK $1 and the clang target $2.
link() {
  cargo build -p vss-client-native --release --target "$3"
  xcrun --sdk "$1" clang -dynamiclib -target "$2" -o "$OUT/$3.dylib" "target/$3/release/libvss_client.a" \
    $EXPORTS -Wl,-dead_strip -install_name @rpath/VssClient.framework/VssClient \
    -framework Security -framework CoreFoundation -framework SystemConfiguration -liconv
}
link iphoneos arm64-apple-ios13.0 aarch64-apple-ios
link iphonesimulator arm64-apple-ios13.0-simulator aarch64-apple-ios-sim
link iphonesimulator x86_64-apple-ios13.0-simulator x86_64-apple-ios
framework() {
  dir=$OUT/$1/VssClient.framework
  mkdir -p "$dir/Headers" "$dir/Modules"
  cp "$2" "$dir/VssClient"
  cp bindings/native/include/vss_client.h "$dir/Headers/"
  printf 'framework module VssClient {\n  header "vss_client.h"\n  export *\n}\n' > "$dir/Modules/module.modulemap"
  cat > "$dir/Info.plist" <<XML
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>VssClient</string>
  <key>CFBundleIdentifier</key><string>com.utexo.VssClient</string>
  <key>CFBundlePackageType</key><string>FMWK</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>MinimumOSVersion</key><string>13.0</string>
</dict></plist>
XML
}
framework ios "$OUT/aarch64-apple-ios.dylib"
lipo -create -output "$OUT/sim.dylib" "$OUT/aarch64-apple-ios-sim.dylib" "$OUT/x86_64-apple-ios.dylib"
framework sim "$OUT/sim.dylib"
xcodebuild -create-xcframework -framework "$OUT/ios/VssClient.framework" \
  -framework "$OUT/sim/VssClient.framework" -output "$OUT/VssClient.xcframework"
for bin in "$OUT"/VssClient.xcframework/*/VssClient.framework/VssClient; do
  for arch in $(lipo -archs "$bin"); do
    got=$(xcrun nm -gjU -arch "$arch" "$bin" | sort)
    [ "$got" = "$SYMS" ] || { echo "$bin ($arch) exports: $got" >&2; exit 1; }
  done
done
(cd "$OUT" && zip -qry "$ROOT/dist/VssClient.xcframework.zip" VssClient.xcframework)
(cd "$ROOT/dist" && shasum -a 256 VssClient.xcframework.zip > VssClient.xcframework.zip.sha256)
