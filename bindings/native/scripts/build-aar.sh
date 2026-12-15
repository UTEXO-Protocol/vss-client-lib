#!/bin/sh
# Build com.utexo:rgb-lib-vss-android as dist/rgb-lib-vss-android-<version>.aar, its POM and the
# empty sources and javadoc jars that Maven Central requires.
# Needs cargo-ndk and ANDROID_NDK_HOME. JNA loads the library by the name "rgb_vss".
set -eu
VERSION=${1:?version}
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
OUT=$ROOT/target/aar
rm -rf "$OUT" && mkdir -p "$OUT/jni" "$ROOT/dist"
cd "$ROOT"
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -o "$OUT/jni" build -p rgb-vss-native --release
cat > "$OUT/AndroidManifest.xml" <<XML
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.utexo.rgblibvss" />
XML
(cd "$OUT" && mkdir -p empty && jar cf classes.jar -C empty . && rm -r empty)
(cd "$OUT" && zip -qr "$ROOT/dist/rgb-lib-vss-android-$VERSION.aar" AndroidManifest.xml classes.jar jni)
cat > "$ROOT/dist/rgb-lib-vss-android-$VERSION.pom" <<XML
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.utexo</groupId>
  <artifactId>rgb-lib-vss-android</artifactId>
  <version>$VERSION</version>
  <packaging>aar</packaging>
  <name>rgb-lib-vss-android</name>
  <description>VSS backup client for RGB wallets</description>
  <url>https://github.com/dcorral/rgb-lib-vss</url>
  <licenses><license><name>MIT</name><url>https://opensource.org/licenses/MIT</url></license></licenses>
  <developers><developer><name>UTEXO</name></developer></developers>
  <scm><url>https://github.com/dcorral/rgb-lib-vss</url></scm>
</project>
XML
for c in sources javadoc; do
  (cd "$OUT" && mkdir -p empty && jar cf "$ROOT/dist/rgb-lib-vss-android-$VERSION-$c.jar" -C empty . && rm -r empty)
done
