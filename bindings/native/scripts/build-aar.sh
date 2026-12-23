#!/bin/sh
# Build com.utexo:vss-client-lib-android as dist/vss-client-lib-android-<version>.aar, its POM and the
# empty sources and javadoc jars that Maven Central requires.
# Needs cargo-ndk and ANDROID_NDK_HOME. JNA loads the library by the name "vss_client".
set -eu
VERSION=${1:?version}
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
OUT=$ROOT/target/aar
rm -rf "$OUT" && mkdir -p "$OUT/jni" "$ROOT/dist"
cd "$ROOT"
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -o "$OUT/jni" build -p vss-client-native --release
cat > "$OUT/AndroidManifest.xml" <<XML
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.utexo.vssclientlib" />
XML
(cd "$OUT" && mkdir -p empty && jar cf classes.jar -C empty . && rm -r empty)
(cd "$OUT" && zip -qr "$ROOT/dist/vss-client-lib-android-$VERSION.aar" AndroidManifest.xml classes.jar jni)
cat > "$ROOT/dist/vss-client-lib-android-$VERSION.pom" <<XML
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.utexo</groupId>
  <artifactId>vss-client-lib-android</artifactId>
  <version>$VERSION</version>
  <packaging>aar</packaging>
  <name>vss-client-lib-android</name>
  <description>VSS client with an optional backup layer</description>
  <url>https://github.com/UTEXO-Protocol/vss-client-lib</url>
  <licenses><license><name>MIT</name><url>https://opensource.org/licenses/MIT</url></license></licenses>
  <developers>
    <developer>
      <id>UTEXO-Protocol</id>
      <name>UTEXO</name>
      <organization>UTEXO</organization>
      <organizationUrl>https://github.com/UTEXO-Protocol</organizationUrl>
    </developer>
  </developers>
  <scm>
    <connection>scm:git:https://github.com/UTEXO-Protocol/vss-client-lib.git</connection>
    <developerConnection>scm:git:ssh://git@github.com/UTEXO-Protocol/vss-client-lib.git</developerConnection>
    <url>https://github.com/UTEXO-Protocol/vss-client-lib</url>
  </scm>
</project>
XML
for c in sources javadoc; do
  (cd "$OUT" && mkdir -p empty && jar cf "$ROOT/dist/vss-client-lib-android-$VERSION-$c.jar" -C empty . && rm -r empty)
done
