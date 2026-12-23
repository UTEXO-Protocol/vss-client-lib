#!/bin/bash
# Sign the Android files of <dir> and write the Maven Central bundle. Usage: maven-bundle.sh <dir> <version> <out.zip>
# Needs GPG_SECRET_KEY and GPG_PASSPHRASE.
set -euo pipefail
dir=$1 version=$2 out=$(realpath -m "$3")
: "${GPG_SECRET_KEY:?}" "${GPG_PASSPHRASE:?}"
work=$(mktemp -d)
export GNUPGHOME=$work/gpg
mkdir -m 700 "$GNUPGHOME"
trap 'gpgconf --kill gpg-agent; rm -rf "$work"' EXIT
die() { echo "maven-bundle: $*" >&2; exit 1; }

printf '%s\n' "$GPG_SECRET_KEY" | gpg --batch --quiet --import
sign() { # <passphrase> <file>
  printf '%s\n' "$1" | gpg --batch --yes --quiet --pinentry-mode loopback --passphrase-fd 0 -o "$2.asc" -ab "$2"
}
echo probe > "$work/probe"
# The wrong passphrase comes first: the agent keeps a good one.
if sign "not-$GPG_PASSPHRASE" "$work/probe" 2> /dev/null; then die "the GPG key has no passphrase"; fi

to=$work/com/utexo/vss-client-lib-android/$version
mkdir -p "$to"
for suffix in .aar .pom -sources.jar -javadoc.jar; do
  name=vss-client-lib-android-$version$suffix
  cp "$dir/$name" "$to/"
  sign "$GPG_PASSPHRASE" "$to/$name" || die "the GPG key does not sign with GPG_PASSPHRASE"
  gpg --batch --quiet --verify "$to/$name.asc" "$to/$name"
  md5sum "$to/$name" | cut -d' ' -f1 > "$to/$name.md5"
  sha1sum "$to/$name" | cut -d' ' -f1 > "$to/$name.sha1"
done
rm -f "$out"
(cd "$work" && zip -qrD "$out" com)
unzip -l "$out"
[ "$(unzip -Z1 "$out" | wc -l)" = 16 ] || die "the bundle does not hold 16 files"
