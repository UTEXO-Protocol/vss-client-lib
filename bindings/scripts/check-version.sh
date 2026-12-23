#!/bin/sh
# Check that each package has the version of the root Cargo.toml. Usage: check-version.sh [tag]
# With a tag, the tag must be v<version>.
set -eu
tag=${1:-}
cd "$(dirname "$0")/../.."
cargo_version() { sed -n '/^\[package\]/,/^\[/s/^version = "\(.*\)"$/\1/p' "$1"; }
version=$(cargo_version Cargo.toml)
[ -n "$version" ] || { echo "Cargo.toml: no version" >&2; exit 1; }
failed=0
same() { [ "$2" = "$version" ] || { echo "$1 has version $2, not $version" >&2; failed=1; }; }
for f in bindings/native/Cargo.toml bindings/js/Cargo.toml; do same "$f" "$(cargo_version "$f")"; done
same bindings/js/package.json "$(jq -r .version bindings/js/package.json)"
[ -z "$tag" ] || [ "$tag" = "v$version" ] || { echo "the tag is $tag, not v$version" >&2; failed=1; }
[ $failed = 0 ] && echo "version $version"
