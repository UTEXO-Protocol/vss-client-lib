#!/bin/bash
# Publish the files of <dir> as release <tag>. Usage: publish.sh <dir> <tag>
# A draft GitHub release keeps the files, so a second run ships the same bytes and continues.
set -euo pipefail
dir=$(realpath "$1") tag=$2 version=${2#v}
here=$(cd "$(dirname "$0")" && pwd)
repo=repos/${GITHUB_REPOSITORY:?}
commit=$(git rev-parse HEAD)
npm_package=utexo-vss-client-$version.tgz
# The notes of a draft mark it as one this script made.
marker="Release in progress. Made by publish.sh."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
die() { echo "publish: $*" >&2; exit 1; }
check_tag() { [ "$(gh api "$repo/commits/tags/$tag" --jq .sha)" = "$commit" ] || die "$tag is not at $commit"; }

echo "== 1 tag and files"
check_tag
gh api --paginate "$repo/releases" | jq -s --arg tag "$tag" '[.[][] | select(.tag_name == $tag)]' > "$work/releases"
[ "$(jq length "$work/releases")" -le 1 ] || die "more than one release for $tag"
draft=$(jq -r 'if length == 0 then "none" else .[0].draft end' "$work/releases")
# SHA256SUMS is the last file, so a release that has it is complete.
complete=$(jq 'any(.[0].assets[]?; .name == "SHA256SUMS" and .state == "uploaded")' "$work/releases")
deployment=$(jq -r '.[0].body // ""' "$work/releases" | tr -d '\r' | sed -n 's/^central-deployment: //p')
if [ "$complete" = true ]; then
  dir=$work/files
  gh release download "$tag" -D "$dir"
  echo "The files come from the existing release, not from this run."
elif [ "$draft" = false ]; then
  die "this job did not make the public release $tag"
elif [ "$draft" = true ] && [ "$(jq -r '.[0].body' "$work/releases")" != "$marker" ]; then
  die "this job did not make the draft release $tag"
fi
(cd "$dir" && sha256sum -c --strict SHA256SUMS)
[ "$(cat "$dir/COMMIT")" = "$commit" ] || die "the files come from commit $(cat "$dir/COMMIT")"
if [ "$draft" = false ]; then echo "$tag is already public."; exit 0; fi

echo "== 2 signed Maven bundle"
"$here/maven-bundle.sh" "$dir" "$version" "$work/central.zip"

echo "== 3 npm token and version"
npm whoami
code=$(curl -sS -m 30 --retry 5 --retry-max-time 120 -o "$work/npm" -w '%{http_code}' "https://registry.npmjs.org/@utexo%2fvss-client/$version") || die "npm: no answer"
case $code in
  404) on_npm=false ;;
  200)
    on_npm=true
    integrity=sha512-$(openssl dgst -sha512 -binary "$dir/$npm_package" | base64 -w0)
    [ "$(jq -r .dist.integrity "$work/npm")" = "$integrity" ] || die "npm has other bytes for $version" ;;
  *) die "npm: HTTP $code" ;;
esac

echo "== 4 Maven Central token and version"
published=$(timeout 120 "$here/central.sh" published "$version")
state=NONE
if [ -n "$deployment" ]; then state=$(timeout 120 "$here/central.sh" state "$deployment"); fi
if [ "$published" = true ] && [ "$state" != PUBLISHED ]; then die "Maven Central has $version from another build"; fi

echo "== 5 draft GitHub release"
if [ "$complete" = false ]; then
  if [ "$draft" = true ]; then gh api -X DELETE "$repo/releases/$(jq '.[0].id' "$work/releases")"; fi
  find "$dir" -type f ! -name SHA256SUMS -exec gh release create "$tag" --draft --verify-tag --title "$tag" --notes "$marker" {} +
  gh release upload "$tag" "$dir/SHA256SUMS"
fi

echo "== 6 held Maven deployment"
case $state in NONE|FAILED)
  deployment=$("$here/central.sh" upload "$work/central.zip")
  gh release edit "$tag" --notes "central-deployment: $deployment" ;;
esac
timeout 1200 "$here/central.sh" validate "$deployment"

echo "== 7 npm"
check_tag
if [ "$on_npm" = false ]; then npm publish "$dir/$npm_package" --access public; fi

echo "== 8 Maven Central"
timeout 3600 "$here/central.sh" publish "$deployment"

echo "== 9 public GitHub release"
check_tag
gh release edit "$tag" --draft=false --verify-tag --notes-file "$dir/VssClient.xcframework.zip.sha256"
