#!/bin/bash
# Call the Maven Central portal. Usage: central.sh published <version> | upload <zip> | state|validate|publish <id>
# Needs MAVENCENTRAL_USERNAME and MAVENCENTRAL_PASSWORD. Run it under timeout: it waits and retries.
set -euo pipefail
: "${MAVENCENTRAL_USERNAME:?}" "${MAVENCENTRAL_PASSWORD:?}"
api=https://central.sonatype.com/api/v1/publisher
auth="Authorization: Bearer $(printf '%s:%s' "$MAVENCENTRAL_USERNAME" "$MAVENCENTRAL_PASSWORD" | base64 -w0)"
body=$(mktemp)
trap 'rm -f "$body"' EXIT
die() { echo "central: $*" >&2; cat "$body" >&2; exit 1; }

# Set code. Only for calls that change nothing, because it retries. The caller limits the total time.
request() {
  while :; do
    code=$(curl -sS -m 30 -o "$body" -w '%{http_code}' -H "$auth" "$@") || code=000
    case $code in 000|408|429|5??) sleep 15 ;; *) return ;; esac
  done
}

get_state() { # <id>
  request -X POST "$api/status?id=$1"
  case $code in
    200) state=$(jq -er .deploymentState "$body") || die "no state" ;;
    404) state=NONE ;;
    *) die "status: HTTP $code" ;;
  esac
  if [ "$state" = FAILED ]; then jq .errors "$body" >&2; fi
}

wait_for() { # <id> <state>...
  while :; do
    get_state "$1"
    echo "central: $state" >&2
    case " ${*:2} " in *" $state "*) return ;; esac
    case $state in FAILED|NONE) die "deployment $1 is $state" ;; esac
    sleep 15
  done
}

case $1 in
  published)
    request "$api/published?namespace=com.utexo&name=vss-client-lib-android&version=$2"
    [ "$code" = 200 ] || die "published: HTTP $code"
    jq -r 'if (.published | type) == "boolean" then .published else error("no answer") end' "$body" ;;
  upload)
    code=$(curl -sS -m 900 -o "$body" -w '%{http_code}' -H "$auth" -F "bundle=@$2" "$api/upload?publishingType=USER_MANAGED") || die "upload: no answer"
    [ "$code" = 201 ] || die "upload: HTTP $code"
    grep -xE '[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}' "$body" || die "upload: no id" ;;
  state)
    get_state "$2"
    echo "$state" ;;
  validate)
    wait_for "$2" VALIDATED PUBLISHING PUBLISHED ;;
  publish)
    get_state "$2"
    if [ "$state" = VALIDATED ]; then
      code=$(curl -sS -m 60 -o "$body" -w '%{http_code}' -X POST -H "$auth" "$api/deployment/$2") || die "publish: no answer"
      [ "$code" = 204 ] || die "publish: HTTP $code"
    fi
    wait_for "$2" PUBLISHED ;;
  *) echo "central: unknown command $1" >&2; exit 2 ;;
esac
