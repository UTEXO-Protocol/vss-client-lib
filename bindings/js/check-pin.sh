#!/bin/sh
# Refuse any napi crate other than the pin, any extra napi feature and any thread-safe function.
# Run from the repository root.
set -eu
fail() { echo "check-pin: $*" >&2; exit 1; }
test -f Cargo.lock || fail "Cargo.lock is missing"
found=$(awk '/^name = "napi(-derive|-sys)?"$/{n=$3; getline; print n, $3}' Cargo.lock | tr -d '"' | sort)
want=$(printf 'napi 3.9.0\nnapi-derive 3.5.6\nnapi-sys 3.2.1')
[ "$found" = "$want" ] || fail "Cargo.lock has: $found"
for line in \
  'napi = { version = "=3.9.0", default-features = false, features = ["napi3"] }' \
  'napi-derive = "=3.5.6"' \
  'napi-sys = { version = "=3.2.1", default-features = false }'; do
  grep -qxF "$line" bindings/js/Cargo.toml || fail "bindings/js/Cargo.toml lacks: $line"
done
if grep -rnE 'ThreadsafeFunction|threadsafe_function|napi_create_threadsafe_function' bindings/js/src; then
  fail "a thread-safe function is used"
fi
