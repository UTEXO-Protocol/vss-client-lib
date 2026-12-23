#!/bin/sh
# Check that built libraries load on the platforms we name. Usage: check-elf.sh android|linux <file>...
# android: each load segment of a 64-bit library, or of each one in an .aar, is aligned to 16 KB or more.
# linux: the library needs glibc 2.35 or older.
set -eu
usage() { echo "usage: check-elf.sh android|linux <file>..." >&2; exit 2; }
mode=${1:-}
case $mode in android|linux) shift ;; *) usage ;; esac
[ $# -gt 0 ] || usage
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
failed=0
bad() { echo "BAD $*"; failed=1; }

android() {
  arg=$1 count=0
  case $1 in *.aar) dir=$tmp/$(basename "$1"); unzip -q "$1" -d "$dir"; set -- "$dir"/jni/*/*.so ;; esac
  for f; do
    class=$(readelf -hW "$f" | awk '$1 == "Class:" { print $2 }')
    if [ "$class" = ELF32 ]; then echo "ok  $f: 32-bit, skipped"; continue; fi
    [ "$class" = ELF64 ] || { bad "$f: not an ELF library"; continue; }
    count=$((count + 1))
    low=$(readelf -lW "$f" | awk '$1 == "LOAD" { print $NF }' | LC_ALL=C sort -g | head -n 1)
    if [ $((${low:-0})) -ge 16384 ]; then echo "ok  $f: segments aligned to $low"; else bad "$f: segments aligned to ${low:-nothing}"; fi
  done
  [ $count -gt 0 ] || bad "$arg: no 64-bit library"
}

linux() {
  names=$(readelf -VW "$1" | grep -oE 'GLIBC_[A-Za-z0-9_.]+' | sort -uV) || true
  other=$(echo "$names" | grep -vxE 'GLIBC_[0-9.]+') || true
  top=$(echo "$names" | tail -n 1)
  if [ -z "$names" ]; then bad "$1: names no glibc version"
  elif [ -n "$other" ]; then bad "$1: needs" $other
  elif [ "$(printf '%s\nGLIBC_2.35\n' "$top" | sort -V | tail -n 1)" = GLIBC_2.35 ]; then echo "ok  $1: needs $top"
  else bad "$1: needs $top"; fi
}

for file; do $mode "$file"; done
exit $failed
