#!/bin/sh
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(dirname "$here")
CXX=${CXX:-clang++}
out=$(mktemp -d "${TMPDIR:-/tmp}/cardreaver-intel.XXXXXX")
trap 'rm -rf "$out"' EXIT INT TERM
"$CXX" -std=gnu++11 -Wall -Wextra -I"$root/lib/CardReaverCore/src" \
  "$root/lib/CardReaverCore/src/cr/intel.cpp" "$here/intel_tests.cpp" -o "$out/intel_tests"
cd "$root"
"$out/intel_tests"
