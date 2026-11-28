#!/bin/sh
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(dirname "$here")
CXX=${CXX:-clang++}
out=$(mktemp -d "${TMPDIR:-/tmp}/cardreaver-audit.XXXXXX")
trap 'rm -rf "$out"' EXIT INT TERM
"$CXX" -std=gnu++11 -Wall -Wextra -I"$root/lib/CardReaverCore/src" \
  "$root/lib/CardReaverCore/src/cr/types.cpp" \
  "$root/lib/CardReaverCore/src/cr/audit.cpp" \
  "$here/audit_tests.cpp" -o "$out/audit_tests"
"$out/audit_tests"
