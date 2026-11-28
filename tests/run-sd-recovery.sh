#!/bin/sh
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(dirname "$here")
CXX=${CXX:-clang++}
out=$(mktemp -d "${TMPDIR:-/tmp}/cardreaver-sd-recovery.XXXXXX")
trap 'rm -rf "$out"' EXIT INT TERM
"$CXX" -std=gnu++11 -Wall -Wextra -I"$here/sd_recovery" \
  -I"$root/src" -I"$root/lib/CardReaverCore/src" \
  "$here/sd_recovery/fake_fs.cpp" "$root/src/sd_store.cpp" \
  "$here/sd_recovery/sd_recovery_tests.cpp" -o "$out/sd_recovery_tests"
"$out/sd_recovery_tests"
