#!/bin/sh
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(dirname "$here")
CXX=${CXX:-clang++}
out=$(mktemp -d "${TMPDIR:-/tmp}/cardreaver-wsc-wire.XXXXXX")
trap 'rm -rf "$out"' EXIT INT TERM
"$CXX" -std=c++11 -Wall -Wextra -Werror \
  -fsanitize=address,undefined -fno-omit-frame-pointer -g \
  -I"$root/lib/CardReaverCore/src" \
  "$root/lib/CardReaverCore/src/cr/wsc_wire.cpp" "$here/wsc_wire_tests.cpp" \
  -o "$out/wsc_wire_tests"
ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=print_stacktrace=1 \
  "$out/wsc_wire_tests"
