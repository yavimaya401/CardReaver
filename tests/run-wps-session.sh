#!/bin/sh
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(dirname "$here")
CXX=${CXX:-clang++}
out=$(mktemp -d "${TMPDIR:-/tmp}/cardreaver-wps-session.XXXXXX")
trap 'rm -rf "$out"' EXIT INT TERM
"$CXX" -std=c++11 -Wall -Wextra -Werror \
  -fsanitize=address,undefined -fno-omit-frame-pointer -g \
  -I"$root/lib/CardReaverCore/src" \
  "$root/lib/CardReaverCore/src/cr/types.cpp" \
  "$root/lib/CardReaverCore/src/cr/wsc_wire.cpp" \
  "$root/lib/CardReaverCore/src/cr/wps_session_wire.cpp" \
  "$root/lib/CardReaverCore/src/cr/wps_session.cpp" \
  "$here/wps_session_tests.cpp" -o "$out/wps_session_tests"
ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=print_stacktrace=1 \
  "$out/wps_session_tests"
