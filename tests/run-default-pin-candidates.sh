#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
src="$root/lib/CardReaverCore/src"
build="$(mktemp -d)"
trap 'rm -rf "$build"' EXIT

"${CXX:-c++}" -std=c++11 -Wall -Wextra -Werror -fsanitize=address,undefined \
  -fno-omit-frame-pointer -I"$src" \
  "$root/tests/default_pin_candidates_tests.cpp" \
  "$src/cr/default_pin_candidates.cpp" "$src/cr/types.cpp" \
  -o "$build/default_pin_candidates_tests"
ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=print_stacktrace=1 \
  "$build/default_pin_candidates_tests"
echo "default PIN candidate tests passed"
