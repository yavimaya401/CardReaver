#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
src="$root/lib/CardReaverCore/src"
build="$(mktemp -d)"
trap 'rm -rf "$build"' EXIT

"${CXX:-c++}" -std=c++11 -Wall -Wextra -Werror -fsanitize=address,undefined \
  -fno-omit-frame-pointer -I"$src" \
  "$root/tests/vendor_id_tests.cpp" \
  "$src/cr/vendor_id.cpp" "$src/cr/types.cpp" \
  -o "$build/vendor_id_tests"
ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=print_stacktrace=1 \
  "$build/vendor_id_tests"
echo "vendor ID tests passed"
