#!/bin/sh
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(dirname "$here")
CXX=${CXX:-clang++}
out=$(mktemp -d "${TMPDIR:-/tmp}/cardreaver-workflow.XXXXXX")
trap 'rm -rf "$out"' EXIT INT TERM
"$CXX" -std=gnu++11 -Wall -Wextra -I"$root/lib/CardReaverCore/src" \
  "$root/lib/CardReaverCore/src/cr/types.cpp" \
  "$root/lib/CardReaverCore/src/cr/wps.cpp" \
  "$root/lib/CardReaverCore/src/cr/util.cpp" \
  "$root/lib/CardReaverCore/src/cr/catalog.cpp" \
  "$root/lib/CardReaverCore/src/cr/report.cpp" \
  "$root/lib/CardReaverCore/src/cr/storage.cpp" \
  "$root/lib/CardReaverCore/src/cr/workflow.cpp" \
  "$here/workflow_tests.cpp" -o "$out/workflow_tests"
"$out/workflow_tests"
