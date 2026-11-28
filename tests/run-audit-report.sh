#!/bin/sh
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(dirname "$here")
CXX=${CXX:-clang++}
out=$(mktemp -d "${TMPDIR:-/tmp}/cardreaver-audit-report.XXXXXX")
trap 'rm -rf "$out"' EXIT INT TERM
"$CXX" -std=gnu++11 -Wall -Wextra -I"$root/lib/CardReaverCore/src" \
  "$root/lib/CardReaverCore/src/cr/types.cpp" \
  "$root/lib/CardReaverCore/src/cr/audit.cpp" \
  "$root/lib/CardReaverCore/src/cr/audit_report.cpp" \
  "$here/audit_report_tests.cpp" -o "$out/audit_report_tests"
"$out/audit_report_tests"
