#!/bin/sh
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(dirname "$here")
CXX=${CXX:-clang++}
out=$(mktemp -d "${TMPDIR:-/tmp}/cardreaver-sim.XXXXXX")
trap 'rm -rf "$out"' EXIT INT TERM
"$CXX" -std=gnu++11 -Wall -Wextra -fsanitize=address,undefined \
  -fno-omit-frame-pointer -g -DCARDREAPER_BOARD='"M5CardputerADV"' \
  -DCARDREAPER_VERSION='"0.1.0"' -I"$here/simulator/include" \
  -I"$root/src" -I"$root/lib/CardReaverCore/src" \
  "$root/src/main.cpp" "$root/src/synthetic.cpp" \
  "$here/simulator/adapters.cpp" "$here/simulator/simulator_tests.cpp" \
  "$root/lib/CardReaverCore/src/cr/types.cpp" \
  "$root/lib/CardReaverCore/src/cr/wps.cpp" \
  "$root/lib/CardReaverCore/src/cr/wsc_wire.cpp" \
  "$root/lib/CardReaverCore/src/cr/util.cpp" \
  "$root/lib/CardReaverCore/src/cr/catalog.cpp" \
  "$root/lib/CardReaverCore/src/cr/beacon.cpp" \
  "$root/lib/CardReaverCore/src/cr/audit.cpp" \
  "$root/lib/CardReaverCore/src/cr/intel.cpp" \
  "$root/lib/CardReaverCore/src/cr/report.cpp" \
  "$root/lib/CardReaverCore/src/cr/audit_report.cpp" \
  "$root/lib/CardReaverCore/src/cr/settings.cpp" \
  "$root/lib/CardReaverCore/src/cr/storage.cpp" \
  "$root/lib/CardReaverCore/src/cr/workflow.cpp" \
  -o "$out/simulator_tests"
ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=print_stacktrace=1 "$out/simulator_tests"
ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=print_stacktrace=1 "$out/simulator_tests" board-guard
