#!/bin/sh
# Build and run the CardReaverCore host tests with the system compiler.
# The firmware toolchain (espressif32 6.13.0 / arduino-esp32 2.x) uses
# gnu++11, so default to that standard. No hardware, network, or project
# build directory is touched.
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(dirname "$here")

CXX=${CXX:-clang++}
CXX_STD=${CXX_STD:-gnu++11}
sanitize=${CR_SANITIZE:-1}

core_srcs="
$root/lib/CardReaverCore/src/cr/types.cpp
$root/lib/CardReaverCore/src/cr/util.cpp
$root/lib/CardReaverCore/src/cr/wps.cpp
$root/lib/CardReaverCore/src/cr/beacon.cpp
$root/lib/CardReaverCore/src/cr/catalog.cpp
$root/lib/CardReaverCore/src/cr/storage.cpp
$root/lib/CardReaverCore/src/cr/report.cpp
"

out=$(mktemp -d "${TMPDIR:-/tmp}/cardreaver-host-tests.XXXXXX")
trap 'rm -rf "$out"' EXIT INT TERM

flags="-std=$CXX_STD -Wall -Wextra -Wno-unused-parameter -I$root/lib/CardReaverCore/src"
if [ "$sanitize" = "1" ]; then
    flags="$flags -fsanitize=address,undefined -fno-omit-frame-pointer -g"
fi

echo "compiler: $CXX ($CXX_STD), sanitizers: $sanitize"
# shellcheck disable=SC2086
"$CXX" $flags $core_srcs "$here/host_tests.cpp" -o "$out/host_tests"

set +e
ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=print_stacktrace=1 "$out/host_tests"
status=$?
set -e

echo "host tests exit: $status"
exit "$status"
