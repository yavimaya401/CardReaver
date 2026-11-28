#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
src="$root/lib/CardReaverCore/src"
build="$(mktemp -d)"
trap 'rm -rf "$build"' EXIT

if [[ -n "${OPENSSL_PREFIX:-}" ]]; then
  openssl_prefix="$OPENSSL_PREFIX"
elif pkg-config --exists openssl 2>/dev/null; then
  openssl_prefix=""
elif [[ -d /opt/homebrew/opt/openssl@3 ]]; then
  openssl_prefix="/opt/homebrew/opt/openssl@3"
else
  echo "OpenSSL 3 development files are required (install openssl@3 or set OPENSSL_PREFIX)." >&2
  exit 1
fi

if [[ -n "$openssl_prefix" ]]; then
  inc=(-I"$openssl_prefix/include")
  libs=(-L"$openssl_prefix/lib" -lcrypto)
else
  read -r -a inc <<<"$(pkg-config --cflags openssl)"
  read -r -a libs <<<"$(pkg-config --libs openssl)"
fi

"${CXX:-c++}" -std=c++11 -Wall -Wextra -Werror -fsanitize=address,undefined \
  -fno-omit-frame-pointer -I"$src" "${inc[@]}" \
  "$root/tests/wps_native_registrar_tests.cpp" \
  "$src/cr/wps_message_codec.cpp" "$src/cr/wps_protocol_crypto.cpp" \
  "$src/cr/wps_transcript.cpp" "$src/cr/wps_session.cpp" \
  "$src/cr/wps_session_wire.cpp" "$src/cr/wsc_wire.cpp" "$src/cr/wps_commitment.cpp" \
  "$src/cr/wps_native_registrar.cpp" "$src/cr/wps_classic_pin_recovery.cpp" \
  "$src/cr/types.cpp" \
  "${libs[@]}" -o "$build/wps_native_registrar_tests"
ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=print_stacktrace=1 \
  "$build/wps_native_registrar_tests"
echo "WPS native registrar tests passed"
