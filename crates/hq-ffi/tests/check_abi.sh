#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
target="${CARGO_TARGET_DIR:-target}/release"
libs=(-lpthread -ldl -lm)
if [[ $(uname -s) == Darwin ]]; then
  libs+=(-framework CoreFoundation -framework Security)
fi
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -Iinclude crates/hq-ffi/tests/abi.c \
  "$target/libhq_sphere.a" "${libs[@]}" -o "$target/hq-abi-test"
"$target/hq-abi-test"
