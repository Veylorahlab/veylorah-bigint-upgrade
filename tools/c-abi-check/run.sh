#!/bin/sh
# Compile abi_check.c against a build of the FCMP++ C interface and print its output.
#
# usage: tools/c-abi-check/run.sh [REPOSITORY_ROOT]
#
# REPOSITORY_ROOT defaults to the tree this script is in. Its src/fcmp_pp/fcmp_pp_rust is built
# with `cargo build --release` and its fcmp++.h is the header compiled against. To compare two
# trees, run this once for each and diff the output:
#
#   tools/c-abi-check/run.sh ../veylorah-bigint-upgrade-baseline > /tmp/abi-baseline.txt
#   tools/c-abi-check/run.sh > /tmp/abi-port.txt
#   cmp /tmp/abi-baseline.txt /tmp/abi-port.txt
#
# Other targets are selected through the environment:
#
#   TARGET       rustc target triple to build the library for (default: the host)
#   CC           C compiler for that target (default: cc)
#   LIBS         system libraries the Rust standard library needs there
#                (default: -lpthread -ldl -lm)
#   RUNNER       command which runs a program of that target, when the host cannot
#   CARGO_ARGS   extra arguments for `cargo build`
#   KEEP         if set, the test program is also copied to this path
#
#   TARGET=aarch64-unknown-linux-gnu CC=aarch64-linux-gnu-gcc \
#     RUNNER='qemu-aarch64 -L /usr/aarch64-linux-gnu' tools/c-abi-check/run.sh
#   TARGET=x86_64-pc-windows-gnu CC=x86_64-w64-mingw32-gcc RUNNER=wine \
#     LIBS='-lws2_32 -luserenv -lntdll -lbcrypt' tools/c-abi-check/run.sh
#
# A Windows program prints CR LF line ends; pipe the output through `tr -d '\r'` before comparing
# it with expected-64-bit-little-endian.txt.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "${1:-$here/../..}" && pwd)
crate=$root/src/fcmp_pp/fcmp_pp_rust

if [ -n "${TARGET:-}" ]; then
  out=$crate/target/$TARGET/release
  set -- --target "$TARGET"
else
  out=$crate/target/release
  set --
fi
# shellcheck disable=SC2086
(cd "$crate" && cargo build --release --quiet "$@" ${CARGO_ARGS:-}) >&2

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
case ${TARGET:-} in
  *windows*) bin=$dir/abi_check.exe ;;
  *) bin=$dir/abi_check ;;
esac
# shellcheck disable=SC2086
${CC:-cc} -std=c11 -Wall -Wextra -Werror -O2 -I "$crate" "$here/abi_check.c" \
  "$out/libfcmp_pp_rust.a" ${LIBS:--lpthread -ldl -lm} -o "$bin"
if [ -n "${KEEP:-}" ]; then
  cp "$bin" "$KEEP"
fi
${RUNNER:-} "$bin"
