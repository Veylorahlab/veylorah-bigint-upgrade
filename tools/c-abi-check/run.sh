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
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "${1:-$here/../..}" && pwd)
crate=$root/src/fcmp_pp/fcmp_pp_rust

(cd "$crate" && cargo build --release --quiet) >&2

bin=$(mktemp)
trap 'rm -f "$bin"' EXIT
${CC:-cc} -std=c11 -Wall -Wextra -Werror -O2 -I "$crate" "$here/abi_check.c" \
  "$crate/target/release/libfcmp_pp_rust.a" -lpthread -ldl -lm -o "$bin"
"$bin"
