#!/bin/sh
# Copyright (c) 2026, The Veylorah Project
#
# Links the FCMP++ Rust library and the PQ verifier library into one program, in both
# link orders, and runs it: one call into each library, a valid frame, a tampered frame
# and the verifier's start-up check. Two Rust static libraries only link together because
# src/pq/pq_rust/CMakeLists.txt makes the verifier's symbols local; this is the check.
#
# usage: tests/pq/link-with-fcmp.sh PQ_BUILD_DIR
#   PQ_BUILD_DIR is a finished build of tests/pq (cmake -S tests/pq -B PQ_BUILD_DIR).
# The FCMP++ library is built with cargo into PQ_BUILD_DIR/fcmp.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
build=$(cd "$1" && pwd)
pq=$build/pq/pq_rust/libveylorah_pq.a
[ -f "$pq" ] || { echo "no $pq: build tests/pq first" >&2; exit 2; }

(cd "$root/src/fcmp_pp/fcmp_pp_rust" && CARGO_TARGET_DIR="$build/fcmp" cargo build --release --locked --quiet) >&2
fcmp=$build/fcmp/release/libfcmp_pp_rust.a

src=$(mktemp --suffix=.c)
bin=$(mktemp)
trap 'rm -f "$src" "$bin"' EXIT
cat > "$src" <<'C'
#include <stdio.h>
#include "fcmp++.h"
#include "veylorah_pq.h"
int main(int argc, char **argv)
{
  static unsigned char frame[VEY_PQ_FRAME_LEN_A8];
  struct SeleneScalar zero = selene_zero_scalar();
  FILE *f = argc > 1 ? fopen(argv[1], "rb") : NULL;
  (void)zero;
  if (!f || fread(frame, 1, sizeof frame, f) != sizeof frame)
    return 2;
  fclose(f);
  int valid = vey_pq_verify(VEY_PQ_PROFILE_A8, (const uint8_t *)"SYNTH001", frame, sizeof frame, NULL);
  frame[300] ^= 1;
  int tampered = vey_pq_verify(VEY_PQ_PROFILE_A8, (const uint8_t *)"SYNTH001", frame, sizeof frame, NULL);
  int selftest = vey_pq_selftest();
  printf("valid=%d tampered=%d selftest=%d\n", valid, tampered, selftest);
  return !(valid == VEY_PQ_OK && tampered == VEY_PQ_REJECT_PROOF && selftest == VEY_PQ_OK);
}
C

for order in "$fcmp $pq" "$pq $fcmp"; do
  # shellcheck disable=SC2086
  ${CC:-cc} -std=c11 -Wall -Wextra -Werror -O2 -I "$root/src/fcmp_pp/fcmp_pp_rust" -I "$root/src/pq/pq_rust" \
    "$src" $order -lpthread -ldl -lm -o "$bin"
  "$bin" "$root/tests/data/pq/two.a8"
done
echo "both link orders: ok"
