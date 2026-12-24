#!/bin/sh
# Build fcmp-vectors against a baseline revision (crypto-bigint 0.5.5) and against this tree, and
# check that both print exactly the same vectors.
#
# usage: tools/fcmp-vectors/compare-with-baseline.sh [BASELINE_REVISION]
#
# BASELINE_REVISION defaults to origin/main. The baseline is checked out as a separate git
# worktree (BASELINE_WORKTREE, default ../<repository>-baseline) and is not modified apart from
# the untracked copy of this tool placed in it.
#
# Steps:
#   1. copy this tool's source into the baseline worktree, with the [patch.crates-io] section and
#      Cargo.lock of the baseline's own src/fcmp_pp/fcmp_pp_rust, so the baseline is built exactly
#      as the wallet builds it;
#   2. run it there and compare its output with the committed baseline-0.5.5.txt;
#   3. run this tree's build with --check against the baseline's output.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
repo=$(git -C "$here" rev-parse --show-toplevel)
revision=${1:-origin/main}
worktree=${BASELINE_WORKTREE:-$(dirname "$repo")/$(basename "$repo")-baseline}

if [ ! -d "$worktree" ]; then
  git -C "$repo" worktree add --detach "$worktree" "$revision"
fi
echo "baseline: $(git -C "$worktree" rev-parse HEAD) in $worktree"

baseline_crate=$worktree/src/fcmp_pp/fcmp_pp_rust
if grep -q 'crypto-bigint' "$baseline_crate/Cargo.toml" &&
  ! grep -q 'c-repr' "$baseline_crate/Cargo.toml"; then
  echo "error: $worktree does not look like the crypto-bigint 0.5.5 baseline" >&2
  exit 2
fi

dest=$worktree/tools/fcmp-vectors
mkdir -p "$dest/src"
cp "$here/src/main.rs" "$dest/src/main.rs"
# The manifest, with this tree's [patch.crates-io] section replaced by the baseline's
{
  awk '/^\[patch\.crates-io\]/ { skip = 1 } skip && /^$/ { skip = 0; next } !skip' "$here/Cargo.toml"
  echo
  awk '/^\[patch\.crates-io\]/ { keep = 1 } keep && /^$/ { keep = 0 } keep' "$baseline_crate/Cargo.toml"
} > "$dest/Cargo.toml"
cp "$baseline_crate/Cargo.lock" "$dest/Cargo.lock"

out=$(mktemp)
trap 'rm -f "$out"' EXIT

echo "== building and running the baseline"
(cd "$dest" && cargo run --release --quiet) > "$out"
(cd "$dest" && cargo tree -i crypto-bigint --depth 0)

if cmp -s "$out" "$here/baseline-0.5.5.txt"; then
  echo "baseline output is identical to the committed baseline-0.5.5.txt"
else
  echo "error: baseline output differs from the committed baseline-0.5.5.txt" >&2
  diff "$here/baseline-0.5.5.txt" "$out" | head -20 >&2
  exit 1
fi

echo "== building and running this tree"
(cd "$here" && cargo tree -i crypto-bigint@0.7 --depth 0)
(cd "$here" && cargo run --release --quiet -- --check "$out")
echo "byte-identical: $(wc -l < "$out") vectors"
