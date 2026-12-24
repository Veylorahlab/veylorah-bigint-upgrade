# Post-quantum payments (experimental, testnet only)

Status: phase 1. Verifier and consensus rules, with tests. Not wired into a node yet, no
wallet support, **not available on mainnet and not meant to be**.

This is an experiment for the test network. It has had no independent review. Nothing here
should be described as proven secure against quantum computers; the accurate wording is
"post-quantum (experimental, testnet only)".

## What it is

A second kind of payment, separate from FCMP++: a two-input, two-output private payment
inside its own pool of notes, proven with a hash-based proof (FRI over the Goldilocks field,
Keccak and Poseidon2; no elliptic curves in the proof). It comes from VEY Lab 06 R5, and the
verifier in `src/pq/pq_rust` is the lab's verifier with the proof library pinned to the same
release (Plonky3 0.9.0-rc.2, a release candidate).

One payment is one fixed-size frame:

| Profile | Frame | Notes |
|---|---:|---|
| A8 | 49,152 bytes | Default. 16 queries, 29 grinding bits. |
| A9 | 44,544 bytes | Experimental. 14 queries, 31 grinding bits, no margin over the minimum numerical target, one saved example. Regtest only unless built with `-DVEYLORAH_TESTNET_PQ_A9=1`. |

A frame holds the public header (network tag, note-tree root, two spent tags, two output
commitments, fee), two encrypted notes (ML-KEM-768 + X25519, wallet layer) and the proof,
zero-padded to the fixed length. `SPEC.md` of the lab has the byte layout.

## What phase 1 contains

| Path | What |
|---|---|
| `src/pq/pq_rust/` | Rust crate `veylorah_pq`: A8 and A9 verifiers, note-tree hash, C interface (`veylorah_pq.h`). Verifier only: the prover entry points are removed. |
| `src/pq/pq_config.h` | Activation and network rules, as compile-time constants. |
| `src/pq/pq_payment.{h,cpp}` | The transaction blob and every check that needs no chain state. |
| `src/pq/pq_pool.{h,cpp}` | The pool: note tree, anchors, spent tags, public balance; block connect and disconnect. |
| `tests/unit_tests/pq_payment.cpp`, `tests/pq/` | C++ tests and a stand-alone build for them. |
| `tests/data/pq/` | Public test frames. |
| `tools/pq-fixtures/generate.py` | Makes funded test payments with the lab prover. |

### Consensus rules implemented

A PQ payment transaction is `version byte 3 | profile byte | frame`. It is valid when, in
this order:

1. the network is the test network or regtest (checked first, see below);
2. the fork version is at least 19;
3. the version byte is 3, the profile is known and enabled on the network;
4. the blob is exactly 2 + 49,152 bytes (A8) or 2 + 44,544 bytes (A9);
5. the frame header is well formed: profile magic, the network's tag, proof-length prefix,
   all-zero padding, canonical field elements, two different tags, two different non-empty
   outputs;
6. neither spent tag has been used before (no double spend);
7. neither output commitment is already in the note tree;
8. the root is the note-tree root at the end of one of the last 100 blocks;
9. the tree has room for two more leaves;
10. the fee does not exceed the pool balance;
11. the proof verifies.

Accepting it marks both tags spent, appends both outputs to the note tree (depth 32) and
takes the fee out of the pool balance.

### Supply turnstile

The pool has a public balance. Value enters only through a deposit of a public amount: the
depositor supplies the note's opening digest, the chain computes the leaf from the opening
and the amount, so the note is worth exactly what was credited. Value leaves only as the
public fee of a payment. The balance can never go below zero and never overflow.

What this does and does not give: no more value can ever leave the pool than was publicly
put in, whatever happens inside it. It cannot detect inflation that stays inside the pool.

### Mainnet

PQ payments cannot be activated on mainnet, by three independent means:

- **No fork entry.** `pq::activation()` has entries for the test network and regtest only.
  There is no mainnet or stagenet height, placeholder or otherwise, and no run-time switch.
- **Hard network check.** `parse_payment`, `verify_payment_proof` and every state-changing
  function of `pool_state` return `NETWORK_FORBIDDEN` for any network other than the test
  network and regtest. The check is the first statement and does not look at the fork
  version, the height or the transaction.
- **Compile-time assertions** in `pq_config.h` stop the build if a mainnet or stagenet
  entry, network tag or enabled profile is ever added.

In addition a mainnet frame could not exist: the network tag is part of what the proof
covers and there is no mainnet tag; and the transaction version byte, 3, is refused by the
existing transaction parser on every network (`CURRENT_TRANSACTION_VERSION` is 2).

The tests `pq_payment.mainnet_has_no_activation` and
`pq_payment.mainnet_rejects_valid_payments` take frames that are fully valid on a test
network and show they are refused on mainnet, stagenet and an undefined network at fork
versions 0 to 255, through every entry point, leaving the pool untouched.

### Building and testing

    # Rust verifier
    cd src/pq/pq_rust && cargo test --release --locked
    # every single bit of one frame (about 393,000 verifications)
    cargo test --release --locked -- --ignored every_bit

    # C++ rules, stand-alone (needs cargo, a C++17 compiler, GoogleTest)
    cmake -S tests/pq -B build/pq -DCMAKE_BUILD_TYPE=Release
    cmake --build build/pq -j2
    ctest --test-dir build/pq --output-on-failure

The crate uses the 2024 edition and needs Rust 1.85 or later (the lab pinned 1.96.0; these
tests were run with 1.97.0). The proof library versions are fixed by `Cargo.lock`; always
build with `--locked`.

The test-network height is a build-time constant, default 2200:
`-DCMAKE_CXX_FLAGS=-DVEYLORAH_TESTNET_PQ_HEIGHT=<height>`. Every node of a test network must
use the same value.

## What phase 1 does not contain

**The node is not in this repository.** This repository holds the FCMP++ Rust code only, so
there is no fork table, transaction class, transaction pool or block validation here to
change. Phase 1 is therefore tested at the transaction-validation and block-connect level of
`pq::pool_state`, not by a running node, and no block containing a PQ payment has been mined.
The code is laid out at the paths it would have in the node tree.

Not done, in the order they are needed:

1. **Node wiring** (in the node repository, test network and regtest only):
   - `src/hardforks/hardforks.cpp`: append `pq::testnet_pq_hard_fork` to
     `testnet_hard_forks[]` only; give regtest `pq::regtest_pq_hard_fork`. The mainnet table
     stays as it is. `MAX_HF_VERSION` and the code that asserts on it
     (`tx_verification_utils.cpp`) need a decision for the test-network build.
   - Transaction parsing: accept version byte 3 only where `pq::is_active(nettype, version)`
     holds, and keep it out of `cryptonote::transaction` paths that assume inputs, outputs
     and ring signatures (weight, hashes, JSON, the wallet's scanner).
   - Transaction pool: `pool_state::check_payment` for admission; conflicts by spent tag.
   - Block validation: `begin_block` / `add_*` / `end_block` under the blockchain lock,
     `abort_block` on failure, `pop_block` on reorganisation; fee added to the block reward.
   - Persistence: the pool state is in memory. It needs LMDB tables written in the same
     transaction as the block, and rebuild on start.
   - `src/CMakeLists.txt`: `add_subdirectory(pq)`; cross-compilation targets for the Rust
     crate as `fcmp_pp_rust` has them. The node then holds two Rust static libraries, which
     do not link together as cargo produces them; `src/pq/pq_rust/CMakeLists.txt` makes the
     verifier's symbols local to solve that on Linux. macOS and Windows builds need their
     own answer (or one combined Rust library).
   - Start-up: call `pq::selftest()` on a network that permits PQ payments and refuse to
     start if it fails.
   - Limits and policy: minimum fee, PQ payments per block, relay rules.
2. **Deposits.** `pool_state::add_deposit` trusts its caller to have removed the same amount
   from the transparent side. A deposit transaction that burns a public amount of VEY has to
   be designed; until it exists nothing can enter the pool on a test network (regtest tests
   call `add_deposit` directly).
3. **Withdrawals.** The lab's statement has no public output. Value that enters the pool can
   move inside it and pay fees, but cannot come back out. Leaving the pool needs a change to
   the proof statement and new frames.
4. **Wallet** (phase 2 proper): keys and one-time address records, building and proving a
   payment in `veylorah-wallet-cli`, scanning (decrypt, recompute the commitment, only then
   credit), storing notes and their tree positions, fee choice. The lab measured about 8
   seconds and 2.5 GB to prove on a server; a home-desktop measurement is still missing.

## Generating test payments with the lab prover

Until the wallet can prove, test payments come from the lab's prover.
`tools/pq-fixtures/generate.py` drives it unchanged:

    # in an unpacked VEY-Lab-06-R5
    cargo build --release --locked
    python -m venv venv && venv/bin/pip install -r requirements.txt

    # regtest (network tag SYNTH001)
    venv/bin/python <repo>/tools/pq-fixtures/generate.py . out/ --name demo
    # test network (network tag VEYTEST1)
    venv/bin/python <repo>/tools/pq-fixtures/generate.py . out/ --name demo --network VEYTEST1

It writes `demo.a8` (a payment), `demo-respend.a8` (a second valid payment spending the same
notes, for double-spend tests) and `demo.json`, which lists the two deposits (opening and
amount) that fund the payment and the note-tree root after them. On a chain: include the two
deposits in a block, then the payment (prefixed with bytes `03 08`) in a later block within
100 blocks. `--duplicate-output` adds a third frame that recreates the first one's outputs.

The notes are synthetic and the generator throws the spending secrets of the outputs away,
so a generated payment cannot be spent onward. That needs the wallet.

## Checked in phase 1

- All five lab frames and the generated ones verify; the lab's own validation tests for the
  shared commitment and the 32 public values pass against this build.
- Every single bit of one A8 frame (393,216 one-bit changes of `two.a8`) is rejected.
- Bit flips over the header, notes, proof and padding of every frame are rejected, as are
  wrong lengths, the other profile's length, wrong version and profile bytes, and a frame
  carried to another network.
- Double spends (same transaction, and a different valid transaction with the same notes)
  are rejected in the same block and in later blocks; duplicate outputs likewise.
- The note tree matches the lab's independent Python model, and the root this code computes
  from two deposits is the root a real proof was made against.
- Disconnecting blocks restores tags, notes, anchors and balance exactly.
- The verifier library and the FCMP++ library link into one program in either order, and
  the verifier still turns an internal failure into a rejection there
  (`tests/pq/link-with-fcmp.sh`). The FCMP++ crate's own tests are unaffected: no existing
  file is changed.

## For the reviewer

Decisions and known weak points, most important first.

1. **The lab's own verdict on this design is FAIL for release.** Its gates for security
   (the calculator figures of 128 conjectured and 108 list-decoding bits for A8 assume a
   model that has not been shown to apply to the shared commitment in `joint.rs`), zero
   knowledge, the complete negative suite and portability are all open. That is acceptable
   for a test network with worthless coins and for nothing else.
2. **Differences from the lab verifier**, each small and each worth a look: the generator
   that parameterises the commitment scheme is seeded with a constant instead of the
   operating system (a verifier draws nothing from it; the configuration must never be used
   to prove); the proof library's `parallel` feature is off; the prover half of `joint.rs`
   is replaced by panics; the configuration is cached per thread.
3. **A panic inside the proof library is caught and treated as an invalid proof.** If such a
   panic could depend on the machine (memory, stack depth), nodes could disagree. Malformed
   proofs are otherwise bounded: 1 MiB decode budget, canonical re-encoding required. The
   crate must be built with unwinding for this to work; `pq::selftest()` checks the built
   library. The way the library is packaged for linking next to the FCMP++ library
   (`ld -r`, then every symbol but the C interface made local) deserves a second pair of
   eyes too.
4. **Network tags.** Regtest uses the lab's `SYNTH001` so the saved lab frames work as test
   vectors; the test network uses `VEYTEST1`. Confirm, or choose a tag per test-network
   instance so frames cannot be replayed between two of them.
5. **`pool_state::regtest_seed_anchor`** declares an arbitrary root valid, on regtest only
   and only before the first block. It exists so the lab frames, proven against synthetic
   trees, can be used in tests. Decide whether it stays once deposits are wired.
6. **Constants to confirm:** test-network height 2200 (placeholder), fork version 19, anchor
   window 100 blocks, undo depth 1000 blocks, A9 off on the test network by default.
7. **The encrypted notes are not checked by consensus.** A sender can attach a note the
   receiver cannot open. A receiver must decrypt and recompute the commitment before
   crediting anything.
8. **No expiry and no chain binding beyond the network tag and the root.** A payment stays
   valid for as long as its root is in the window.
9. **Tree capacity** is 2^32 - 1 leaves; there is no roll-over.
