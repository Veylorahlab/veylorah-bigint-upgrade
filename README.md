# veylorah-bigint-upgrade

Work area for moving Veylorah's FCMP++ Rust code from crypto-bigint 0.5.5 to a release that
includes the RUSTSEC-2026-0387 fixes (0.7.6 or later; 0.7.11 is current). Kept separate from
`Veylorahlab/veylorah` so it cannot affect the wallet release.

The wallet release is covered separately in `Veylorahlab/veylorah` by an in-tree copy of 0.5.5
with constant-time checks (`external/crypto-bigint-veylorah/`). This repository is the longer
route.

## Baseline

`external/monero-oxide-veylorah/` and `src/fcmp_pp/fcmp_pp_rust/` are copied unchanged from
`Veylorahlab/veylorah` at commit 806e8a8 (2 Dec 2026), keeping the same layout so the path
dependencies resolve.

## What has to move

crypto-bigint 0.7 changed its API (`Residue` / `DynResidue` became `ConstMontyForm` /
`MontyForm`, `CtChoice` became `ctutils::Choice`, new `Limb`/`Word` helpers), so every crate that
uses it directly must be ported.

| Crate | Where | Uses crypto-bigint for | Notes |
|---|---|---|---|
| dalek-ff-group 0.5.0 | crates.io | `FieldElement` = `Residue<2^255-19>` | No release on 0.7 exists. Needs a Veylorah fork. `ciphersuite` and `modular-frost` (multisig) depend on it, so its public types must stay compatible. |
| helioselene | `external/.../crypto/helioselene` | `U256` limbs, `mul_wide`, `square_wide`, `mac`, `sbb`, `const_rem` | Own reduction code. Also converts `bool` carries from `overflowing_add`, the pattern fixed upstream in 0.7.6. Review that while porting. |
| ec-divisors | `external/.../crypto/divisors` | `U256`, `DynResidue` constants in `to_xy` | Constants only; small port. |
| monero-ed25519, monero-primitives | `external/.../monero-oxide/` | check usage | Check whether any secret data passes through. |
| elliptic-curve 0.13.8 | crates.io (indirect) | its own 0.5 use | Can stay on 0.5 if it is not on a secret path. Confirm with `cargo tree -i crypto-bigint`. |

## Steps

1. Fork dalek-ff-group 0.5.0 into `external/`, port `field.rs` to `ConstMontyForm`, keep the
   public API, and point `[patch.crates-io]` at it.
2. Port helioselene, ec-divisors and the other in-tree users. Remove the `c-repr`
   `[patch.crates-io]`, and check whether the FCMP++ C interface still needs `#[repr(C)]` types.
3. `cargo test --release` in both workspaces. FCMP++ proof vectors and multisig tests must pass
   unchanged, and proofs must stay byte-identical to the 0.5.5 build for the same inputs.
4. Port the constant-time drivers from `Veylorahlab/veylorah`
   (`external/crypto-bigint-veylorah/checkct/`) and run them.
5. Independent review (Ashar), then a testnet build before anything is proposed for the wallet.

## Status

Steps 1 to 4 are done on the branch `bigint-0.7-port`. Step 5 has not started. Nothing here has
been reviewed by a second person yet, and nothing should go near the wallet before it has.

Step 4 produced three things the review has to decide on (details in "Step 4" and
"C interface" below):

- **`red256` is not constant time as compiled.** BINSEC reports a branch on the top bit of its
  input on x86_64 and on aarch64. Nothing calls `red256`, so the code is not in the library the
  wallet links, but it sits in the verified module ready to be used.
- **The port does not build for 32-bit ARM (ARMv7).** crypto-bigint 0.7 uses 64-bit limbs there,
  which changes the alignment of the types C holds by value from 4 to 8. The static assertions
  stop the build. The 0.5.5 baseline builds and runs on that target.
- **`ConstMontyForm::invert` on x86_64 is "secure" only with a hand-written model** of one SSE
  instruction BINSEC cannot decode; without the model the result is "unknown".

Every other driver, 67 of 69 on each of x86_64 and aarch64, is reported secure.

crypto-bigint is now 0.7.12, the latest 0.7 release. Outputs are unchanged: the comparison tool
described below reports every value identical to the 0.5.5 build.

### What changed

| Where | Change |
|---|---|
| `external/dalek-ff-group-veylorah` (0.5.0), `external/dalek-ff-group-0.4-veylorah` (0.4.6) | New. Forks of the crates.io releases, changed only in `Cargo.toml` and `src/field.rs` (`Residue` -> `ConstMontyForm`). Two forks because two releases are in the graph: ciphersuite 0.4.2 depends on 0.4.6, everything else on 0.5.0. Public API unchanged. Each has a `VEYLORAH-FORK.md`. |
| `external/monero-oxide-veylorah/crypto/helioselene` | Renamed crypto-bigint functions; carries and borrows no longer pass through `bool` (see below). |
| `external/monero-oxide-veylorah/crypto/divisors` | `DynResidue` -> `FixedMontyForm` for the compile-time constants in `to_xy`. |
| `external/monero-oxide-veylorah/monero-oxide/ed25519` | `Residue` -> `ConstMontyForm` in Elligator 2 (hash to point). This crate uses crypto-bigint at run time, which the table above did not know. |
| `external/monero-oxide-veylorah/monero-oxide/primitives` | Its crypto-bigint dependency is removed. It was never used in code; it only pinned a minimum version. |
| Both `Cargo.toml` roots | `[patch.crates-io]` points dalek-ff-group at the forks. The `c-repr` crypto-bigint patch is gone. crypto-bigint, ctutils and cmov are built with `overflow-checks = false` (see below). |
| `src/fcmp_pp/fcmp_pp_rust/src/lib.rs` | Static assertions for the layout of all four types C holds by value; one lint silenced (see "C interface"). |
| `tools/fcmp-vectors`, `tools/c-abi-check` | New. The byte-for-byte comparison against the 0.5.5 build. `c-abi-check/run.sh` can build for and run on another target (`TARGET`, `CC`, `RUNNER`, `LIBS`, `CARGO_ARGS`). |
| `external/checkct-0.7` | New. The constant-time drivers (cargo-checkct / BINSEC) for crypto-bigint 0.7.12, ctutils, cmov, both dalek-ff-group forks and helioselene, with the model of `movmskps` and its test from `Veylorahlab/veylorah`. |
| `external/monero-oxide-veylorah/crypto/helioselene` | A `checkct` feature, off by default, which lets the drivers call the private carry, borrow and reduction functions. Without it the crate compiles exactly as before. |

`external/monero-oxide-veylorah/VEYLORAH-FORK.md` lists every change to that tree.

### helioselene's carries

helioselene took the carry of `Word::overflowing_add` / `overflowing_sub` as a `bool` and
converted it back with `Word::from`, in `add_with_bounded_overflow`, `sub_with_bounded_overflow`
and five single additions in `red256`, `red512` and `invert`. All of them now go through two
helpers in `field/verified/mod.rs`, `overflowing_add` and `overflowing_sub`, which call
crypto-bigint 0.7.12's `Limb::carrying_add`. That primitive takes the carry as a word from the
high half of a double-width sum and has its own hardened path for Thumb-1. Subtraction uses the
same primitive on the two's complement (`a + !b + 1`, borrow = 1 - carry).

- The values are identical for every input. Two new tests check the helpers against the
  primitive integer operations.
- A first version computed the carry with bitwise formulas. It was correct but cost about 20% on
  a field multiplication and doubled an inversion, so it was replaced (both are in the history).
- This is inside the code Veridise verified. Their proofs covered the old text, so the
  equivalence has to be part of the review.
- "No `bool` in the source" is not the same as "no branch in the binary". The constant-time
  drivers of step 4 have now been run on this code: both helpers, `add_with_bounded_overflow`,
  `sub_with_bounded_overflow`, `red512` and `invert` are reported secure on x86_64 and aarch64.
  `red256` is not, for a reason unrelated to the carries (see "Step 4").

### Build settings crypto-bigint 0.7 needs

crypto-bigint 0.7.12's README says its constant-time behaviour assumes an optimized build with
`debug-assertions = false` and `overflow-checks = false`, and that either option can introduce
branches on secret values. Both Veylorah manifests set `overflow-checks = true` for release
builds. Upgrading alone would therefore not have delivered what the upgrade is for.

Both manifests (and the comparison tool) now turn overflow checks off for crypto-bigint, ctutils
and cmov only. Every other crate keeps them. Results are unchanged. Two things follow for the
wallet:

- The override must be carried into `Veylorahlab/veylorah` together with the code.
- A CMake debug build (`cargo build` without `--release`) has debug assertions on and is not
  constant time. It must not be used for anything holding real keys.

### C interface

The C interface still needs types with a fixed layout: `SeleneScalar`, `HeliosScalar`,
`HeliosPoint` and `SelenePoint` are passed and returned by value, and C++ keeps them as opaque
memory. The ABI is unchanged. No function signature and no line of `fcmp++.h` other than a
comment changed.

What is different is who guarantees the layout. The `c-repr` patch put `#[repr(C)]` on
crypto-bigint's `Uint` and `Residue`. crypto-bigint 0.7.12 is used as published, where `Uint` and
`ConstMontyForm` have Rust's default representation, so:

- `lib.rs` asserts at compile time that both scalars are 32 bytes and both points 96 bytes, all
  aligned to `usize`. A 32-byte type whose only non-zero-sized field is four limbs can only hold
  them at offset 0, so the memory layout is pinned. If a future crypto-bigint changes it, the
  build fails.
- rustc's `improper_ctypes_definitions` lint fires for the 12 functions using these types and is
  silenced crate-wide in `lib.rs`. What the lint is about, and what the assertions do not cover,
  is how a by-value argument is passed. In practice rustc derives that from the layout, which is
  the same as before, and `tools/c-abi-check` confirms it on x86_64: a C program calling the
  library by value gets identical output from the 0.5.5 library and from this one.
- The encoding inside the limbs is also unchanged (Montgomery form with R = 2^256 for the Ed25519
  field, plain limbs for the Helios/Selene field). `fcmp-vectors` compares the raw memory of
  scalars and points.

`tools/c-abi-check` has since been run on three more targets. For each one the 0.5.5 baseline
(`main`, 03e6128) and this branch were cross-compiled, linked into the C program with the
target's C compiler, and the program was executed under an emulator:

| Target | C compiler | Run with | Baseline 0.5.5 | This branch |
|---|---|---|---|---|
| x86_64-unknown-linux-gnu | gcc 13 | natively | 31 lines | identical |
| aarch64-unknown-linux-gnu | aarch64-linux-gnu-gcc 13 | qemu-aarch64 8.2 | identical to x86_64 | identical to the baseline |
| x86_64-pc-windows-gnu | x86_64-w64-mingw32-gcc 13 | wine 9.0 | identical to x86_64 after removing CR | identical to the baseline |
| armv7-unknown-linux-gnueabihf | arm-linux-gnueabihf-gcc 13 | qemu-arm 8.2 | identical to x86_64 | **does not compile** |

The list of exported C symbols of `libfcmp_pp_rust.a` is also the same in both builds for
aarch64 and Windows.

**ARMv7.** crypto-bigint 0.7 chooses its limb size with the `cpubits` crate, which uses 64-bit
limbs on ARMv7 although pointers are 32 bits wide. `Uint` is then aligned to 8 bytes, while
`fcmp++.h` declares the scalars as `uintptr_t[8]`, aligned to 4. Size and byte content are the
same, but AAPCS passes an 8-aligned value differently from a 4-aligned one, so C and Rust would
disagree on by-value arguments. The alignment assertions in `lib.rs` catch this, and the build
fails with "expected an array with a size of 4, found one with a size of 8" for all four types.
Building with `RUSTFLAGS='--cfg cpubits="32"'`, the override `cpubits` documents, restores
32-bit limbs: the branch then builds and its output is identical to the baseline's. Whether to
ship that flag for 32-bit ARM, to change `fcmp++.h` for it, or to drop the target is open. The
vectors of `tools/fcmp-vectors` have not been run on any 32-bit target. wasm32 is promoted to
64-bit limbs in the same way.

Limits of these runs:

- The Rust standard library for the cross targets was built from source (`-Zbuild-std` with
  Rust 1.97.0 and `RUSTC_BOOTSTRAP=1`), because the prebuilt one could not be downloaded on the
  build machine. Both trees were built the same way. A release build links the prebuilt
  standard library.
- Emulators, not hardware. Windows means the GNU toolchain; MSVC, macOS, i686 and riscv64 were
  not run.

If relying on this is not acceptable, the alternative is a one-line `#[repr(C)]` fork of
crypto-bigint 0.7.12, which brings back the patch this step was meant to remove.

### Tests

Toolchain: Rust 1.97.0. `external/monero-oxide-veylorah/rust-toolchain.toml` pins 1.97.1, which
could not be downloaded on the build machine, so that workspace was run with
`RUSTUP_TOOLCHAIN=stable`. The file is unchanged. Rerun on 1.97.1.

| What | Command | Result |
|---|---|---|
| C interface crate, including the 14 multisig tests | `cargo test --release` in `src/fcmp_pp/fcmp_pp_rust` | 14 passed, 0 failed |
| monero-oxide-veylorah workspace | `cargo test --release --no-fail-fast -- --skip prove_benchmark` | 86 passed, 33 failed, 1 skipped (see below) |
| FCMP++ crate with its multisig tests, which the workspace run leaves out | `cargo test --release -p monero-fcmp-plus-plus --features multisig` | 4 passed, 0 failed |
| dalek-ff-group forks | `cargo test --release` in each | 7 passed (0.5.0), 5 passed (0.4.6) |
| Byte-identical to 0.5.5 | `cargo test --release` in `tools/fcmp-vectors` | 2 passed, 0 failed: all 4641 values identical |
| C ABI | `tools/c-abi-check/run.sh \| cmp - tools/c-abi-check/expected-64-bit-little-endian.txt` | identical (31 lines) on x86_64, aarch64 and x86_64 Windows; does not compile for ARMv7 (see "C interface") |
| Constant time | `cargo checkct run -d external/checkct-0.7` | 67 of 69 secure on each of x86_64 and aarch64; `red256` insecure on both; one unknown on x86_64 (see "Step 4") |

The 33 failures are every test of the 7 targets which talk to a daemon
(`monero-simple-request-rpc --test tests`, and `monero-wallet --test add_data`, `decoys`,
`eventuality`, `scan`, `send`, `wallet2_compatibility`). Each fails on its first call with
`ConnectionRefused` for `127.0.0.1:18081`: they need a regtest daemon, and none was running.
They exercise no code this branch changes differently from the rest, but they have not been run,
on this branch or on the baseline. Every test in every other target passed, including the
FCMP++ ones (`full-chain-membership-proofs` 5, `generalized-bulletproofs` 2 + 3,
`monero-fcmp-plus-plus` 2, its generators 3, helioselene 13, ec-divisors 7).

The one skipped test is `full-chain-membership-proofs`' `prove_benchmark`, which makes 40 proofs
at 8 layers. It had not finished after 80 minutes on the two-core build machine and was stopped.
`test_single_input` (1 to 9 layers) and `test_multiple_inputs` (2 to 4 inputs) cover the same
prover and passed.

The baseline's workspace tests were not run in full for comparison; only its C interface tests
were (14 passed).

No existing test was removed or loosened. Three helioselene tests were rewritten where they used
crypto-bigint functions which no longer exist (`Random` for rand_core 0.6, `checked_rem`,
`Concat` / `Split` as traits); they still compare the field's reduction against crypto-bigint's
own remainder.

### Performance

The port is slower, and most of that comes with crypto-bigint 0.7 itself, whose hardened
subtraction and addition cost more than the 0.5.5 ones. Measured on x86_64 with the release
profile of `fcmp_pp_rust`, best of three runs, on a shared two-core machine with other work
running, so treat the numbers as indicative:

| Operation | 0.5.5 | 0.7.12 | Ratio |
|---|---|---|---|
| Helios/Selene field mul | 29.5 ns | 27.5 ns | 0.93 |
| Helios/Selene field square | 21.8 ns | 22.6 ns | 1.04 |
| Helios/Selene field add | 4.2 ns | 7.6 ns | 1.81 |
| Helios/Selene field sub | 4.8 ns | 7.9 ns | 1.65 |
| Helios/Selene field invert | 6.0 µs | 11.1 µs | 1.85 |
| Ed25519 field mul | 29.5 ns | 34.6 ns | 1.17 |
| Ed25519 field square | 30.1 ns | 32.7 ns | 1.09 |
| Ed25519 field add | 5.3 ns | 14.2 ns | 2.68 |
| Ed25519 field sub | 2.9 ns | 9.2 ns | 3.17 |
| Ed25519 field invert | 12.9 µs | 18.7 µs | 1.45 |
| Selene point add | 489 ns | 647 ns | 1.32 |
| Selene point scalar mul | 119 µs | 188 µs | 1.58 |
| Helios point scalar mul | 137 µs | 190 µs | 1.39 |
| `fcmp-vectors`, whole run (five proofs with their blinds, plus verification) | 9.3 to 11.1 s | 15.6 to 17.3 s | about 1.6 |

So constructing a transaction's FCMP++ proof should be expected to take roughly one and a half
times as long. Verification was not measured separately. These need to be measured again on a
quiet machine, and on a phone-class ARM device, before deciding.

### Byte-identical check

`tools/fcmp-vectors` prints 4641 values which depend only on fixed seeds:

- both fields: add, sub, mul, neg, double, square, invert, sqrt, sqrt_ratio, pow, decoding of
  canonical and non-canonical encodings, wide reduction, and the bytes each element occupies in
  memory, over edge values and random values;
- Ed25519, Helios and Selene: add, sub, double, neg, scalar multiplication, `to_xy`, decoding,
  and the in-memory bytes of Helios and Selene points;
- hash to point (Elligator 2), the FCMP++ generators, `hash_grow` on both curves;
- five complete FCMP++ proofs: 1 input at 1, 2 and 3 layers, 2 inputs at 1 and 4 layers, each
  verified, and each rejected for a different transaction hash;
- three FROST multisig SA/L signatures (2-of-2, 2-of-3, 3-of-5), with key shares converted by
  the C interface's own `msig.rs`, each verified.

`baseline-0.5.5.txt` is that output from `main` (03e6128) built with crypto-bigint 0.5.5 and the
`c-repr` patch, using the baseline's own `Cargo.lock`. `tests/baseline.rs` fails if this tree
differs from it in any byte. To rebuild the baseline from scratch and compare:

```
tools/fcmp-vectors/compare-with-baseline.sh origin/main
```

Limits: the multisig vectors drive the FROST machines directly with fixed nonce seeds, because
the C entry point for round 1 draws its seed from the operating system. Key conversion goes
through the C interface code; `sign` and `complete` are covered by the crate's own 14 tests, not
by the vectors. The vectors were produced on x86_64 only.

### `cargo tree -i crypto-bigint`

In `src/fcmp_pp/fcmp_pp_rust`, `tools/fcmp-vectors` and the monero-oxide-veylorah workspace, the
only crypto-bigint compiled is 0.7.12, used by: dalek-ff-group 0.4.6 and 0.5.0 (the forks),
ec-divisors, helioselene, monero-ed25519.

`cargo tree -i crypto-bigint@0.5.5 --target all -e all --all-features` prints nothing in either
tree: no 0.5 copy is built, on a secret path or otherwise. elliptic-curve is not built at all.

0.5.5 is still listed in both `Cargo.lock` files. It is there for `elliptic-curve` and
`minimal-ed448`, optional dependencies of ciphersuite 0.4.2 (its `secp256k1` / `p256` and `ed448`
features) which nothing enables. Cargo records optional dependencies in the lock file whether or
not they are built. **Scanners which read `Cargo.lock` (cargo-audit and similar tools) will keep
reporting RUSTSEC-2026-0387 for it.** That report is about a crate which is not compiled. Removing the entry means forking ciphersuite to drop those optional dependencies; the
other option is to record it as an accepted finding with this explanation.

### Step 4: constant-time checks

`external/checkct-0.7/checkct` is a cargo-checkct workspace with three drivers, ported from
`external/crypto-bigint-veylorah/checkct` in `Veylorahlab/veylorah` (54498e6). BINSEC executes
each entry point symbolically on the compiled binary, with the operands marked secret, and
reports any branch, memory address or division operand which depends on them.

| Driver | Entry points | What they call |
|---|---|---|
| `bigint` | 28 | crypto-bigint 0.7.12: `ConstMontyForm` add, sub, mul, square, neg, new/retrieve, pow, invert, `subtle` equality and selection; `FixedMontyForm` mul; `Uint` 512 by 256 bit `rem`, `widening_mul`, `widening_square`, `borrowing_sub`, `wrapping_add`/`sub`, shifts by one, `to_le_bytes`, `is_odd`, `ct_lt`/`ct_eq`/select; `Limb` `carrying_add`, `borrowing_sub`, `carrying_mul_add`, `wrapping_neg`, `ct_eq`/select. ctutils `Choice`, `CtEq`, `CtSelect`, `CtOption`. cmov `cmovnz`, `cmovz`, `cmoveq`, `cmovne`. |
| `dalek_field` | 24 | `FieldElement` of both forks (12 each for 0.5.0 and 0.4.6): random, wide reduction, mul, square/double, add/sub/neg, pow, invert, sqrt, sqrt_ratio, to_repr/is_odd, from_repr, ct_eq/select/is_zero. |
| `helioselene_field` | 17 | The four carry and borrow helpers, `red256` and `red512` directly (through the `checkct` feature), then the public API: random, wide_reduce, mul, square/double, add/sub/neg, invert, pow, sqrt, to_repr/is_odd, from_repr, ct_eq/select/is_zero. |

The profile is the wallet's: `opt-level = 3`, thin LTO, one codegen unit, `panic = "abort"`,
overflow checks on, and off for crypto-bigint, ctutils and cmov. The forks are patched in as in
the wallet. Targets: `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu`.

#### Results

Run on 23 and 24 Dec 2026 with BINSEC 0.11.3 (bitwuzla 1.0.6, unisim_archisec 0.0.14), cargo-checkct
07b8c87, Rust 1.97.0, checks `control-flow,memory-access,dividend,divisor`, `--all-leaks`,
timeout 3600 s. Every entry point reported secure was explored to its end as a single path,
with no division instruction in any of them.

| | x86_64 | aarch64 |
|---|---|---|
| `bigint` (28) | 27 secure, `monty_invert` unknown; 28 secure with the `movmskps` model | 28 secure |
| `dalek_field` (24) | 24 secure | 24 secure |
| `helioselene_field` (17) | 16 secure, `red256` **insecure** | 16 secure, `red256` **insecure** |

x86_64 was also run with `-C llvm-args=-x86-cmov-converter=false`, the flag
`Veylorahlab/veylorah` now builds the library with: the same result, 68 secure and `red256`
insecure.

**`red256`: insecure.** "Instruction 0x20662a has control flow leak" on x86_64 and "Instruction
0x214358 has control flow leak" on aarch64. In both binaries it is the first branch of the
function, `test %r9,%r9; js` and `tbnz x10, #63`: a jump on the top bit of the secret input,
from `red.rs` line 10, and the only leak on the two paths. The source computes a mask from that bit and adds `mask & distance`; the
compiler replaced the masked additions by a branch around them. The line is upstream's and is
not one this branch changed, the carries are not involved, and switching the x86 cmov
conversion off does not remove it. `red256` has no caller: `verified/mod.rs` re-exports it
under `#[allow(unused)]` and only `red512` is used, so the branch is not in the wallet's
library. It was not checked whether the 0.5.5 build compiles `red256` the same way; its drivers
never called it. To decide: delete `red256`, or harden it and extend the equivalence argument
for the verified code. Until then `cargo checkct run` exits with "Insecure code!".

**`monty_invert` on x86_64: unknown without the model.** BINSEC stops at 0x20446e with
`Cut path 0 (uninterpreted "KO")` after 70,582 instructions and no leak. The instruction is
`movmskps %xmm0,%eax`, from ctutils' `nz_u64` inlined into crypto-bigint's safegcd inversion,
which BINSEC's x86 decoder does not interpret. `external/checkct-0.7/movmskps.binsec` models
exactly that encoding and `test-model.py` checks the model against the processor and against a
secret-input control (it passed). With the model appended to cargo-checkct's script template
the same binary is reported secure. The model is x86 only and breaks the aarch64 scripts, so
the two targets cannot share one modelled run. The wallet reaches this inversion only through
Elligator 2, on a value derived from a hash of an output key.

What "secure" covers, and what it does not:

- The compiled driver, not the wallet's library. The drivers are freestanding `no_std`
  programs; the same source is inlined differently inside `libfcmp_pp_rust.a`. The `red256`
  result shows the compiler does turn masks into branches in this code, so the release library
  still needs its own check (the branch scanner of `Veylorahlab/veylorah`'s packaging, or
  BINSEC on the library's entry points).
- Rust 1.97.0. The toolchain file pins 1.97.1, which could not be downloaded here.
- x86_64 and aarch64 Linux only. cargo-checkct has no support for Windows or macOS object
  formats, and 32-bit targets were not built.
- Instruction timing is assumed independent of data, apart from division operands, which were
  checked. Multiplication (`--checks multiplication`, experimental) was not.
- Point arithmetic, ec-divisors and the proof code above the fields have no drivers. The fields
  are what the reference drivers covered.

#### Running it

BINSEC 0.11 or later and cargo-checkct are needed:

```
opam install binsec unisim_archisec bitwuzla
cargo install --locked --git https://github.com/Ledger-Donjon/cargo-checkct cargo-checkct
```

The drivers use `-Zbuild-std`, and `rust-toolchain.toml` pins the stable compiler the wallet is
built with, so cargo has to be told to accept unstable options:

```
RUSTC_BOOTSTRAP=1 cargo checkct run -d external/checkct-0.7 --timeout 3600 \
  --checks control-flow,memory-access,dividend,divisor --all-leaks
```

For the x86_64 run with the `movmskps` model, check the model, append it to the template of a
cargo-checkct checkout, install that build, and ignore its aarch64 results:

```
python3 external/checkct-0.7/test-model.py
python3 - <<'PY'
from pathlib import Path
model = Path("external/checkct-0.7/movmskps.binsec").read_text()
with Path("../cargo-checkct/template/driver.binsec").open("a") as out:
    out.write("\n" + model.replace("{", "{{").replace("}", "}}"))
PY
cargo install --locked --path ../cargo-checkct
```

To check x86_64 as `Veylorahlab/veylorah` builds it, add
`"-C", "llvm-args=-x86-cmov-converter=false"` to the x86_64 `rustflags` in
`external/checkct-0.7/checkct/.cargo/config.toml`. cargo-checkct ignores `RUSTFLAGS`.

On the build machine the pinned toolchain and its `rust-src` could not be downloaded. The runs
above used the installed 1.97.0 (`rustup override set stable` in the workspace) with the
standard library sources of the 1.97.0 tag (2d8144b) from GitHub. menhir, which BINSEC needs to
build, was taken from Ubuntu's source package (20231231) because its own server was not
reachable.

### Left to do

- Decide what to do with `red256` (see "Step 4").
- Decide how 32-bit ARM is handled (see "C interface"), and run `tools/c-abi-check` and
  `tools/fcmp-vectors` on i686 and riscv64 if those are still release targets.
- Rerun the constant-time drivers on Rust 1.97.1, add them to CI with the `movmskps` model for
  x86_64, and check the release library itself, not only the drivers.
- Carry `-x86-cmov-converter=false` over from `Veylorahlab/veylorah` when the code moves; this
  repository's baseline predates it.
- Step 5: independent review by Ashar, then a testnet build. Suggested order for the review:
  the two helioselene commits (API port, then carries), `field.rs` in the forks, the profile
  override, the C interface section above, the step 4 results, then rerun
  `compare-with-baseline.sh`.
- Rerun the monero-oxide-veylorah tests on Rust 1.97.1, including `prove_benchmark`.
- Run `tools/fcmp-vectors` on aarch64 (only `tools/c-abi-check` was run there).
- Decide what to do about the 0.5.5 entry left in the lock files.
- MSRV: crypto-bigint 0.7.12 needs Rust 1.87. The `rust-version` fields of the in-tree crates
  (1.65 to 1.73, inherited from upstream) are now too low and were left as they are.
- Performance, see above: decide whether the slowdown is acceptable for the wallet.
