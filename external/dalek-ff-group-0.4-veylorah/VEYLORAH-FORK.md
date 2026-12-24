# Veylorah fork of dalek-ff-group 0.4.6

Upstream: https://github.com/serai-dex/serai/tree/develop/crypto/dalek-ff-group
Source: the dalek-ff-group 0.4.6 release as published on crates.io (`src/`, `LICENSE`,
`README.md`, and `Cargo.toml.orig` as `Cargo.toml`).

Why this exists: no release of dalek-ff-group builds on crypto-bigint 0.7, and crypto-bigint
0.5.5 is affected by RUSTSEC-2026-0387. Two releases of dalek-ff-group are in Veylorah's
dependency graph, and both are forked: 0.5.0 (the FCMP++ crates and modular-frost) in
`external/dalek-ff-group-veylorah` and 0.4.6 (ciphersuite 0.4.2) in
`external/dalek-ff-group-0.4-veylorah`. Their `src/field.rs` is the same file before and
after the changes below.

The package name and version are unchanged so that `[patch.crates-io]` substitutes it for the
published crate.

## Veylorah changes (keep this list complete)

1. `Cargo.toml`: crypto-bigint `0.5` -> `0.7.12`, with its `subtle` feature (the `subtle`
   trait implementations are optional in 0.7).
2. `src/field.rs`, the only source file changed:
   - `Residue` / `ResidueParams` / `impl_modulus!` -> `ConstMontyForm` / `ConstMontyParams` /
     `const_monty_params!`.
   - `reduce` (used by `random`, `wide_reduce`, `from_uniform_bytes`) reduces the 512-bit value
     by the 256-bit modulus directly with `Uint::rem`, which is constant time in the value. It
     previously reduced by the modulus widened to 512 bits and truncated.
   - `wrapping_div` takes a `NonZero` divisor; `invert` returns a `CtOption`
     (`expect_copied` in constants); `to_le_bytes` returns an `EncodedUint`; `is_odd` and
     `ct_lt` return or need conversion to `subtle` types; `concat` takes its halves in the
     other order (test only).

No public item is added, removed or renamed. `FieldElement::from_u256` still takes
`&crypto_bigint::U256`, which is now the 0.7 type. `FieldElement` is still a
`#[repr(transparent)]` wrapper around four limbs holding the value in Montgomery form with
R = 2^256, so its size, alignment and in-memory encoding are unchanged
(`tools/fcmp-vectors` checks this against the 0.5.5 build).

## Tests

`CARGO_TARGET_DIR=/tmp/dalek-ff-group-target cargo test --release` in this directory.
