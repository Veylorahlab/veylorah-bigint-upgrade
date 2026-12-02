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

Baseline imported. No porting done yet.
