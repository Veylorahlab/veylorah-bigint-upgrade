# Veylorah fork of monero-oxide

Upstream: https://github.com/monero-oxide/monero-oxide
Pinned upstream revision: 31c26d96eaadbba910ffe3613ad8b4cf9c598a93 (the revision Monero
v0.19.0.0-beta.3.1 pins in src/fcmp_pp/fcmp_pp_rust/Cargo.toml).

Imported from the cargo git checkout of that revision. Not imported: `audits/` and `media/`
(documentation only, not part of any crate).

`src/fcmp_pp/fcmp_pp_rust/Cargo.toml` uses these crates through `path` dependencies; nothing is
fetched from the upstream git repository any more.

## Veylorah changes (keep this list complete)

1. `monero-oxide/ringct/fcmp++/Cargo.toml`: the `multisig` feature also enables the optional
   `rand_chacha` dependency. Upstream bug at the pinned revision: `sal/multisig.rs` and
   `sal/legacy_multisig.rs` import `rand_chacha` unconditionally, so `--features multisig` did
   not compile. No source file is changed.

No cryptographic code is modified. FCMP++ multisig uses the upstream
`sal::legacy_multisig::SalLegacyAlgorithm` unchanged.

## Updating

Replace the tree with the new upstream revision, re-apply the list above, update this file and
`src/fcmp_pp/fcmp_pp_rust/Cargo.lock`, then run
`cargo test --release -- msig` in `src/fcmp_pp/fcmp_pp_rust`.
