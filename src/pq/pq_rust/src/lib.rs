// Copyright (c) 2026, The Veylorah Project
//
// Redistribution and use in source and binary forms, with or without modification, are
// permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this list of
//    conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright notice, this list
//    of conditions and the following disclaimer in the documentation and/or other
//    materials provided with the distribution.
//
// 3. Neither the name of the copyright holder nor the names of its contributors may be
//    used to endorse or promote products derived from this software without specific
//    prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
// THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
// THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

//! Verifier for the Veylorah post-quantum (experimental, testnet only) payment frame.
//!
//! One frame is one two-input, two-output payment: a public header, two encrypted notes
//! and a hash-based proof, zero-padded to a fixed length. Two profiles exist:
//!
//! * A8, 49,152 bytes: 16 queries, 29 query-grinding bits. The default.
//! * A9, 44,544 bytes: 14 queries, 31 query-grinding bits. Experimental; it has no margin
//!   over the minimum numerical target and far less test coverage than A8.
//!
//! The code is the verifier half of VEY Lab 06 R5, with Plonky3 pinned to the same release
//! candidate. Nothing here proves or holds a secret. What a valid proof does and does not
//! establish is listed in `docs/pq-testnet.md`; in particular this crate knows nothing about
//! the chain. Whether the root is a recent one, whether the tags are unspent and whether the
//! outputs are new are for the caller (`src/pq/pq_pool.h`).
//!
//! The security figures quoted for these profiles are outputs of the proof library's
//! calculator under its stated assumptions. They are not a proof for the shared commitment
//! layout in `joint.rs`, which has had no independent review.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_challenger::{HashChallenger, SerializingChallenger64};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::CubicTrinomialExtensionField;
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_fri::{FriParameters, HidingFriPcs};
use p3_goldilocks::{GenericPoseidon2LinearLayersGoldilocks as L, *};
use p3_keccak::{Keccak256Hash, KeccakF};
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_poseidon2::GenericPoseidon2LinearLayers;
use p3_symmetric::{
    CompressionFunctionFromHasher, PaddingFreeSponge, Permutation, SerializingHasher,
};
use p3_uni_stark::{AirLayout, OpeningShape, Proof, StarkConfig, StarkSecurityParams, verify};
use rand::{SeedableRng, rngs::StdRng};
use sha3::{Digest as _, Sha3_256};
use std::{array::from_fn, borrow::Cow};

mod air;
mod codec;
mod ffi;
mod joint;
use air::Pay;

type F = Goldilocks;
type E = CubicTrinomialExtensionField<F>;
type H = PaddingFreeSponge<KeccakF, 25, 17, 4>;
type M = MerkleTreeHidingMmcs<
    [F; p3_keccak::VECTOR_LEN],
    [u64; p3_keccak::VECTOR_LEN],
    SerializingHasher<H>,
    CompressionFunctionFromHasher<H, 2, 4>,
    StdRng,
    2,
    4,
    4,
>;
type P = HidingFriPcs<F, Radix2DitParallel<F>, M, ExtensionMmcs<F, E, M>, StdRng>;
type C = SerializingChallenger64<F, HashChallenger<u8, Keccak256Hash, 32>>;
type Config = StarkConfig<joint::Joint, E, C>;

const LOG_BLOWUP: usize = 10;
const N: usize = 1024;
const W: usize = 36;
const PUBLIC: usize = 32;

/// Bytes of a frame before the proof-length prefix.
pub const HEADER_LEN: usize = 2584;
/// Offset of the first proof byte.
const PROOF_AT: usize = HEADER_LEN + 4;
/// Length of the network tag that follows the 8-byte profile magic.
pub const NETWORK_TAG_LEN: usize = 8;
/// A digest: four canonical Goldilocks elements as little-endian u64s.
pub type Digest = [u8; 32];

/// Payment profile. The numeric value is the profile byte carried next to the frame.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Profile {
    A8 = 8,
    /// Experimental.
    A9 = 9,
}
impl Profile {
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            8 => Some(Self::A8),
            9 => Some(Self::A9),
            _ => None,
        }
    }
    /// Exact frame length in bytes.
    pub const fn frame_len(self) -> usize {
        match self {
            Self::A8 => 49152,
            Self::A9 => 44544,
        }
    }
    const fn name(self) -> &'static str {
        match self {
            Self::A8 => "A8",
            Self::A9 => "A9",
        }
    }
    const fn magic(self) -> &'static [u8; 8] {
        match self {
            Self::A8 => b"VEY06/A8",
            Self::A9 => b"VEY06/A9",
        }
    }
    const fn queries(self) -> usize {
        match self {
            Self::A8 => 16,
            Self::A9 => 14,
        }
    }
    const fn query_grinding_bits(self) -> usize {
        match self {
            Self::A8 => 29,
            Self::A9 => 31,
        }
    }
}

/// Why a frame was refused. The numeric values are the C return codes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum Reject {
    /// Unknown profile byte or a null pointer.
    Argument = 1,
    /// The frame is not exactly the profile's length.
    Length = 2,
    /// Magic, network tag, proof-length prefix, padding, or a public value is malformed.
    Header = 3,
    /// The proof bytes are not the one canonical encoding of a proof.
    Encoding = 4,
    /// The proof does not verify against the header.
    Proof = 5,
    /// The verifier failed internally. Treated as a rejection.
    Internal = 6,
}

/// The public values a frame commits to, in wire form.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PublicFields {
    /// Root of the note tree the inputs are proven against.
    pub root: Digest,
    /// Spent tags of the two inputs, in input order. Both must enter the spent set.
    pub tags: [Digest; 2],
    /// Output commitments: payment, then change.
    pub outputs: [Digest; 2],
    /// Public fee, in atomic units.
    pub fee: u64,
}

fn check_profile(params: &StarkSecurityParams) {
    let a = p3_uni_stark::ConjecturedSecurity::compute_from_params(params, 11).security_bits;
    let b = p3_uni_stark::ProvenSecurity::compute_from_proof(11, params).security_bits();
    assert!(a >= 128 && b >= 100, "calculator guard");
}

// The lab's configuration, unchanged apart from the generator. The hiding commitment scheme
// is parameterised with a random generator that only its prover half draws from. The lab
// seeds it from the operating system; a verifier has no use for entropy, so a fixed seed is
// used here. THIS CONFIGURATION MUST NEVER BE USED TO PROVE: its masks would be predictable.
fn configured(air: &Pay, profile: Profile) -> (Config, StarkSecurityParams) {
    let (bl, pow, final_len, fold) = (LOG_BLOWUP, profile.query_grinding_bits(), 7, 4);
    let h = H::new(KeccakF {});
    let m = M::new(
        SerializingHasher::new(h),
        CompressionFunctionFromHasher::new(h),
        0,
        StdRng::seed_from_u64(0),
    );
    let fri = FriParameters {
        log_blowup: bl,
        log_final_poly_len: final_len,
        max_log_arity: fold,
        num_queries: profile.queries(),
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: pow,
        mmcs: ExtensionMmcs::new(m.clone()),
    };
    let mut params = StarkSecurityParams::from_air::<F, E, _>(
        fri.security_regime(),
        air,
        AirLayout::from_air::<F>(air),
        p3_field::coset::TwoAdicMultiplicativeCoset::new(F::ONE, 10).unwrap(),
        191,
        128,
        2,
        OpeningShape::hiding(4),
        fri.grinding_sites(),
    );
    assert_eq!(params.num_quotient_chunks, 8);
    // Pin both the conservative default layout and the actual count of
    // polynomial/point pairs in the two physical matrices. No credit for
    // the layout change is needed to satisfy the numerical thresholds.
    assert_eq!(params.num_batched_functions, 143);
    check_profile(&params);
    params.num_batched_functions = 2 * (W + 4) + 3 * (1 + params.num_quotient_chunks) + 4;
    check_profile(&params);
    let pcs = P::new(Default::default(), m, fri, 4, StdRng::seed_from_u64(0));
    (
        StarkConfig::new(
            joint::Joint::new(pcs),
            C::from_hasher(
                format!("VEY06/{}", profile.name()).into_bytes(),
                Keccak256Hash {},
            ),
        ),
        params,
    )
}

fn rc(r: usize) -> [F; 12] {
    match r {
        1..=4 => GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_INITIAL[r - 1],
        5..=26 => {
            let mut v = [F::ZERO; 12];
            v[0] = GOLDILOCKS_POSEIDON2_RC_12_INTERNAL[r - 5];
            v
        }
        27..=30 => GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_FINAL[r - 27],
        _ => [F::ZERO; 12],
    }
}

fn digest_to_field(d: &[u8]) -> Option<[F; 4]> {
    let mut out = [F::ZERO; 4];
    for (o, c) in out.iter_mut().zip(d.chunks_exact(8)) {
        let x = u64::from_le_bytes(c.try_into().ok()?);
        if x >= F::ORDER_U64 {
            return None;
        }
        *o = F::from_u64(x);
    }
    Some(out)
}
fn field_to_digest(v: &[F; 4]) -> Digest {
    let mut out = [0u8; 32];
    for (o, x) in out.chunks_exact_mut(8).zip(v) {
        o.copy_from_slice(&x.as_canonical_u64().to_le_bytes());
    }
    out
}

/// Header checks and the 32 public values the proof is verified against. This is
/// `decode_fixed` of the lab's verifier up to, and not including, the proof decoding.
fn public_values(
    profile: Profile,
    network: &[u8; NETWORK_TAG_LEN],
    frame: &[u8],
) -> Result<([F; PUBLIC], std::ops::Range<usize>), Reject> {
    let size = profile.frame_len();
    if frame.len() != size {
        return Err(Reject::Length);
    }
    if &frame[..8] != profile.magic() || &frame[8..16] != network {
        return Err(Reject::Header);
    }
    let n = u32::from_le_bytes(frame[HEADER_LEN..PROOF_AT].try_into().unwrap()) as usize;
    if n == 0 || n > size - PROOF_AT || frame[PROOF_AT + n..].iter().any(|&x| x != 0) {
        return Err(Reject::Header);
    }
    let mut v = [F::ZERO; PUBLIC];
    for (i, c) in frame[40..200].chunks_exact(8).enumerate() {
        let x = u64::from_le_bytes(c.try_into().unwrap());
        if x >= F::ORDER_U64 {
            return Err(Reject::Header);
        }
        v[i] = F::from_u64(x)
    }
    if v[4..8] == v[8..12] || v[12..16] == v[16..20] {
        return Err(Reject::Header);
    }
    for (i, c) in frame[200..208].chunks_exact(2).enumerate() {
        v[20 + i] = F::from_u16(u16::from_le_bytes(c.try_into().unwrap()))
    }
    for (i, c) in Sha3_256::digest(&frame[..HEADER_LEN])
        .chunks_exact(4)
        .enumerate()
    {
        v[24 + i] = F::from_u32(u32::from_le_bytes(c.try_into().unwrap()))
    }
    Ok((v, PROOF_AT..PROOF_AT + n))
}

fn fields_of(frame: &[u8]) -> PublicFields {
    let d = |at: usize| -> Digest { frame[at..at + 32].try_into().unwrap() };
    PublicFields {
        root: d(40),
        tags: [d(72), d(104)],
        outputs: [d(136), d(168)],
        fee: u64::from_le_bytes(frame[200..208].try_into().unwrap()),
    }
}

/// Checks the header only (length, magic, network tag, proof-length prefix, zero padding,
/// canonical public values, distinct tags, distinct outputs) and returns the public values.
/// Cheap. Says nothing about the proof.
pub fn parse_public(
    profile: Profile,
    network: &[u8; NETWORK_TAG_LEN],
    frame: &[u8],
) -> Result<PublicFields, Reject> {
    public_values(profile, network, frame).map(|_| fields_of(frame))
}

struct Verifier {
    air: Pay,
    config: Config,
}
thread_local! {
    // The configuration holds interior state that is not shareable between threads, so
    // each thread that verifies builds its own, once per profile. Nothing from an earlier
    // verification is reused apart from these constants.
    static VERIFIERS: [std::cell::OnceCell<Verifier>; 2] = const { [std::cell::OnceCell::new(), std::cell::OnceCell::new()] };
}
fn with_verifier<T>(profile: Profile, f: impl FnOnce(&Verifier) -> T) -> T {
    VERIFIERS.with(|v| {
        f(v[(profile as usize) - 8].get_or_init(|| {
            let air = Pay::new();
            let (config, _) = configured(&air, profile);
            Verifier { air, config }
        }))
    })
}

fn verify_inner(
    profile: Profile,
    network: &[u8; NETWORK_TAG_LEN],
    frame: &[u8],
) -> Result<PublicFields, Reject> {
    let (v, at) = public_values(profile, network, frame)?;
    let proof: Proof<Config> = codec::decode(&frame[at]).ok_or(Reject::Encoding)?;
    if proof.degree_bits != 11 || proof.ood_pow_witness != F::ZERO {
        return Err(Reject::Encoding);
    }
    with_verifier(profile, |x| verify(&x.config, &x.air, &proof, &v)).map_err(|_| Reject::Proof)?;
    Ok(fields_of(frame))
}

/// Full check of one frame: header, canonical proof encoding, pinned profile, and the proof
/// itself against the public values derived from the header. Never panics: an internal
/// failure of the proof library is reported as `Reject::Internal`.
pub fn verify_frame(
    profile: Profile,
    network: &[u8; NETWORK_TAG_LEN],
    frame: &[u8],
) -> Result<PublicFields, Reject> {
    std::panic::catch_unwind(|| verify_inner(profile, network, frame))
        .unwrap_or(Err(Reject::Internal))
}

/// H(a, b, domain): the first four words of the width-12 Poseidon2 permutation on
/// a || b || domain || 0 || 0 || 0.
fn hash(a: [F; 4], b: [F; 4], domain: u64) -> [F; 4] {
    thread_local! {
        static PERM: Poseidon2Goldilocks<12> = default_goldilocks_poseidon2_12();
    }
    let mut state = [F::ZERO; 12];
    state[..4].copy_from_slice(&a);
    state[4..8].copy_from_slice(&b);
    state[8] = F::from_u64(domain);
    PERM.with(|p| p.permute_mut(&mut state));
    from_fn(|i| state[i])
}

/// Parent of two note-tree nodes, H(left, right, 6). `None` if either is not canonical.
pub fn tree_parent(left: &Digest, right: &Digest) -> Option<Digest> {
    Some(field_to_digest(&hash(
        digest_to_field(left)?,
        digest_to_field(right)?,
        6,
    )))
}

/// Leaf of a note with a public amount, H(opening, limbs(amount), 4), where limbs are the
/// four little-endian 16-bit pieces of the amount. Lets the chain compute the commitment of
/// a publicly funded note itself, so the credited amount needs no proof. `None` if the
/// opening is not canonical.
pub fn note_leaf(opening: &Digest, amount: u64) -> Option<Digest> {
    let limbs: [F; 4] = from_fn(|i| F::from_u64(amount >> (16 * i) & 65535));
    Some(field_to_digest(&hash(digest_to_field(opening)?, limbs, 4)))
}

/// True if the 32 bytes are four canonical field elements.
pub fn is_canonical(d: &Digest) -> bool {
    digest_to_field(d).is_some()
}

#[cfg(test)]
mod tests;
