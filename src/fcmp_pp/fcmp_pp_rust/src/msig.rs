// Copyright (c) 2026, The Veylorah Project
//
// FCMP++ multisig for legacy-format (cryptonote kex) multisig accounts.
//
// Scheme: FROST threshold signing of the FCMP++ SA/L proof with the *unmodified* upstream
// `monero_fcmp_plus_plus::sal::legacy_multisig::SalLegacyAlgorithm` (x is threshold-shared,
// y is public to every signer). Standard two-round FROST: round 1 = preprocess (nonce
// commitments + key image share addendum), round 2 = signature share, then aggregation which
// verifies every share and identifies a misbehaving signer.
//
// Keys: existing cryptonote multisig accounts hold "replicated" additive shares s_E (one per
// (t-1)-subset E of signers; held by every signer not in E; sum s_E = k_s). They are converted
// non-interactively into Shamir/Lagrange `ThresholdKeys` (Cramer-Damgard-Ishai):
//   f_E(X) = prod_{j in E} (j - X) / j     (f_E(0) = 1, f_E(j) = 0 for j in E)
//   sigma_i = sum_{E not containing i} s_E f_E(i)
//   V_l     = sum_E S_E f_E(l)
//
// FFI rules (panic = "abort" in this crate, so nothing here may panic):
// - every entry point is stateless: it rebuilds the FROST machines from the serialized keys and the
//   32-byte nonce seed (`CachedPreprocess`), validates all lengths/encodings first and returns a
//   negative error code instead of panicking;
// - every secret (key share, seed, serialized keys) is held in `Zeroizing` on the Rust side; the
//   caller owns and must wipe its own buffers;
// - the nonce seed is single use. This FFI cannot enforce that by itself; the wallet erases the
//   seed and persists the erasure *before* it releases anything derived from it (see
//   docs/veylorah/MULTISIG-STATUS.md, "nonce rule"). As an additional binding, `sign`/`complete`
//   refuse to run unless the preprocess regenerated from the seed equals the caller-supplied
//   preprocess recorded in the transaction set, so a seed can never be used for a different
//   re-randomized output / transaction than the one it was created for.

use std::{collections::HashMap, os::raw::c_int};

use rand_core::{OsRng, RngCore};
use zeroize::{Zeroize, Zeroizing};

use ciphersuite::{
    group::{ff::PrimeField, Group, GroupEncoding},
    Ciphersuite,
};
use dalek_ff_group::{Ed25519, EdwardsPoint, Scalar};

use flexible_transcript::{RecommendedTranscript, Transcript};
use modular_frost::{
    dkg::Interpolation,
    sign::{
        AlgorithmSignMachine, CachedPreprocess, SignMachine, SignatureMachine, Writable,
    },
    FrostError, Participant, ThresholdKeys, ThresholdParams,
};

use monero_fcmp_plus_plus::sal::{legacy_multisig::SalLegacyAlgorithm, RerandomizedOutput};

/// Domain separator of the FROST transcript used by every Veylorah signer.
pub const VEYLORAH_MSIG_TRANSCRIPT: &[u8] = b"Veylorah FCMP++ legacy multisig SA/L v1";

/// Serialized preprocess size: FROST's 2 nonce commitments x 3 generators (G, U, I~) = 192 bytes,
/// plus the 64-byte addendum (key image share x_i*I, x_i*U). Checked in tests.
pub const FCMP_PP_MSIG_PREPROCESS_SIZE: usize = 256;
pub const FCMP_PP_MSIG_SHARE_SIZE: usize = 32;
pub const FCMP_PP_MSIG_SEED_SIZE: usize = 32;
pub const FCMP_PP_MSIG_MAX_SIGNERS: u16 = 16;

// error codes
pub const E_OK: c_int = 0;
pub const E_NULL: c_int = -1;
pub const E_PARAMS: c_int = -2;
pub const E_ENCODING: c_int = -3;
pub const E_SHARE_SET: c_int = -4;
pub const E_GROUP_KEY: c_int = -5;
pub const E_OWN_SHARES: c_int = -6;
pub const E_KEYS: c_int = -7;
pub const E_BUFFER: c_int = -8;
pub const E_OPENING: c_int = -9;
pub const E_PREPROCESS_MISMATCH: c_int = -10;
pub const E_FROST: c_int = -11;
pub const E_INVALID_SHARE: c_int = -12; // blame written to *blamed_out
pub const E_SIGNING_SET: c_int = -13;

fn le(p: *const u8) -> bool {
    p.is_null()
}

unsafe fn slice<'a>(p: *const u8, len: usize) -> Option<&'a [u8]> {
    if p.is_null() {
        if len == 0 {
            return Some(&[]);
        }
        return None;
    }
    Some(core::slice::from_raw_parts(p, len))
}

fn read_point(b: &[u8]) -> Option<EdwardsPoint> {
    let mut r = b;
    let p = <Ed25519 as Ciphersuite>::read_G(&mut r).ok()?;
    // reject identity: no valid share / key is the identity
    if bool::from(p.is_identity()) {
        return None;
    }
    Some(p)
}

fn read_scalar(b: &[u8]) -> Option<Scalar> {
    let mut r = b;
    <Ed25519 as Ciphersuite>::read_F(&mut r).ok()
}

fn participant(i: u16) -> Option<Participant> {
    Participant::new(i)
}

/// f_E(i) = prod_{j in E} (j - i) / j
fn f_e(excluded: &[u16], i: u16) -> Option<Scalar> {
    let mut res = Scalar::ONE;
    let i_s = Scalar::from(u64::from(i));
    for j in excluded {
        let j_s = Scalar::from(u64::from(*j));
        let inv: Option<Scalar> = j_s.invert().into();
        res *= (j_s - i_s) * inv?;
    }
    Some(res)
}

fn binomial(n: u64, k: u64) -> u64 {
    if k > n {
        return 0;
    }
    let mut r = 1u64;
    for i in 0 .. k {
        r = r * (n - i) / (i + 1);
    }
    r
}

/// Core of the share conversion. Returns serialized ThresholdKeys (secret!).
pub(crate) fn keys_from_replicated(
    t: u16,
    n: u16,
    my_index: u16,
    held_secrets: &[Zeroizing<Scalar>],
    share_pubkeys: &[EdwardsPoint],
    holder_masks: &[u32],
    expected_group_key: EdwardsPoint,
) -> Result<ThresholdKeys<Ed25519>, c_int> {
    if !(2 ..= FCMP_PP_MSIG_MAX_SIGNERS).contains(&n) || t < 2 || t > n || my_index < 1 || my_index > n
    {
        return Err(E_PARAMS);
    }
    if share_pubkeys.len() != holder_masks.len() {
        return Err(E_PARAMS);
    }
    let n_shares = binomial(u64::from(n), u64::from(t - 1));
    if share_pubkeys.len() as u64 != n_shares {
        return Err(E_SHARE_SET);
    }
    let all_mask: u32 = if n == 32 { u32::MAX } else { (1u32 << n) - 1 };
    let holders_per_share = u32::from(n - t + 1);
    let mut seen_masks = std::collections::HashSet::new();
    let mut seen_keys = std::collections::HashSet::new();
    for (pk, mask) in share_pubkeys.iter().zip(holder_masks) {
        if (mask & !all_mask) != 0 || mask.count_ones() != holders_per_share {
            return Err(E_SHARE_SET);
        }
        if !seen_masks.insert(*mask) || !seen_keys.insert(pk.to_bytes()) {
            return Err(E_SHARE_SET);
        }
    }
    // sum S_E == K_s
    let sum: EdwardsPoint = share_pubkeys.iter().copied().sum();
    if sum != expected_group_key {
        return Err(E_GROUP_KEY);
    }
    // own shares: every share whose holder mask contains me must be held, and nothing else
    let my_bit = 1u32 << (my_index - 1);
    let mine: Vec<usize> =
        (0 .. holder_masks.len()).filter(|k| (holder_masks[*k] & my_bit) != 0).collect();
    if mine.len() != held_secrets.len() {
        return Err(E_OWN_SHARES);
    }
    let excluded_of = |mask: u32| -> Vec<u16> {
        (1 ..= n).filter(|j| (mask & (1u32 << (j - 1))) == 0).collect()
    };
    let mut secret = Zeroizing::new(Scalar::ZERO);
    let mut matched = std::collections::HashSet::new();
    for s in held_secrets {
        let pk = EdwardsPoint::generator() * **s;
        let k = mine.iter().copied().find(|k| share_pubkeys[*k] == pk).ok_or(E_OWN_SHARES)?;
        if !matched.insert(k) {
            return Err(E_OWN_SHARES);
        }
        let f = f_e(&excluded_of(holder_masks[k]), my_index).ok_or(E_PARAMS)?;
        *secret += **s * f;
    }
    let mut verification_shares = HashMap::new();
    for l in 1 ..= n {
        let mut v = EdwardsPoint::identity();
        for (pk, mask) in share_pubkeys.iter().zip(holder_masks) {
            v += *pk * f_e(&excluded_of(*mask), l).ok_or(E_PARAMS)?;
        }
        verification_shares.insert(participant(l).ok_or(E_PARAMS)?, v);
    }
    let me = participant(my_index).ok_or(E_PARAMS)?;
    if EdwardsPoint::generator() * *secret != verification_shares[&me] {
        return Err(E_KEYS);
    }
    let params = ThresholdParams::new(t, n, me).map_err(|_| E_PARAMS)?;
    let keys = ThresholdKeys::new(params, Interpolation::Lagrange, secret, verification_shares)
        .map_err(|_| E_KEYS)?;
    if keys.group_key() != expected_group_key {
        return Err(E_GROUP_KEY);
    }
    Ok(keys)
}

fn read_keys(keys: &[u8]) -> Result<ThresholdKeys<Ed25519>, c_int> {
    let mut r = keys;
    let k = ThresholdKeys::<Ed25519>::read(&mut r).map_err(|_| E_KEYS)?;
    if !r.is_empty() {
        return Err(E_KEYS);
    }
    if !matches!(k.interpolation(), Interpolation::Lagrange) {
        return Err(E_KEYS);
    }
    Ok(k)
}

/// Everything that defines one SA/L signing session for one input.
pub(crate) struct Session {
    keys: ThresholdKeys<Ed25519>, // already offset
    algorithm: SalLegacyAlgorithm<OsRng, RecommendedTranscript>,
    // binding for the nonce seed
    binding: [u8; 32],
}

impl Session {
    pub(crate) fn new(
        keys: ThresholdKeys<Ed25519>,
        offset: Scalar,
        signable_tx_hash: [u8; 32],
        rerandomized_output: &[u8],
        y: Scalar,
    ) -> Result<Session, c_int> {
        if rerandomized_output.len() != 8 * 32 {
            return Err(E_ENCODING);
        }
        let mut r = rerandomized_output;
        let rerand = RerandomizedOutput::read(&mut r).map_err(|_| E_ENCODING)?;
        // The opening must be right before anyone commits to a nonce:
        // O = O~ - r_o T must equal (K_s + offset) G + y T
        // (layout: O~ | I~ | R | C~ | r_o | r_i | r_r_i | r_c)
        let o_tilde = read_point(&rerandomized_output[0 .. 32]).ok_or(E_ENCODING)?;
        let r_o = read_scalar(&rerandomized_output[128 .. 160]).ok_or(E_ENCODING)?;
        let keys = keys.offset(offset);
        let o_expected = keys.group_key() + (*crate::T * y);
        let o_actual = o_tilde - (*crate::T * r_o);
        if o_expected != o_actual {
            return Err(E_OPENING);
        }
        let algorithm = SalLegacyAlgorithm::new(
            OsRng,
            RecommendedTranscript::new(VEYLORAH_MSIG_TRANSCRIPT),
            signable_tx_hash,
            rerand,
            y,
        );
        // The nonce seed actually fed to FROST is H(raw seed, everything defining this session).
        // A stored raw seed replayed for any other transaction / input / signer / offset therefore
        // yields different nonces *and* a different preprocess, which `sign` refuses.
        let mut bt = RecommendedTranscript::new(b"Veylorah FCMP++ multisig nonce binding v1");
        bt.append_message(b"signable_tx_hash", signable_tx_hash);
        bt.append_message(b"rerandomized_output", rerandomized_output);
        bt.append_message(b"y", y.to_repr());
        bt.append_message(b"group_key", keys.group_key().to_bytes());
        bt.append_message(b"participant", u16::from(keys.params().i()).to_le_bytes());
        let c = bt.challenge(b"binding");
        let c: &[u8] = c.as_ref();
        let mut binding = [0u8; 32];
        binding.copy_from_slice(&c[.. 32]);
        Ok(Session { keys, algorithm, binding })
    }

    fn bound_seed(&self, raw: &[u8; 32]) -> CachedPreprocess {
        let mut t = RecommendedTranscript::new(b"Veylorah FCMP++ multisig nonce seed v1");
        t.append_message(b"binding", self.binding);
        t.append_message(b"raw_seed", raw);
        let mut c = t.challenge(b"seed");
        let mut out = Zeroizing::new([0u8; 32]);
        {
            let cs: &mut [u8] = c.as_mut();
            out.copy_from_slice(&cs[.. 32]);
            cs.zeroize();
        }
        CachedPreprocess(out)
    }

    fn machine_from_seed(
        &self,
        seed: [u8; 32],
    ) -> (
        AlgorithmSignMachine<Ed25519, SalLegacyAlgorithm<OsRng, RecommendedTranscript>>,
        Vec<u8>,
    ) {
        let raw = Zeroizing::new(seed);
        let (m, pre) = AlgorithmSignMachine::from_cache(
            self.algorithm.clone(),
            self.keys.clone(),
            self.bound_seed(&raw),
        );
        (m, ser(&pre))
    }
}

fn ser<W: Writable>(w: &W) -> Vec<u8> {
    let mut buf = vec![];
    // writing into a Vec cannot fail
    let _ = w.write(&mut buf);
    buf
}

/// Round 1. Returns (preprocess bytes, raw single-use seed). The raw seed is fresh OS randomness.
pub(crate) fn preprocess(session: &Session) -> (Vec<u8>, Zeroizing<[u8; 32]>) {
    let mut raw = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(raw.as_mut());
    let (_machine, pre) = session.machine_from_seed(*raw);
    (pre, raw)
}

type SalSig = (EdwardsPoint, monero_fcmp_plus_plus::sal::SpendAuthAndLinkability);

/// Round 2. `others` = (participant, preprocess bytes). Returns (sig machine, own share).
#[allow(clippy::type_complexity)]
pub(crate) fn sign(
    session: &Session,
    seed: &Zeroizing<[u8; 32]>,
    own_preprocess: &[u8],
    others: &[(u16, &[u8])],
) -> Result<
    (
        modular_frost::sign::AlgorithmSignatureMachine<
            Ed25519,
            SalLegacyAlgorithm<OsRng, RecommendedTranscript>,
        >,
        [u8; 32],
    ),
    c_int,
> {
    let (machine, regenerated) = session.machine_from_seed(**seed);
    if regenerated.as_slice() != own_preprocess {
        return Err(E_PREPROCESS_MISMATCH);
    }
    let me = u16::from(session.keys.params().i());
    let t = session.keys.params().t();
    let n = session.keys.params().n();
    if others.len() + 1 != usize::from(t) {
        return Err(E_SIGNING_SET);
    }
    let mut map = HashMap::new();
    for (l, bytes) in others {
        if *l == me || *l < 1 || *l > n {
            return Err(E_SIGNING_SET);
        }
        let mut r = *bytes;
        let pre = machine.read_preprocess(&mut r).map_err(|_| E_ENCODING)?;
        if !r.is_empty() {
            return Err(E_ENCODING);
        }
        if map.insert(participant(*l).ok_or(E_SIGNING_SET)?, pre).is_some() {
            return Err(E_SIGNING_SET);
        }
    }
    let (sig_machine, share) = machine.sign(map, &[]).map_err(|_| E_FROST)?;
    let share_bytes = ser(&share);
    let mut out = [0u8; 32];
    if share_bytes.len() != 32 {
        return Err(E_FROST);
    }
    out.copy_from_slice(&share_bytes);
    Ok((sig_machine, out))
}

pub(crate) fn complete(
    session: &Session,
    seed: &Zeroizing<[u8; 32]>,
    own_preprocess: &[u8],
    others: &[(u16, &[u8], [u8; 32])],
) -> Result<SalSig, (c_int, u16)> {
    let pre: Vec<(u16, &[u8])> = others.iter().map(|(l, p, _)| (*l, *p)).collect();
    let (sig_machine, _own_share) =
        sign(session, seed, own_preprocess, &pre).map_err(|e| (e, 0))?;
    let mut shares = HashMap::new();
    for (l, _, s) in others {
        let mut r = s.as_slice();
        let share = sig_machine.read_share(&mut r).map_err(|_| (E_ENCODING, *l))?;
        shares.insert(participant(*l).ok_or((E_SIGNING_SET, 0))?, share);
    }
    match sig_machine.complete(shares) {
        Ok(sig) => Ok(sig),
        Err(FrostError::InvalidShare(p)) => Err((E_INVALID_SHARE, u16::from(p))),
        Err(_) => Err((E_FROST, 0)),
    }
}

//-------------------------------------------------------------------------------------- C ABI

/// Size of a serialized ThresholdKeys<Ed25519> for n signers.
#[no_mangle]
pub extern "C" fn fcmp_pp_msig_keys_size(n: u16) -> usize {
    // u32 id len + "ed25519"-style id + t,n,i + interpolation tag + secret + n verification shares
    4 + <Ed25519 as Ciphersuite>::ID.len() + 6 + 1 + 32 + 32 * usize::from(n)
}

#[no_mangle]
pub extern "C" fn fcmp_pp_msig_preprocess_size() -> usize {
    FCMP_PP_MSIG_PREPROCESS_SIZE
}

/// Convert replicated cryptonote multisig key shares into threshold keys.
///
/// # Safety
/// held_secrets: n_held*32 bytes; share_pubkeys: n_shares*32; holder_masks: n_shares u32 (bit j-1
/// set iff signer j holds the share); expected_group_key: 32; keys_out: keys_out_cap bytes.
#[no_mangle]
pub unsafe extern "C" fn fcmp_pp_msig_keys_from_replicated(
    threshold: u16,
    n: u16,
    my_index: u16,
    held_secrets: *const u8,
    n_held: usize,
    share_pubkeys: *const u8,
    holder_masks: *const u32,
    n_shares: usize,
    expected_group_key: *const u8,
    keys_out: *mut u8,
    keys_out_cap: usize,
    keys_out_len: *mut usize,
) -> c_int {
    if le(expected_group_key) || keys_out.is_null() || keys_out_len.is_null() {
        return E_NULL;
    }
    if n_held > 4096 || n_shares > 70000 {
        return E_PARAMS;
    }
    let Some(held) = slice(held_secrets, n_held * 32) else { return E_NULL };
    let Some(pks) = slice(share_pubkeys, n_shares * 32) else { return E_NULL };
    let masks: &[u32] = if n_shares == 0 {
        &[]
    } else if holder_masks.is_null() {
        return E_NULL;
    } else {
        core::slice::from_raw_parts(holder_masks, n_shares)
    };
    let mut held_s = vec![];
    for c in held.chunks(32) {
        let Some(s) = read_scalar(c) else { return E_ENCODING };
        held_s.push(Zeroizing::new(s));
    }
    let mut pk_v = vec![];
    for c in pks.chunks(32) {
        let Some(p) = read_point(c) else { return E_ENCODING };
        pk_v.push(p);
    }
    let Some(gk) = read_point(core::slice::from_raw_parts(expected_group_key, 32)) else {
        return E_ENCODING;
    };
    let keys = match keys_from_replicated(threshold, n, my_index, &held_s, &pk_v, masks, gk) {
        Ok(k) => k,
        Err(e) => return e,
    };
    let ser = keys.serialize();
    if ser.len() > keys_out_cap {
        return E_BUFFER;
    }
    core::slice::from_raw_parts_mut(keys_out, ser.len()).copy_from_slice(&ser);
    *keys_out_len = ser.len();
    E_OK
}

/// Read back public facts about serialized keys (and validate them).
///
/// # Safety
/// keys: keys_len bytes; outputs non-null; group_key_out 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn fcmp_pp_msig_keys_info(
    keys: *const u8,
    keys_len: usize,
    t_out: *mut u16,
    n_out: *mut u16,
    i_out: *mut u16,
    group_key_out: *mut u8,
) -> c_int {
    if t_out.is_null() || n_out.is_null() || i_out.is_null() || group_key_out.is_null() {
        return E_NULL;
    }
    let Some(kb) = slice(keys, keys_len) else { return E_NULL };
    let k = match read_keys(kb) {
        Ok(k) => k,
        Err(e) => return e,
    };
    *t_out = k.params().t();
    *n_out = k.params().n();
    *i_out = u16::from(k.params().i());
    core::slice::from_raw_parts_mut(group_key_out, 32).copy_from_slice(&k.group_key().to_bytes());
    E_OK
}

unsafe fn session_from_raw(
    keys: *const u8,
    keys_len: usize,
    offset: *const u8,
    signable_tx_hash: *const u8,
    rerandomized_output: *const u8,
    y: *const u8,
) -> Result<Session, c_int> {
    if offset.is_null() || signable_tx_hash.is_null() || rerandomized_output.is_null() || y.is_null()
    {
        return Err(E_NULL);
    }
    let kb = slice(keys, keys_len).ok_or(E_NULL)?;
    let k = read_keys(kb)?;
    let offset = read_scalar(core::slice::from_raw_parts(offset, 32)).ok_or(E_ENCODING)?;
    let y = read_scalar(core::slice::from_raw_parts(y, 32)).ok_or(E_ENCODING)?;
    let mut h = [0u8; 32];
    h.copy_from_slice(core::slice::from_raw_parts(signable_tx_hash, 32));
    Session::new(k, offset, h, core::slice::from_raw_parts(rerandomized_output, 8 * 32), y)
}

/// Round 1: fresh nonce commitments for one input.
/// Writes FCMP_PP_MSIG_PREPROCESS_SIZE bytes to preprocess_out and the secret single-use nonce
/// seed (32 bytes) to seed_out.
///
/// # Safety
/// Buffers as documented in fcmp_pp_msig.h.
#[no_mangle]
pub unsafe extern "C" fn fcmp_pp_msig_sal_preprocess(
    keys: *const u8,
    keys_len: usize,
    offset: *const u8,
    signable_tx_hash: *const u8,
    rerandomized_output: *const u8,
    y: *const u8,
    preprocess_out: *mut u8,
    seed_out: *mut u8,
) -> c_int {
    if preprocess_out.is_null() || seed_out.is_null() {
        return E_NULL;
    }
    let session =
        match session_from_raw(keys, keys_len, offset, signable_tx_hash, rerandomized_output, y) {
            Ok(s) => s,
            Err(e) => return e,
        };
    let (pre, seed) = preprocess(&session);
    if pre.len() != FCMP_PP_MSIG_PREPROCESS_SIZE {
        return E_BUFFER;
    }
    core::slice::from_raw_parts_mut(preprocess_out, pre.len()).copy_from_slice(&pre);
    core::slice::from_raw_parts_mut(seed_out, 32).copy_from_slice(&*seed);
    E_OK
}

unsafe fn others_from_raw<'a>(
    n_others: usize,
    other_indices: *const u16,
    other_preprocesses: *const u8,
) -> Result<Vec<(u16, &'a [u8])>, c_int> {
    if n_others == 0 || n_others > usize::from(FCMP_PP_MSIG_MAX_SIGNERS) {
        return Err(E_SIGNING_SET);
    }
    if other_indices.is_null() || other_preprocesses.is_null() {
        return Err(E_NULL);
    }
    let idx = core::slice::from_raw_parts(other_indices, n_others);
    let pres =
        core::slice::from_raw_parts(other_preprocesses, n_others * FCMP_PP_MSIG_PREPROCESS_SIZE);
    Ok(idx.iter().copied().zip(pres.chunks(FCMP_PP_MSIG_PREPROCESS_SIZE)).collect())
}

/// Round 2: produce this signer's share. The seed must be the one returned by
/// fcmp_pp_msig_sal_preprocess for `own_preprocess` (checked).
///
/// # Safety
/// Buffers as documented in fcmp_pp_msig.h.
#[no_mangle]
pub unsafe extern "C" fn fcmp_pp_msig_sal_sign(
    keys: *const u8,
    keys_len: usize,
    offset: *const u8,
    signable_tx_hash: *const u8,
    rerandomized_output: *const u8,
    y: *const u8,
    seed: *const u8,
    own_preprocess: *const u8,
    n_others: usize,
    other_indices: *const u16,
    other_preprocesses: *const u8,
    share_out: *mut u8,
) -> c_int {
    if seed.is_null() || own_preprocess.is_null() || share_out.is_null() {
        return E_NULL;
    }
    let session =
        match session_from_raw(keys, keys_len, offset, signable_tx_hash, rerandomized_output, y) {
            Ok(s) => s,
            Err(e) => return e,
        };
    let others = match others_from_raw(n_others, other_indices, other_preprocesses) {
        Ok(o) => o,
        Err(e) => return e,
    };
    let mut sd = Zeroizing::new([0u8; 32]);
    sd.copy_from_slice(core::slice::from_raw_parts(seed, 32));
    let own = core::slice::from_raw_parts(own_preprocess, FCMP_PP_MSIG_PREPROCESS_SIZE);
    match sign(&session, &sd, own, &others) {
        Ok((_, share)) => {
            core::slice::from_raw_parts_mut(share_out, 32).copy_from_slice(&share);
            E_OK
        }
        Err(e) => e,
    }
}

/// Aggregate: recompute own share from the seed, verify every other share and the final SA/L.
/// On E_INVALID_SHARE, *blamed_out is the 1-based index of the signer whose share is invalid.
///
/// # Safety
/// Buffers as documented in fcmp_pp_msig.h. sal_proof_out: FCMP_PP_SAL_PROOF_SIZE_V1 bytes.
#[no_mangle]
pub unsafe extern "C" fn fcmp_pp_msig_sal_complete(
    keys: *const u8,
    keys_len: usize,
    offset: *const u8,
    signable_tx_hash: *const u8,
    rerandomized_output: *const u8,
    y: *const u8,
    seed: *const u8,
    own_preprocess: *const u8,
    n_others: usize,
    other_indices: *const u16,
    other_preprocesses: *const u8,
    other_shares: *const u8,
    sal_proof_out: *mut u8,
    key_image_out: *mut u8,
    blamed_out: *mut u16,
) -> c_int {
    if seed.is_null() ||
        own_preprocess.is_null() ||
        other_shares.is_null() ||
        sal_proof_out.is_null() ||
        key_image_out.is_null() ||
        blamed_out.is_null()
    {
        return E_NULL;
    }
    *blamed_out = 0;
    let session =
        match session_from_raw(keys, keys_len, offset, signable_tx_hash, rerandomized_output, y) {
            Ok(s) => s,
            Err(e) => return e,
        };
    let pres = match others_from_raw(n_others, other_indices, other_preprocesses) {
        Ok(o) => o,
        Err(e) => return e,
    };
    let shares = core::slice::from_raw_parts(other_shares, n_others * 32);
    let mut others = vec![];
    for ((l, p), s) in pres.into_iter().zip(shares.chunks(32)) {
        let mut a = [0u8; 32];
        a.copy_from_slice(s);
        others.push((l, p, a));
    }
    let mut sd = Zeroizing::new([0u8; 32]);
    sd.copy_from_slice(core::slice::from_raw_parts(seed, 32));
    let own = core::slice::from_raw_parts(own_preprocess, FCMP_PP_MSIG_PREPROCESS_SIZE);
    match complete(&session, &sd, own, &others) {
        Ok((key_image, proof)) => {
            let mut buf = Vec::with_capacity(12 * 32);
            if proof.write(&mut buf).is_err() || buf.len() != 12 * 32 {
                return E_BUFFER;
            }
            core::slice::from_raw_parts_mut(sal_proof_out, 12 * 32).copy_from_slice(&buf);
            core::slice::from_raw_parts_mut(key_image_out, 32)
                .copy_from_slice(&key_image.to_bytes());
            E_OK
        }
        Err((e, blamed)) => {
            *blamed_out = blamed;
            e
        }
    }
}

#[cfg(test)]
mod tests;
