// Tests for the Veylorah FCMP++ multisig FFI. They drive the C ABI functions exactly as the
// wallet does (byte buffers in, byte buffers out).

use super::*;

use multiexp::BatchVerifier;
use monero_fcmp_plus_plus::{sal::SpendAuthAndLinkability, Output};
use rand_core::RngCore;

fn combinations(n: u16, k: usize) -> Vec<Vec<u16>> {
    fn rec(start: u16, n: u16, k: usize, cur: &mut Vec<u16>, out: &mut Vec<Vec<u16>>) {
        if cur.len() == k {
            out.push(cur.clone());
            return;
        }
        for i in start ..= n {
            cur.push(i);
            rec(i + 1, n, k, cur, out);
            cur.pop();
        }
    }
    let mut out = vec![];
    rec(1, n, k, &mut vec![], &mut out);
    out
}

/// Simulated cryptonote kex result: one additive share per (t-1)-subset E of signers, held by
/// every signer not in E.
struct Replicated {
    t: u16,
    n: u16,
    shares: Vec<(u32, Scalar)>, // (holder mask, s_E)
}

impl Replicated {
    fn random(t: u16, n: u16) -> Self {
        let all: u32 = (1u32 << n) - 1;
        let shares = combinations(n, usize::from(t - 1))
            .into_iter()
            .map(|e| {
                let mut ex = 0u32;
                for j in e {
                    ex |= 1 << (j - 1);
                }
                (all & !ex, Scalar::random(&mut OsRng))
            })
            .collect();
        Replicated { t, n, shares }
    }
    fn k_s(&self) -> Scalar {
        self.shares.iter().map(|(_, s)| *s).sum()
    }
    fn group_key(&self) -> EdwardsPoint {
        EdwardsPoint::generator() * self.k_s()
    }
    fn held(&self, i: u16) -> Vec<u8> {
        let mut out = vec![];
        for (m, s) in &self.shares {
            if m & (1 << (i - 1)) != 0 {
                out.extend_from_slice(&s.to_repr());
            }
        }
        out
    }
    fn pubkeys(&self) -> (Vec<u8>, Vec<u32>) {
        let mut pk = vec![];
        let mut masks = vec![];
        for (m, s) in &self.shares {
            pk.extend_from_slice(&(EdwardsPoint::generator() * s).to_bytes());
            masks.push(*m);
        }
        (pk, masks)
    }
    fn convert(&self, i: u16) -> Result<Vec<u8>, c_int> {
        let held = self.held(i);
        let (pk, masks) = self.pubkeys();
        convert_raw(self.t, self.n, i, &held, &pk, &masks, &self.group_key().to_bytes())
    }
    fn all_keys(&self) -> Vec<Vec<u8>> {
        (1 ..= self.n).map(|i| self.convert(i).unwrap()).collect()
    }
}

fn convert_raw(
    t: u16,
    n: u16,
    i: u16,
    held: &[u8],
    pk: &[u8],
    masks: &[u32],
    gk: &[u8; 32],
) -> Result<Vec<u8>, c_int> {
    let mut out = vec![0u8; fcmp_pp_msig_keys_size(n)];
    let mut len = 0usize;
    let r = unsafe {
        fcmp_pp_msig_keys_from_replicated(
            t,
            n,
            i,
            held.as_ptr(),
            held.len() / 32,
            pk.as_ptr(),
            masks.as_ptr(),
            masks.len(),
            gk.as_ptr(),
            out.as_mut_ptr(),
            out.len(),
            &mut len,
        )
    };
    if r != E_OK {
        return Err(r);
    }
    assert_eq!(len, out.len());
    Ok(out)
}

/// One input to spend: x = k_s + ext, y public, I = stand-in for Hp(O).
struct Spend {
    x: Scalar,
    ext: Scalar,
    y: Scalar,
    i_point: EdwardsPoint,
    rerand: [u8; 256],
    input: monero_fcmp_plus_plus::Input,
}

fn make_spend(rep: &Replicated, y_zero: bool) -> Spend {
    let ext = Scalar::random(&mut OsRng);
    let x = rep.k_s() + ext;
    let y = if y_zero { Scalar::ZERO } else { Scalar::random(&mut OsRng) };
    let o = EdwardsPoint::generator() * x + *crate::T * y;
    let i_point = EdwardsPoint::random(&mut OsRng);
    let c = EdwardsPoint::random(&mut OsRng);
    let rr = RerandomizedOutput::new(&mut OsRng, Output::new(o, i_point, c).unwrap());
    let mut rerand = [0u8; 256];
    let mut w = rerand.as_mut_slice();
    rr.write(&mut w).unwrap();
    Spend { x, ext, y, i_point, rerand, input: rr.input() }
}

struct Pre {
    pre: Vec<u8>,
    seed: [u8; 32],
}

fn pre(keys: &[u8], sp: &Spend, hash: &[u8; 32]) -> Result<Pre, c_int> {
    let mut p = vec![0u8; FCMP_PP_MSIG_PREPROCESS_SIZE];
    let mut seed = [0u8; 32];
    let r = unsafe {
        fcmp_pp_msig_sal_preprocess(
            keys.as_ptr(),
            keys.len(),
            sp.ext.to_repr().as_ptr(),
            hash.as_ptr(),
            sp.rerand.as_ptr(),
            sp.y.to_repr().as_ptr(),
            p.as_mut_ptr(),
            seed.as_mut_ptr(),
        )
    };
    if r != E_OK {
        return Err(r);
    }
    Ok(Pre { pre: p, seed })
}

fn flat(others: &[(u16, &Vec<u8>)]) -> (Vec<u16>, Vec<u8>) {
    let mut idx = vec![];
    let mut buf = vec![];
    for (i, p) in others {
        idx.push(*i);
        buf.extend_from_slice(p);
    }
    (idx, buf)
}

fn sign_raw(
    keys: &[u8],
    sp: &Spend,
    hash: &[u8; 32],
    me: &Pre,
    others: &[(u16, &Vec<u8>)],
) -> Result<[u8; 32], c_int> {
    let (idx, buf) = flat(others);
    let mut share = [0u8; 32];
    let r = unsafe {
        fcmp_pp_msig_sal_sign(
            keys.as_ptr(),
            keys.len(),
            sp.ext.to_repr().as_ptr(),
            hash.as_ptr(),
            sp.rerand.as_ptr(),
            sp.y.to_repr().as_ptr(),
            me.seed.as_ptr(),
            me.pre.as_ptr(),
            idx.len(),
            idx.as_ptr(),
            buf.as_ptr(),
            share.as_mut_ptr(),
        )
    };
    if r != E_OK {
        return Err(r);
    }
    Ok(share)
}

fn complete_raw(
    keys: &[u8],
    sp: &Spend,
    hash: &[u8; 32],
    me: &Pre,
    others: &[(u16, &Vec<u8>, [u8; 32])],
) -> Result<([u8; 384], [u8; 32]), (c_int, u16)> {
    let (idx, buf) = flat(&others.iter().map(|(i, p, _)| (*i, *p)).collect::<Vec<_>>());
    let mut shares = vec![];
    for (_, _, s) in others {
        shares.extend_from_slice(s);
    }
    let mut proof = [0u8; 384];
    let mut ki = [0u8; 32];
    let mut blamed = 0u16;
    let r = unsafe {
        fcmp_pp_msig_sal_complete(
            keys.as_ptr(),
            keys.len(),
            sp.ext.to_repr().as_ptr(),
            hash.as_ptr(),
            sp.rerand.as_ptr(),
            sp.y.to_repr().as_ptr(),
            me.seed.as_ptr(),
            me.pre.as_ptr(),
            idx.len(),
            idx.as_ptr(),
            buf.as_ptr(),
            shares.as_ptr(),
            proof.as_mut_ptr(),
            ki.as_mut_ptr(),
            &mut blamed,
        )
    };
    if r != E_OK {
        return Err((r, blamed));
    }
    Ok((proof, ki))
}

fn verify_sal(proof: &[u8; 384], hash: [u8; 32], sp: &Spend, ki: &[u8; 32]) -> bool {
    let sig = SpendAuthAndLinkability::read(&mut proof.as_slice()).unwrap();
    let l = read_point(ki).unwrap();
    let mut v = BatchVerifier::new(1);
    if sig.verify(&mut OsRng, &mut v, hash, &sp.input, l).is_err() {
        return false;
    }
    v.verify_vartime()
}

fn rand_hash() -> [u8; 32] {
    let mut h = [0u8; 32];
    OsRng.fill_bytes(&mut h);
    h
}

/// Full protocol for one signing set, with `order` = message order (first = proposer, last =
/// finaliser). Every signer except the finaliser releases its share; the finaliser aggregates.
fn run(
    keys: &[Vec<u8>],
    sp: &Spend,
    hash: &[u8; 32],
    order: &[u16],
) -> Result<([u8; 384], [u8; 32]), (c_int, u16)> {
    let pres: Vec<Pre> =
        order.iter().map(|i| pre(&keys[usize::from(*i - 1)], sp, hash).unwrap()).collect();
    let mut shares = vec![];
    for (k, i) in order.iter().enumerate().take(order.len() - 1) {
        let others: Vec<(u16, &Vec<u8>)> = order
            .iter()
            .zip(&pres)
            .filter(|(j, _)| *j != i)
            .map(|(j, p)| (*j, &p.pre))
            .collect();
        shares.push(sign_raw(&keys[usize::from(*i - 1)], sp, hash, &pres[k], &others).unwrap());
    }
    let fin = order.len() - 1;
    let others: Vec<(u16, &Vec<u8>, [u8; 32])> =
        (0 .. fin).map(|k| (order[k], &pres[k].pre, shares[k])).collect();
    complete_raw(&keys[usize::from(order[fin] - 1)], sp, hash, &pres[fin], &others)
}

fn check_all_subsets(t: u16, n: u16) {
    let rep = Replicated::random(t, n);
    let keys = rep.all_keys();
    let mut count = 0;
    for subset in combinations(n, usize::from(t)) {
        // rotate so every member of the subset is the finaliser once
        for rot in 0 .. subset.len() {
            let mut order = subset.clone();
            order.rotate_left(rot);
            let sp = make_spend(&rep, count % 2 == 0);
            let hash = rand_hash();
            let (proof, ki) = run(&keys, &sp, &hash, &order).unwrap();
            assert_eq!(ki, (sp.i_point * sp.x).to_bytes(), "L must be x*Hp(O)");
            assert!(verify_sal(&proof, hash, &sp, &ki), "{t}-of-{n} {order:?}");
            assert!(!verify_sal(&proof, rand_hash(), &sp, &ki), "bound to signable tx hash");
            count += 1;
        }
    }
    assert!(count > 0);
}

#[test]
fn preprocess_size_constant() {
    let rep = Replicated::random(2, 3);
    let keys = rep.all_keys();
    let sp = make_spend(&rep, false);
    let p = pre(&keys[0], &sp, &rand_hash()).unwrap();
    assert_eq!(p.pre.len(), FCMP_PP_MSIG_PREPROCESS_SIZE);
}

#[test]
fn keys_conversion_matches_group_key() {
    for (t, n) in [(2u16, 2u16), (2, 3), (3, 3), (2, 4), (3, 5), (4, 5), (5, 7)] {
        let rep = Replicated::random(t, n);
        for i in 1 ..= n {
            let k = rep.convert(i).unwrap();
            let (mut tt, mut nn, mut ii, mut gk) = (0u16, 0u16, 0u16, [0u8; 32]);
            assert_eq!(
                unsafe {
                    fcmp_pp_msig_keys_info(k.as_ptr(), k.len(), &mut tt, &mut nn, &mut ii, gk.as_mut_ptr())
                },
                E_OK
            );
            assert_eq!((tt, nn, ii), (t, n, i));
            assert_eq!(gk, rep.group_key().to_bytes());
        }
    }
}

#[test]
fn sign_2_of_2_all_orders() {
    check_all_subsets(2, 2);
}

#[test]
fn sign_2_of_3_every_subset_and_finaliser() {
    check_all_subsets(2, 3);
}

#[test]
fn sign_3_of_5_every_subset_and_finaliser() {
    check_all_subsets(3, 5);
}

#[test]
fn reject_bad_share_and_blame_signer() {
    let rep = Replicated::random(2, 3);
    let keys = rep.all_keys();
    let sp = make_spend(&rep, false);
    let hash = rand_hash();
    let p1 = pre(&keys[0], &sp, &hash).unwrap();
    let p3 = pre(&keys[2], &sp, &hash).unwrap();
    let mut s3 = sign_raw(&keys[2], &sp, &hash, &p3, &[(1, &p1.pre)]).unwrap();
    s3[0] ^= 1;
    match complete_raw(&keys[0], &sp, &hash, &p1, &[(3, &p3.pre, s3)]) {
        Err((E_INVALID_SHARE, 3)) => {}
        other => panic!("expected blame of signer 3, got {:?}", other.map(|_| ())),
    }
}

#[test]
fn reject_wrong_key_image_share_and_blame_signer() {
    // Signer 2 lies about its key-image share (addendum bytes after the nonce commitments).
    let rep = Replicated::random(2, 3);
    let keys = rep.all_keys();
    let sp = make_spend(&rep, false);
    let hash = rand_hash();
    let p1 = pre(&keys[0], &sp, &hash).unwrap();
    let p2 = pre(&keys[1], &sp, &hash).unwrap();
    let mut forged = p2.pre.clone();
    let off = FCMP_PP_MSIG_PREPROCESS_SIZE - 64;
    let fake = EdwardsPoint::random(&mut OsRng).to_bytes();
    forged[off .. off + 32].copy_from_slice(&fake);
    // signer 2 signs honestly with its real preprocess, but publishes the forged one
    let s2 = sign_raw(&keys[1], &sp, &hash, &p2, &[(1, &p1.pre)]).unwrap();
    match complete_raw(&keys[0], &sp, &hash, &p1, &[(2, &forged, s2)]) {
        Err((E_INVALID_SHARE, 2)) => {}
        other => panic!("expected blame of signer 2, got {:?}", other.map(|_| ())),
    }
}

#[test]
fn reject_wrong_key_image_offset() {
    // A signer using the wrong derivation offset (=> wrong x, wrong key image) is refused before any
    // nonce is committed: the opening O = (K_s + offset) G + y T does not hold.
    let rep = Replicated::random(2, 3);
    let keys = rep.all_keys();
    let mut sp = make_spend(&rep, false);
    sp.ext += Scalar::ONE;
    assert_eq!(pre(&keys[0], &sp, &rand_hash()).err(), Some(E_OPENING));
}

#[test]
fn reject_replayed_nonce_for_other_transaction() {
    // A stored seed replayed for a different signable tx hash / rerandomization must not produce a
    // share: the regenerated preprocess differs from the recorded one.
    let rep = Replicated::random(2, 3);
    let keys = rep.all_keys();
    let sp = make_spend(&rep, false);
    let hash = rand_hash();
    let p1 = pre(&keys[0], &sp, &hash).unwrap();
    let p2 = pre(&keys[1], &sp, &hash).unwrap();
    let other_hash = rand_hash();
    let p2_other = pre(&keys[1], &sp, &other_hash).unwrap();
    assert_eq!(
        sign_raw(&keys[0], &sp, &other_hash, &p1, &[(2, &p2_other.pre)]).err(),
        Some(E_PREPROCESS_MISMATCH)
    );
    // replay across a different re-randomization of the same output
    let sp2 = make_spend(&rep, false);
    assert!(sign_raw(&keys[0], &sp2, &hash, &p1, &[(2, &p2.pre)]).is_err());
    // a seed presented with somebody else's preprocess
    let forged = Pre { pre: p2.pre.clone(), seed: p1.seed };
    assert_eq!(
        sign_raw(&keys[0], &sp, &hash, &forged, &[(2, &p2.pre)]).err(),
        Some(E_PREPROCESS_MISMATCH)
    );
}

#[test]
fn identical_retry_is_deterministic() {
    // Re-running round 2 with the same seed and the *same* commitment set gives the same share
    // (no new information). Using it with a different commitment set is what the wallet forbids by
    // erasing the seed before releasing a share; see nonce_reuse_with_other_set_leaks_share.
    let rep = Replicated::random(2, 3);
    let keys = rep.all_keys();
    let sp = make_spend(&rep, true);
    let hash = rand_hash();
    let p1 = pre(&keys[0], &sp, &hash).unwrap();
    let p2 = pre(&keys[1], &sp, &hash).unwrap();
    let a = sign_raw(&keys[0], &sp, &hash, &p1, &[(2, &p2.pre)]).unwrap();
    let b = sign_raw(&keys[0], &sp, &hash, &p1, &[(2, &p2.pre)]).unwrap();
    assert_eq!(a, b);
}

#[test]
fn nonce_reuse_with_other_set_changes_share() {
    // Documents the hazard the wallet's erase-before-release rule exists for: the same seed with a
    // different co-signer commitment yields a *different* share for the same nonce, i.e. two linear
    // equations in (nonce, key share). The FFI cannot detect this; the wallet must.
    let rep = Replicated::random(2, 3);
    let keys = rep.all_keys();
    let sp = make_spend(&rep, true);
    let hash = rand_hash();
    let p1 = pre(&keys[0], &sp, &hash).unwrap();
    let p2 = pre(&keys[1], &sp, &hash).unwrap();
    let p2b = pre(&keys[1], &sp, &hash).unwrap();
    let a = sign_raw(&keys[0], &sp, &hash, &p1, &[(2, &p2.pre)]).unwrap();
    let b = sign_raw(&keys[0], &sp, &hash, &p1, &[(2, &p2b.pre)]).unwrap();
    assert_ne!(a, b);
}

#[test]
fn reject_tampered_proposal() {
    // The co-signer rebuilt the proposal from its own view key and signs that hash; a proposer
    // whose (tampered) proposal differs cannot aggregate: the co-signer's share is invalid for it.
    let rep = Replicated::random(2, 3);
    let keys = rep.all_keys();
    let sp = make_spend(&rep, false);
    let hash_proposer = rand_hash();
    let hash_cosigner = rand_hash();
    let p1 = pre(&keys[0], &sp, &hash_proposer).unwrap();
    let p2 = pre(&keys[1], &sp, &hash_cosigner).unwrap();
    let s2 = sign_raw(&keys[1], &sp, &hash_cosigner, &p2, &[(1, &p1.pre)]).unwrap();
    assert!(complete_raw(&keys[0], &sp, &hash_proposer, &p1, &[(2, &p2.pre, s2)]).is_err());
    // tampered re-randomized output (O~ changed) is refused outright
    let mut bad = make_spend(&rep, false);
    bad.rerand[0 .. 32].copy_from_slice(&EdwardsPoint::random(&mut OsRng).to_bytes());
    assert!(pre(&keys[0], &bad, &hash_proposer).is_err());
}

#[test]
fn reject_signing_set_errors() {
    let rep = Replicated::random(2, 3);
    let keys = rep.all_keys();
    let sp = make_spend(&rep, false);
    let hash = rand_hash();
    let p1 = pre(&keys[0], &sp, &hash).unwrap();
    let p2 = pre(&keys[1], &sp, &hash).unwrap();
    // self as "other"
    assert_eq!(sign_raw(&keys[0], &sp, &hash, &p1, &[(1, &p2.pre)]).err(), Some(E_SIGNING_SET));
    // out of range
    assert_eq!(sign_raw(&keys[0], &sp, &hash, &p1, &[(4, &p2.pre)]).err(), Some(E_SIGNING_SET));
    // too many
    let p3 = pre(&keys[2], &sp, &hash).unwrap();
    assert_eq!(
        sign_raw(&keys[0], &sp, &hash, &p1, &[(2, &p2.pre), (3, &p3.pre)]).err(),
        Some(E_SIGNING_SET)
    );
    // garbage preprocess
    let junk = vec![0xffu8; FCMP_PP_MSIG_PREPROCESS_SIZE];
    assert_eq!(sign_raw(&keys[0], &sp, &hash, &p1, &[(2, &junk)]).err(), Some(E_ENCODING));
}

#[test]
fn reject_bad_key_conversion_inputs() {
    let rep = Replicated::random(2, 3);
    let (pk, masks) = rep.pubkeys();
    let held = rep.held(1);
    // wrong group key
    let wrong = EdwardsPoint::random(&mut OsRng).to_bytes();
    assert_eq!(convert_raw(2, 3, 1, &held, &pk, &masks, &wrong).err(), Some(E_GROUP_KEY));
    // a share claimed by the wrong number of holders
    let mut m2 = masks.clone();
    m2[0] = 0b111;
    assert_eq!(
        convert_raw(2, 3, 1, &held, &pk, &m2, &rep.group_key().to_bytes()).err(),
        Some(E_SHARE_SET)
    );
    // missing one of my shares
    assert_eq!(
        convert_raw(2, 3, 1, &held[.. 32], &pk, &masks, &rep.group_key().to_bytes()).err(),
        Some(E_OWN_SHARES)
    );
    // claiming a share I do not hold (signer 1 presents signer 2's set)
    assert_eq!(
        convert_raw(2, 3, 1, &rep.held(2), &pk, &masks, &rep.group_key().to_bytes()).err(),
        Some(E_OWN_SHARES)
    );
    // wrong number of shares
    assert_eq!(
        convert_raw(2, 3, 1, &held, &pk[.. 64], &masks[.. 2], &rep.group_key().to_bytes()).err(),
        Some(E_SHARE_SET)
    );
    // garbage keys blob
    let (mut t, mut n, mut i, mut gk) = (0u16, 0u16, 0u16, [0u8; 32]);
    let junk = [7u8; 40];
    assert_eq!(
        unsafe { fcmp_pp_msig_keys_info(junk.as_ptr(), junk.len(), &mut t, &mut n, &mut i, gk.as_mut_ptr()) },
        E_KEYS
    );
}
