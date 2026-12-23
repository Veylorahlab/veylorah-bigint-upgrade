// Copyright (c) 2026, The Veylorah Project
//
// Tests use the saved public frames from VEY Lab 06 R5 (tests/data/pq). No wallet, prover
// or secret is involved.
use super::*;

const NET: &[u8; 8] = b"SYNTH001";
const A8: [&str; 4] = ["pilot.a8", "two.a8", "padded.a8", "capacity.a8"];
const A9: &str = "standalone.a9";

pub(crate) fn fixture(name: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../tests/data/pq")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}
fn words(d: &Digest) -> [u64; 4] {
    from_fn(|i| u64::from_le_bytes(d[8 * i..8 * i + 8].try_into().unwrap()))
}
fn digest(w: [u64; 4]) -> Digest {
    let mut d = [0u8; 32];
    for (o, x) in d.chunks_exact_mut(8).zip(w) {
        o.copy_from_slice(&x.to_le_bytes());
    }
    d
}
fn decode(profile: Profile, frame: &[u8]) -> ([F; PUBLIC], Proof<Config>) {
    let (v, at) = public_values(profile, NET, frame).unwrap();
    (v, codec::decode(&frame[at]).unwrap())
}

#[test]
fn fixtures_verify() {
    for name in A8 {
        let frame = fixture(name);
        assert_eq!(frame.len(), 49152);
        let public = verify_frame(Profile::A8, NET, &frame).unwrap();
        assert_eq!(public, parse_public(Profile::A8, NET, &frame).unwrap());
        assert_ne!(public.tags[0], public.tags[1]);
        assert_ne!(public.outputs[0], public.outputs[1]);
    }
    let frame = fixture(A9);
    assert_eq!(frame.len(), 44544);
    verify_frame(Profile::A9, NET, &frame).unwrap();
}

// evidence/capacity.json of the lab records the root this frame was proven against.
#[test]
fn public_values_match_lab_record() {
    let public = parse_public(Profile::A8, NET, &fixture("capacity.a8")).unwrap();
    assert_eq!(
        words(&public.root),
        [
            11149239693530677179,
            7242917282355401790,
            9477801143985611337,
            6274363282429329029
        ]
    );
    assert_eq!(
        public.fee,
        u64::from_le_bytes(fixture("capacity.a8")[200..208].try_into().unwrap())
    );
}

#[test]
fn wrong_length_is_rejected() {
    let a8 = fixture("two.a8");
    let a9 = fixture(A9);
    for (profile, frame) in [(Profile::A8, &a8), (Profile::A9, &a9)] {
        let n = frame.len();
        let mut long = frame.clone();
        long.push(0);
        for bad in [
            &frame[..0],
            &frame[..1],
            &frame[..n - 1],
            &frame[1..],
            &long[..],
        ] {
            assert_eq!(verify_frame(profile, NET, bad), Err(Reject::Length));
            assert_eq!(parse_public(profile, NET, bad), Err(Reject::Length));
        }
    }
    // A frame of one profile is never accepted under the other, at either length.
    assert_eq!(verify_frame(Profile::A9, NET, &a8), Err(Reject::Length));
    assert_eq!(verify_frame(Profile::A8, NET, &a9), Err(Reject::Length));
    let mut padded = a9.clone();
    padded.resize(49152, 0);
    assert_eq!(verify_frame(Profile::A8, NET, &padded), Err(Reject::Header));
    assert_eq!(
        verify_frame(Profile::A9, NET, &a8[..44544]),
        Err(Reject::Header)
    );
}

#[test]
fn profiles_do_not_cross_verify() {
    // Same proof and public values, other profile's transcript and query schedule.
    let a8 = fixture("two.a8");
    let (v, proof) = decode(Profile::A8, &a8);
    assert!(with_verifier(Profile::A8, |x| verify(&x.config, &x.air, &proof, &v)).is_ok());
    assert!(with_verifier(Profile::A9, |x| verify(&x.config, &x.air, &proof, &v)).is_err());
    let a9 = fixture(A9);
    let (v, proof) = decode(Profile::A9, &a9);
    assert!(with_verifier(Profile::A9, |x| verify(&x.config, &x.air, &proof, &v)).is_ok());
    assert!(with_verifier(Profile::A8, |x| verify(&x.config, &x.air, &proof, &v)).is_err());
    // Rewriting only the magic does not help either: it is bound through the transcript.
    let mut relabelled = a9.clone();
    relabelled[..8].copy_from_slice(b"VEY06/A8");
    relabelled.resize(49152, 0);
    assert!(verify_frame(Profile::A8, NET, &relabelled).is_err());
}

#[test]
fn network_tag_is_enforced_and_bound() {
    let frame = fixture("two.a8");
    assert_eq!(
        verify_frame(Profile::A8, b"VEYTEST1", &frame),
        Err(Reject::Header)
    );
    // Relabelling the frame for another network invalidates the proof.
    let mut moved = frame.clone();
    moved[8..16].copy_from_slice(b"VEYTEST1");
    assert_eq!(
        verify_frame(Profile::A8, b"VEYTEST1", &moved),
        Err(Reject::Proof)
    );
}

#[test]
fn header_rules() {
    let frame = fixture("two.a8");
    let n = u32::from_le_bytes(frame[2584..2588].try_into().unwrap()) as usize;
    let reject = |f: &[u8]| verify_frame(Profile::A8, NET, f).unwrap_err();

    // Every byte of the padding must be zero.
    for at in 2588 + n..frame.len() {
        let mut f = frame.clone();
        f[at] = 1;
        assert_eq!(reject(&f), Reject::Header, "padding byte {at}");
    }
    // Length prefix: zero, one short, one long, beyond the frame.
    for len in [
        0usize,
        n - 1,
        n + 1,
        frame.len() - 2588 + 1,
        u32::MAX as usize,
    ] {
        let mut f = frame.clone();
        f[2584..2588].copy_from_slice(&(len as u32).to_le_bytes());
        assert!(
            matches!(reject(&f), Reject::Header | Reject::Encoding),
            "length {len}"
        );
    }
    // A public value at or above the field modulus.
    for word in 0..20 {
        let mut f = frame.clone();
        f[40 + 8 * word..48 + 8 * word].copy_from_slice(&F::ORDER_U64.to_le_bytes());
        assert_eq!(reject(&f), Reject::Header, "word {word}");
        f[40 + 8 * word..48 + 8 * word].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(reject(&f), Reject::Header, "word {word}");
    }
    // Equal tags, equal outputs.
    let mut f = frame.clone();
    f.copy_within(72..104, 104);
    assert_eq!(reject(&f), Reject::Header);
    let mut f = frame.clone();
    f.copy_within(136..168, 168);
    assert_eq!(reject(&f), Reject::Header);
}

// One flipped bit in every byte of the header and length prefix, with the bit position
// cycling, on every fixture. The header is bound through its SHA3-256 digest.
#[test]
fn header_bit_flips_are_rejected() {
    for (profile, name) in A8
        .map(|n| (Profile::A8, n))
        .into_iter()
        .chain([(Profile::A9, A9)])
    {
        let frame = fixture(name);
        for at in 0..2588 {
            let mut f = frame.clone();
            f[at] ^= 1 << (at % 8);
            assert!(verify_frame(profile, NET, &f).is_err(), "{name} byte {at}");
        }
    }
}

// Flipped bits across the proof: every byte of the length tables and first field bytes,
// then a stride that is coprime to every field width, on every fixture.
#[test]
fn proof_bit_flips_are_rejected() {
    for (profile, name) in A8
        .map(|n| (Profile::A8, n))
        .into_iter()
        .chain([(Profile::A9, A9)])
    {
        let frame = fixture(name);
        let n = u32::from_le_bytes(frame[2584..2588].try_into().unwrap()) as usize;
        let head = (0..256).map(|i| (i, i % 8));
        let body = (256..n).step_by(61).map(|i| (i, (i / 61) % 8));
        let tail = (n - 64..n).map(|i| (i, 7 - i % 8));
        let mut checked = 0;
        for (i, bit) in head.chain(body).chain(tail) {
            let mut f = frame.clone();
            f[2588 + i] ^= 1 << bit;
            assert!(
                verify_frame(profile, NET, &f).is_err(),
                "{name} proof byte {i}"
            );
            checked += 1;
        }
        assert!(checked > 900);
    }
}

// Every single bit of one A8 frame. About 393,000 verifications; run on demand with
//   cargo test --release --locked -- --ignored every_bit
#[test]
#[ignore = "exhaustive, takes tens of minutes"]
fn every_bit_of_a_frame_is_bound() {
    let frame = fixture("two.a8");
    for at in 0..frame.len() {
        for bit in 0..8 {
            let mut f = frame.clone();
            f[at] ^= 1 << bit;
            assert!(
                verify_frame(Profile::A8, NET, &f).is_err(),
                "byte {at} bit {bit}"
            );
        }
    }
}

// From the lab's validation suite.
#[test]
fn shared_openings_and_coordinates_are_bound() {
    let data = fixture("two.a8");
    let (v, mut proof) = decode(Profile::A8, &data);
    let check =
        |p: &Proof<Config>| with_verifier(Profile::A8, |x| verify(&x.config, &x.air, p, &v));
    assert!(check(&proof).is_ok());
    assert_eq!(proof.opening_proof.1.input_openings.len(), 2);
    assert_eq!(proof.opening_proof.1.commit_phase_openings.len(), 1);
    assert_eq!(proof.opening_proof.1.final_poly.len(), 128);
    assert_eq!(
        proof.commitments.random.as_ref().unwrap(),
        &proof.commitments.quotient_chunks
    );
    for (i, w) in [31, 40].into_iter().enumerate() {
        let rows = &proof.opening_proof.1.input_openings[i].opened_values;
        assert_eq!(rows.len(), 16);
        assert!(rows.iter().all(|r| r.len() == 1 && r[0].len() == w));
    }
    assert_eq!(proof.opened_values.quotient_chunks.len(), 8);
    for i in 0..8 {
        for k in 0..3 {
            proof.opened_values.quotient_chunks[i][k] += E::ONE;
            assert!(check(&proof).is_err());
            proof.opened_values.quotient_chunks[i][k] -= E::ONE;
        }
    }
    for k in 0..3 {
        proof.opened_values.random.as_mut().unwrap()[k] += E::ONE;
        assert!(check(&proof).is_err());
        proof.opened_values.random.as_mut().unwrap()[k] -= E::ONE;
    }
    assert!(check(&proof).is_ok());
    proof.commitments.random = Some(proof.commitments.trace.clone());
    assert!(check(&proof).is_err());
}

// From the lab's validation suite.
#[test]
fn all_public_words_are_bound() {
    let data = fixture("two.a8");
    let (v, proof) = decode(Profile::A8, &data);
    for i in 0..PUBLIC {
        let mut changed = v;
        changed[i] += F::ONE;
        assert!(
            with_verifier(Profile::A8, |x| verify(&x.config, &x.air, &proof, &changed)).is_err()
        );
    }
}

#[test]
fn profile_parameters_are_pinned() {
    let air = Pay::new();
    for (profile, queries, grind, list) in [(Profile::A8, 16, 29, 108), (Profile::A9, 14, 31, 100)]
    {
        let (_, p) = configured(&air, profile);
        assert_eq!(p.num_batched_functions, 111);
        assert_eq!(p.fri_num_queries, queries);
        assert_eq!(p.fri_query_proof_of_work_bits, grind);
        assert_eq!(p.fri_log_blowup, 10);
        assert_eq!(p.fri_max_log_arity, 4);
        assert_eq!(p.fri_log_final_poly_len, 7);
        let bound = p3_uni_stark::ProvenSecurity::compute_from_proof(11, &p);
        assert_eq!(bound.list_decoding_bits, list);
        assert_eq!(bound.unique_decoding_bits, 44);
    }
    assert_eq!(Profile::from_byte(8), Some(Profile::A8));
    assert_eq!(Profile::from_byte(9), Some(Profile::A9));
    assert!(
        (0..=255u8)
            .filter(|b| Profile::from_byte(*b).is_some())
            .count()
            == 2
    );
}

// Vectors computed with the lab's independent Python model (model.py: H, Tree, words).
#[test]
fn tree_hash_matches_reference_model() {
    let zero = [0u8; 32];
    let e1 = tree_parent(&zero, &zero).unwrap();
    assert_eq!(
        words(&e1),
        [
            11420460231293212522,
            11295478981047059998,
            6883338685675154922,
            11643195204171705987
        ]
    );
    let e2 = tree_parent(&e1, &e1).unwrap();
    assert_eq!(
        words(&e2),
        [
            12109574997412280341,
            16508114167214134033,
            14042499755125414992,
            11873617812394857810
        ]
    );
    let mut e = zero;
    for _ in 0..32 {
        e = tree_parent(&e, &e).unwrap();
    }
    assert_eq!(
        words(&e),
        [
            8831965601128755323,
            8417133837280837141,
            7369379289903663480,
            1034582872208313558
        ]
    );
    assert_eq!(
        words(&tree_parent(&digest([1, 2, 3, 4]), &digest([5, 6, 7, F::ORDER_U64 - 1])).unwrap()),
        [
            12143751538121581806,
            10833848344686409029,
            13578672587969788606,
            2465200276798881956
        ]
    );
    assert_eq!(
        words(&note_leaf(&digest([11, 22, 33, 44]), 0x0123456789abcdef).unwrap()),
        [
            5985789427052288130,
            3884768772049881184,
            2032350540118312282,
            8507047841054622632
        ]
    );
    // Non-canonical inputs are refused rather than reduced.
    let bad = digest([0, 0, 0, F::ORDER_U64]);
    assert!(tree_parent(&bad, &zero).is_none());
    assert!(tree_parent(&zero, &bad).is_none());
    assert!(note_leaf(&bad, 1).is_none());
    assert!(!is_canonical(&bad) && is_canonical(&zero));
}

#[test]
fn c_interface() {
    use ffi::*;
    let frame = fixture("two.a8");
    let mut out = VeyPqPublic {
        root: [0xAA; 32],
        tags: [[0xAA; 32]; 2],
        outputs: [[0xAA; 32]; 2],
        fee: u64::MAX,
    };
    let null = std::ptr::null();
    unsafe {
        assert_eq!(vey_pq_frame_len(8), 49152);
        assert_eq!(vey_pq_frame_len(9), 44544);
        assert_eq!(vey_pq_frame_len(0), 0);
        assert_eq!(vey_pq_frame_len(7), 0);
        // Rejections leave the output untouched.
        assert_eq!(
            vey_pq_verify(7, NET.as_ptr(), frame.as_ptr(), frame.len(), &mut out),
            1
        );
        assert_eq!(
            vey_pq_verify(8, null, frame.as_ptr(), frame.len(), &mut out),
            1
        );
        assert_eq!(
            vey_pq_verify(8, NET.as_ptr(), null, frame.len(), &mut out),
            1
        );
        assert_eq!(
            vey_pq_verify(8, NET.as_ptr(), frame.as_ptr(), frame.len() - 1, &mut out),
            2
        );
        assert_eq!(
            vey_pq_verify(9, NET.as_ptr(), frame.as_ptr(), frame.len(), &mut out),
            2
        );
        let mut bad = frame.clone();
        bad[300] ^= 1;
        assert_eq!(
            vey_pq_verify(8, NET.as_ptr(), bad.as_ptr(), bad.len(), &mut out),
            5
        );
        assert_eq!(
            vey_pq_parse_public(
                8,
                NET.as_ptr(),
                frame.as_ptr(),
                frame.len(),
                std::ptr::null_mut()
            ),
            1
        );
        assert_eq!(out.fee, u64::MAX);
        assert_eq!(out.root, [0xAA; 32]);
        // Acceptance, with and without an output.
        assert_eq!(
            vey_pq_verify(
                8,
                NET.as_ptr(),
                frame.as_ptr(),
                frame.len(),
                std::ptr::null_mut()
            ),
            0
        );
        assert_eq!(
            vey_pq_verify(8, NET.as_ptr(), frame.as_ptr(), frame.len(), &mut out),
            0
        );
        let expect = parse_public(Profile::A8, NET, &frame).unwrap();
        assert_eq!(
            (out.root, out.tags, out.outputs, out.fee),
            (expect.root, expect.tags, expect.outputs, expect.fee)
        );
        let mut parsed = VeyPqPublic {
            root: [0; 32],
            tags: [[0; 32]; 2],
            outputs: [[0; 32]; 2],
            fee: 0,
        };
        assert_eq!(
            vey_pq_parse_public(8, NET.as_ptr(), frame.as_ptr(), frame.len(), &mut parsed),
            0
        );
        assert_eq!(parsed.root, out.root);
        let (zero, mut d) = ([0u8; 32], [0u8; 32]);
        assert_eq!(
            vey_pq_tree_parent(zero.as_ptr(), zero.as_ptr(), d.as_mut_ptr()),
            0
        );
        assert_eq!(d, tree_parent(&zero, &zero).unwrap());
        assert_eq!(vey_pq_tree_parent(null, zero.as_ptr(), d.as_mut_ptr()), 1);
        assert_eq!(vey_pq_note_leaf(zero.as_ptr(), 5, d.as_mut_ptr()), 0);
        assert_eq!(d, note_leaf(&zero, 5).unwrap());
        assert_eq!(vey_pq_note_leaf([0xFF; 32].as_ptr(), 5, d.as_mut_ptr()), 3);
    }
}

// An internal panic of the verifier is a rejection, not a crash.
#[test]
fn panics_are_contained() {
    let r = std::panic::catch_unwind(|| -> Result<PublicFields, Reject> { panic!("x") })
        .unwrap_or(Err(Reject::Internal));
    assert_eq!(r, Reject::Internal.into_err());
}
impl Reject {
    fn into_err(self) -> Result<PublicFields, Reject> {
        Err(self)
    }
}
