//! Deterministic output vectors for Veylorah's FCMP++ Rust code.
//!
//! Every value printed here is a pure function of fixed seeds: field arithmetic, curve
//! arithmetic, hash to point, generators, tree hashes, complete FCMP++ proofs and a FROST
//! multisig SA/L signature. Two builds of the FCMP++ crates which print the same text produce the
//! same bytes for the same inputs.
//!
//! `fcmp-vectors` prints the vectors. `fcmp-vectors --check FILE` compares them with a file
//! written earlier and exits non-zero on any difference. `cargo test --release` runs
//! `tests/baseline.rs`, which compares them with `baseline-0.5.5.txt`, the vectors written by the
//! crypto-bigint 0.5.5 build.
//!
//! This crate deliberately uses nothing from crypto-bigint, so the same source builds against
//! the tree before and after the upgrade.

#![allow(non_snake_case)]

use std::{collections::HashMap, fmt::Write as _, sync::LazyLock};

use rand_core::{RngCore, CryptoRng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use zeroize::Zeroizing;

use ciphersuite::{
  group::{
    ff::{Field, PrimeField, FromUniformBytes},
    Group, GroupEncoding,
  },
  Ciphersuite,
};
use dalek_ff_group::{Ed25519, EdwardsPoint, Scalar, FieldElement};
use helioselene::{
  Field25519, HelioseleneField, Helios, HeliosPoint, Selene, SelenePoint,
};

use ec_divisors::{DivisorCurve, ScalarDecomposition};
use full_chain_membership_proofs::{tree::hash_grow, LAYER_ONE_LEN, LAYER_TWO_LEN};

use flexible_transcript::{RecommendedTranscript, Transcript as _};
use modular_frost::{
  sign::{AlgorithmSignMachine, CachedPreprocess, SignMachine as _, SignatureMachine as _, Writable},
  Participant, ThresholdKeys,
};

use monero_fcmp_plus_plus::{
  fcmps::{
    BranchBlind, Branches, CBlind, Fcmp, IBlind, IBlindBlind, OBlind, OutputBlinds, Path, TreeRoot,
  },
  sal::{
    legacy_multisig::SalLegacyAlgorithm, OpenedInputTuple, RerandomizedOutput,
    SpendAuthAndLinkability,
  },
  Curves, FcmpPlusPlus, Output, FCMP_PARAMS, HELIOS_FCMP_GENERATORS, SELENE_FCMP_GENERATORS,
};
use monero_fcmp_plus_plus_generators::{
  FCMP_PLUS_PLUS_U, FCMP_PLUS_PLUS_V, HELIOS_HASH_INIT, SELENE_HASH_INIT,
};
use monero_ed25519::CompressedPoint;

// The multisig FFI of the C interface crate, compiled from the tree this crate is built against.
// That crate is a static library only, so it cannot be a dependency.
#[allow(dead_code, clippy::all)]
#[path = "../../../src/fcmp_pp/fcmp_pp_rust/src/msig.rs"]
mod msig;

// `msig.rs` expects this at the crate root, as `fcmp_pp_rust` defines it
pub(crate) static T: LazyLock<EdwardsPoint> = LazyLock::new(|| {
  Ed25519::read_G(&mut CompressedPoint::T.to_bytes().as_slice())
    .expect("couldn't decompress `CompressedPoint::T`")
});

/// A ChaCha20 stream which depends on nothing but the label.
fn rng(label: &str) -> ChaCha20Rng {
  let mut seed = [0; 32];
  assert!(label.len() <= 32);
  seed[.. label.len()].copy_from_slice(label.as_bytes());
  ChaCha20Rng::from_seed(seed)
}

fn hex(bytes: impl AsRef<[u8]>) -> String {
  let mut res = String::new();
  for byte in bytes.as_ref() {
    write!(res, "{byte:02x}").unwrap();
  }
  res
}

struct Vectors(String);
impl Vectors {
  fn line(&mut self, label: &str, value: impl AsRef<str>) {
    writeln!(self.0, "{label} = {}", value.as_ref()).unwrap();
  }
  fn bytes(&mut self, label: &str, value: impl AsRef<[u8]>) {
    self.line(label, hex(value));
  }
}

/// The bytes a value occupies in memory.
///
/// The C interface passes field elements and curve points to C++ by value, where they are stored
/// and handed back as opaque memory. Their layout and internal encoding are therefore part of
/// what must not change.
fn memory<V: Copy>(value: &V) -> Vec<u8> {
  let len = core::mem::size_of::<V>();
  let mut res = vec![0; len];
  // SAFETY: `V` is `Copy`, valid for reads of `size_of::<V>()` bytes, and the types this is used
  // with have no padding (asserted by the caller through the expected length)
  unsafe { core::ptr::copy_nonoverlapping(core::ptr::from_ref(value).cast::<u8>(), res.as_mut_ptr(), len) };
  res
}

fn opt<F: PrimeField<Repr = [u8; 32]>>(value: Option<F>) -> String {
  value.map_or("none".to_string(), |value| hex(value.to_repr()))
}

fn field<F: PrimeField<Repr = [u8; 32]> + FromUniformBytes<64>>(
  out: &mut Vectors,
  name: &str,
  pow: fn(&F, F) -> F,
) {
  assert_eq!(core::mem::size_of::<F>(), 32);
  assert_eq!(core::mem::align_of::<F>(), core::mem::align_of::<usize>());

  let mut rng = rng(name);

  out.bytes(&format!("{name}.two_inv"), F::TWO_INV.to_repr());
  out.bytes(&format!("{name}.multiplicative_generator"), F::MULTIPLICATIVE_GENERATOR.to_repr());
  out.bytes(&format!("{name}.root_of_unity"), F::ROOT_OF_UNITY.to_repr());
  out.bytes(&format!("{name}.root_of_unity_inv"), F::ROOT_OF_UNITY_INV.to_repr());
  out.bytes(&format!("{name}.delta"), F::DELTA.to_repr());

  // Values around zero, the modulus and the limb boundaries, then random values
  let mut values = vec![F::ZERO, F::ONE, -F::ONE, F::from(2), -F::from(2), F::TWO_INV];
  for bit in [31u32, 32, 63, 64, 65, 127, 128, 191, 192, 253, 254] {
    let mut power = F::ONE;
    for _ in 0 .. bit {
      power = power.double();
    }
    values.push(power);
    values.push(power - F::ONE);
    values.push(-power);
  }
  while values.len() < 96 {
    values.push(F::random(&mut rng));
  }

  for (i, a) in values.iter().enumerate() {
    let b = values[(i * 7 + 3) % values.len()];
    let label = format!("{name}[{i}]");
    out.bytes(&format!("{label}.a"), a.to_repr());
    out.bytes(&format!("{label}.a.memory"), memory(a));
    out.bytes(&format!("{label}.b"), b.to_repr());
    out.bytes(&format!("{label}.add"), (*a + b).to_repr());
    out.bytes(&format!("{label}.sub"), (*a - b).to_repr());
    out.bytes(&format!("{label}.mul"), (*a * b).to_repr());
    out.bytes(&format!("{label}.mul.memory"), memory(&(*a * b)));
    out.bytes(&format!("{label}.neg"), (-*a).to_repr());
    out.bytes(&format!("{label}.double"), a.double().to_repr());
    out.bytes(&format!("{label}.square"), a.square().to_repr());
    out.line(&format!("{label}.invert"), opt(Option::<F>::from(a.invert())));
    out.line(&format!("{label}.sqrt"), opt(Option::<F>::from(a.sqrt())));
    let (is_square, root) = F::sqrt_ratio(a, &b);
    out.line(
      &format!("{label}.sqrt_ratio"),
      format!("{} {}", bool::from(is_square), hex(root.to_repr())),
    );
    out.bytes(&format!("{label}.pow"), pow(a, b).to_repr());
    out.line(&format!("{label}.is_odd"), bool::from(a.is_odd()).to_string());
    out.line(&format!("{label}.is_zero"), bool::from(a.is_zero()).to_string());
    out.line(&format!("{label}.eq_b"), (*a == b).to_string());
  }

  // Decoding, including encodings which aren't canonical
  let modulus_minus_one = (-F::ONE).to_repr();
  let mut encodings = vec![[0; 32], [0xff; 32], modulus_minus_one];
  for delta in 1 ..= 3u8 {
    // The modulus minus one never ends in a byte this would overflow, for either field
    let mut encoding = modulus_minus_one;
    encoding[0] += delta;
    encodings.push(encoding);
  }
  let mut high_bit = modulus_minus_one;
  high_bit[31] |= 0x80;
  encodings.push(high_bit);
  for _ in 0 .. 16 {
    let mut encoding = [0; 32];
    rng.fill_bytes(&mut encoding);
    encodings.push(encoding);
  }
  for (i, encoding) in encodings.iter().enumerate() {
    out.line(
      &format!("{name}.from_repr[{i}]"),
      format!("{} -> {}", hex(encoding), opt(Option::<F>::from(F::from_repr(*encoding)))),
    );
  }

  // Wide reduction
  let mut wide = vec![[0; 64], [0xff; 64]];
  for _ in 0 .. 32 {
    let mut bytes = [0; 64];
    rng.fill_bytes(&mut bytes);
    wide.push(bytes);
  }
  for (i, bytes) in wide.iter().enumerate() {
    out.bytes(&format!("{name}.from_uniform_bytes[{i}]"), F::from_uniform_bytes(bytes).to_repr());
  }
}

fn group<G: Group + GroupEncoding<Repr = [u8; 32]> + DivisorCurve + Copy>(
  out: &mut Vectors,
  name: &str,
  memory_len: Option<usize>,
) where
  G::Scalar: PrimeField<Repr = [u8; 32]>,
  G::FieldElement: PrimeField<Repr = [u8; 32]>,
{
  let mut rng = rng(name);

  out.bytes(&format!("{name}.generator"), G::generator().to_bytes());
  out.bytes(&format!("{name}.identity"), G::identity().to_bytes());
  out.bytes(&format!("{name}.a"), G::a().to_repr());
  out.bytes(&format!("{name}.b"), G::b().to_repr());

  for i in 0 .. 24 {
    let label = format!("{name}[{i}]");
    let p = G::random(&mut rng);
    let q = G::random(&mut rng);
    let s = G::Scalar::random(&mut rng);
    out.bytes(&format!("{label}.p"), p.to_bytes());
    out.bytes(&format!("{label}.q"), q.to_bytes());
    out.bytes(&format!("{label}.s"), s.to_repr());
    out.bytes(&format!("{label}.add"), (p + q).to_bytes());
    out.bytes(&format!("{label}.sub"), (p - q).to_bytes());
    out.bytes(&format!("{label}.double"), p.double().to_bytes());
    out.bytes(&format!("{label}.neg"), (-p).to_bytes());
    out.bytes(&format!("{label}.mul"), (p * s).to_bytes());
    out.bytes(&format!("{label}.generator_mul"), (G::generator() * s).to_bytes());
    let (x, y) = G::to_xy(p).unwrap();
    out.line(&format!("{label}.to_xy"), format!("{} {}", hex(x.to_repr()), hex(y.to_repr())));
    out.line(
      &format!("{label}.decoded"),
      (Option::<G>::from(G::from_bytes(&p.to_bytes())) == Some(p)).to_string(),
    );
    if let Some(memory_len) = memory_len {
      assert_eq!(core::mem::size_of::<G>(), memory_len);
      out.bytes(&format!("{label}.p.memory"), memory(&p));
      out.bytes(&format!("{label}.mul.memory"), memory(&(p * s)));
    }
  }

  // Decoding of arbitrary bytes
  for i in 0 .. 32 {
    let mut bytes = [0; 32];
    rng.fill_bytes(&mut bytes);
    let decoded = Option::<G>::from(G::from_bytes(&bytes));
    out.line(
      &format!("{name}.from_bytes[{i}]"),
      format!("{} -> {}", hex(bytes), decoded.map_or("none".to_string(), |p| hex(p.to_bytes()))),
    );
  }
}

fn hash_to_point(out: &mut Vectors) {
  let mut rng = rng("hash_to_point");
  for i in 0 .. 64 {
    let mut bytes = [0; 32];
    if i != 0 {
      rng.fill_bytes(&mut bytes);
    }
    out.line(
      &format!("ed25519.biased_hash[{i}]"),
      format!("{} -> {}", hex(bytes), hex(monero_ed25519::Point::biased_hash(bytes).compress().to_bytes())),
    );
  }
}

fn generators(out: &mut Vectors) {
  out.bytes("generators.T", T.to_bytes());
  out.bytes("generators.U", EdwardsPoint((*FCMP_PLUS_PLUS_U).into()).to_bytes());
  out.bytes("generators.V", EdwardsPoint((*FCMP_PLUS_PLUS_V).into()).to_bytes());
  out.bytes("generators.helios_hash_init", HELIOS_HASH_INIT.to_bytes());
  out.bytes("generators.helios_hash_init.memory", memory(&*HELIOS_HASH_INIT));
  out.bytes("generators.selene_hash_init", SELENE_HASH_INIT.to_bytes());
  out.bytes("generators.selene_hash_init.memory", memory(&*SELENE_HASH_INIT));

  let helios = &HELIOS_FCMP_GENERATORS.generators;
  let selene = &SELENE_FCMP_GENERATORS.generators;
  out.bytes("generators.helios.g", helios.g().to_bytes());
  out.bytes("generators.helios.h", helios.h().to_bytes());
  out.bytes("generators.selene.g", selene.g().to_bytes());
  out.bytes("generators.selene.h", selene.h().to_bytes());
  out.line("generators.helios.g_bold.len", helios.g_bold_slice().len().to_string());
  out.line("generators.selene.g_bold.len", selene.g_bold_slice().len().to_string());
  // All of them, folded into one point each, then the first few on their own
  out.bytes(
    "generators.helios.g_bold.sum",
    helios.g_bold_slice().iter().copied().sum::<HeliosPoint>().to_bytes(),
  );
  out.bytes(
    "generators.selene.g_bold.sum",
    selene.g_bold_slice().iter().copied().sum::<SelenePoint>().to_bytes(),
  );
  for i in 0 .. 8 {
    out.bytes(&format!("generators.helios.g_bold[{i}]"), helios.g_bold_slice()[i].to_bytes());
    out.bytes(&format!("generators.selene.g_bold[{i}]"), selene.g_bold_slice()[i].to_bytes());
  }
}

fn tree_hashes(out: &mut Vectors) {
  let mut rng = rng("tree_hashes");
  for (i, len) in [1usize, 2, 5, 18, 38].into_iter().enumerate() {
    let children = (0 .. len).map(|_| Field25519::random(&mut rng)).collect::<Vec<_>>();
    let hash = hash_grow(
      &SELENE_FCMP_GENERATORS.generators,
      *SELENE_HASH_INIT,
      0,
      Field25519::ZERO,
      &children,
    )
    .unwrap();
    out.bytes(&format!("hash_grow.selene[{i}]"), hash.to_bytes());
    out.bytes(&format!("hash_grow.selene[{i}].memory"), memory(&hash));
    // Replace the first child, then grow from an offset
    let regrown = hash_grow(
      &SELENE_FCMP_GENERATORS.generators,
      hash,
      0,
      children[0],
      &[Field25519::random(&mut rng)],
    )
    .unwrap();
    out.bytes(&format!("hash_grow.selene[{i}].replaced"), regrown.to_bytes());
    let appended = hash_grow(
      &SELENE_FCMP_GENERATORS.generators,
      regrown,
      len,
      Field25519::ZERO,
      &[Field25519::random(&mut rng), Field25519::random(&mut rng)],
    )
    .unwrap();
    out.bytes(&format!("hash_grow.selene[{i}].appended"), appended.to_bytes());

    let children = (0 .. len).map(|_| HelioseleneField::random(&mut rng)).collect::<Vec<_>>();
    let hash = hash_grow(
      &HELIOS_FCMP_GENERATORS.generators,
      *HELIOS_HASH_INIT,
      0,
      HelioseleneField::ZERO,
      &children,
    )
    .unwrap();
    out.bytes(&format!("hash_grow.helios[{i}]"), hash.to_bytes());
    out.bytes(&format!("hash_grow.helios[{i}].memory"), memory(&hash));
    let regrown = hash_grow(
      &HELIOS_FCMP_GENERATORS.generators,
      hash,
      0,
      children[0],
      &[HelioseleneField::random(&mut rng)],
    )
    .unwrap();
    out.bytes(&format!("hash_grow.helios[{i}].replaced"), regrown.to_bytes());
    let appended = hash_grow(
      &HELIOS_FCMP_GENERATORS.generators,
      regrown,
      len,
      HelioseleneField::ZERO,
      &[HelioseleneField::random(&mut rng), HelioseleneField::random(&mut rng)],
    )
    .unwrap();
    out.bytes(&format!("hash_grow.helios[{i}].appended"), appended.to_bytes());
  }
}

fn leaves_layer(leaves: &[Output]) -> Vec<Field25519> {
  let mut res = vec![];
  for output in leaves {
    let O = EdwardsPoint::to_xy(output.O()).unwrap();
    let I = EdwardsPoint::to_xy(output.I()).unwrap();
    let C = EdwardsPoint::to_xy(output.C()).unwrap();
    res.extend([O.0, O.1, I.0, I.1, C.0, C.1]);
  }
  res
}

/// A spendable output with its opening.
struct Spend {
  x: Scalar,
  y: Scalar,
  output: Output,
}

fn spend(rng: &mut (impl RngCore + CryptoRng)) -> Spend {
  let x = Scalar::random(&mut *rng);
  let y = Scalar::random(&mut *rng);
  let O = (EdwardsPoint::generator() * x) + (*T * y);
  let I = EdwardsPoint::random(&mut *rng);
  let C = EdwardsPoint::random(&mut *rng);
  Spend { x, y, output: Output::new(O, I, C).unwrap() }
}

fn random_output(rng: &mut (impl RngCore + CryptoRng)) -> Output {
  Output::new(
    EdwardsPoint::random(&mut *rng),
    EdwardsPoint::random(&mut *rng),
    EdwardsPoint::random(&mut *rng),
  )
  .unwrap()
}

/// Build a tree of the requested depth around the spent outputs, which share one path.
fn tree(
  rng: &mut (impl RngCore + CryptoRng),
  spends: &[Spend],
  layers: usize,
) -> (Vec<Path<Curves>>, TreeRoot<Selene, Helios>) {
  let mut leaves = vec![random_output(rng), random_output(rng)];
  for spend in spends {
    leaves.push(spend.output);
    leaves.push(random_output(rng));
  }
  // Every layer is full width, as the membership circuit expects of the layers below the root
  while leaves.len() < LAYER_ONE_LEN {
    leaves.push(random_output(rng));
  }

  let mut selene_hash = Some(
    hash_grow(
      &SELENE_FCMP_GENERATORS.generators,
      *SELENE_HASH_INIT,
      0,
      Field25519::ZERO,
      &leaves_layer(&leaves),
    )
    .unwrap(),
  );
  let mut helios_hash = None;

  let mut curve_2_layers = vec![];
  let mut curve_1_layers = vec![];
  while (1 + curve_1_layers.len() + curve_2_layers.len()) < layers {
    if let Some(hash) = selene_hash.take() {
      let mut layer = vec![
        HelioseleneField::random(&mut *rng),
        SelenePoint::to_xy(hash).unwrap().0,
        HelioseleneField::random(&mut *rng),
        HelioseleneField::random(&mut *rng),
      ];
      while layer.len() < LAYER_TWO_LEN {
        layer.push(HelioseleneField::random(&mut *rng));
      }
      layer.rotate_left(curve_2_layers.len() % 4);
      helios_hash = Some(
        hash_grow(
          &HELIOS_FCMP_GENERATORS.generators,
          *HELIOS_HASH_INIT,
          0,
          HelioseleneField::ZERO,
          &layer,
        )
        .unwrap(),
      );
      curve_2_layers.push(layer);
    } else {
      let hash = helios_hash.take().unwrap();
      let mut layer = vec![
        Field25519::random(&mut *rng),
        Field25519::random(&mut *rng),
        HeliosPoint::to_xy(hash).unwrap().0,
      ];
      while layer.len() < LAYER_ONE_LEN {
        layer.push(Field25519::random(&mut *rng));
      }
      layer.rotate_left(curve_1_layers.len() % 3);
      selene_hash = Some(
        hash_grow(
          &SELENE_FCMP_GENERATORS.generators,
          *SELENE_HASH_INIT,
          0,
          Field25519::ZERO,
          &layer,
        )
        .unwrap(),
      );
      curve_1_layers.push(layer);
    }
  }

  let root = match (selene_hash, helios_hash) {
    (Some(hash), None) => TreeRoot::C1(hash),
    (None, Some(hash)) => TreeRoot::C2(hash),
    _ => unreachable!(),
  };

  let paths = spends
    .iter()
    .map(|spend| Path {
      output: spend.output,
      leaves: leaves.clone(),
      curve_2_layers: curve_2_layers.clone(),
      curve_1_layers: curve_1_layers.clone(),
    })
    .collect();
  (paths, root)
}

fn fcmp_plus_plus(out: &mut Vectors, inputs: usize, layers: usize) {
  let name = format!("fcmp++[inputs={inputs},layers={layers}]");
  let mut rng = rng(&name);

  let mut signable_tx_hash = [0; 32];
  rng.fill_bytes(&mut signable_tx_hash);
  out.bytes(&format!("{name}.signable_tx_hash"), signable_tx_hash);

  let spends = (0 .. inputs).map(|_| spend(&mut rng)).collect::<Vec<_>>();
  let (paths, root) = tree(&mut rng, &spends, layers);
  match root {
    TreeRoot::C1(root) => out.bytes(&format!("{name}.root.selene"), root.to_bytes()),
    TreeRoot::C2(root) => out.bytes(&format!("{name}.root.helios"), root.to_bytes()),
  }

  let mut sal = vec![];
  let mut key_images = vec![];
  let mut output_blinds = vec![];
  for (i, spend) in spends.iter().enumerate() {
    let rerandomized_output = RerandomizedOutput::new(&mut rng, spend.output);
    let mut serialized = vec![];
    rerandomized_output.write(&mut serialized).unwrap();
    out.bytes(&format!("{name}.input[{i}].rerandomized_output"), serialized);

    let input = rerandomized_output.input();
    let opening = OpenedInputTuple::open(&rerandomized_output, &spend.x, &spend.y).unwrap();
    let (L, proof) = SpendAuthAndLinkability::prove(&mut rng, signable_tx_hash, &opening);
    let mut serialized = vec![];
    proof.write(&mut serialized).unwrap();
    out.bytes(&format!("{name}.input[{i}].key_image"), L.to_bytes());
    out.bytes(&format!("{name}.input[{i}].sal"), serialized);
    sal.push((input, proof));
    key_images.push(L);

    output_blinds.push(OutputBlinds::new(
      OBlind::new(*T, ScalarDecomposition::new(rerandomized_output.o_blind()).unwrap()),
      IBlind::new(
        EdwardsPoint((*FCMP_PLUS_PLUS_U).into()),
        EdwardsPoint((*FCMP_PLUS_PLUS_V).into()),
        ScalarDecomposition::new(rerandomized_output.i_blind()).unwrap(),
      ),
      IBlindBlind::new(*T, ScalarDecomposition::new(rerandomized_output.i_blind_blind()).unwrap()),
      CBlind::new(
        EdwardsPoint::generator(),
        ScalarDecomposition::new(rerandomized_output.c_blind()).unwrap(),
      ),
    ));
  }

  let branches = Branches::new(paths).unwrap();
  let c1_blinds = (0 .. branches.necessary_c1_blinds())
    .map(|_| {
      BranchBlind::<SelenePoint>::new(
        SELENE_FCMP_GENERATORS.generators.h(),
        ScalarDecomposition::new(<Selene as Ciphersuite>::F::random(&mut rng)).unwrap(),
      )
    })
    .collect::<Vec<_>>();
  let c2_blinds = (0 .. branches.necessary_c2_blinds())
    .map(|_| {
      BranchBlind::<HeliosPoint>::new(
        HELIOS_FCMP_GENERATORS.generators.h(),
        ScalarDecomposition::new(<Helios as Ciphersuite>::F::random(&mut rng)).unwrap(),
      )
    })
    .collect::<Vec<_>>();
  let blinded_branches = branches.blind(output_blinds, c1_blinds, c2_blinds).unwrap();
  let fcmp = Fcmp::prove(&mut rng, &*FCMP_PARAMS, blinded_branches).unwrap();

  let c_tildes = sal.iter().map(|(input, _)| input.C_tilde()).collect::<Vec<_>>();
  let proof = FcmpPlusPlus::new(sal, fcmp);
  let mut serialized = vec![];
  proof.write(&mut serialized).unwrap();
  assert_eq!(serialized.len(), FcmpPlusPlus::proof_size(inputs, layers));
  out.line(&format!("{name}.proof.len"), serialized.len().to_string());
  out.bytes(&format!("{name}.proof"), &serialized);

  // The proof this build wrote must verify with this build once read back
  let proof = FcmpPlusPlus::read(&c_tildes, layers, &mut serialized.as_slice()).unwrap();
  let mut ed_verifier = multiexp::BatchVerifier::new(inputs);
  let mut c1_verifier = generalized_bulletproofs::Generators::batch_verifier();
  let mut c2_verifier = generalized_bulletproofs::Generators::batch_verifier();
  let accepted = proof
    .verify(
      &mut rng,
      &mut ed_verifier,
      &mut c1_verifier,
      &mut c2_verifier,
      root,
      layers,
      signable_tx_hash,
      key_images.clone(),
    )
    .is_ok();
  let verified = accepted &&
    ed_verifier.verify_vartime() &&
    SELENE_FCMP_GENERATORS.generators.verify(c1_verifier) &&
    HELIOS_FCMP_GENERATORS.generators.verify(c2_verifier);
  out.line(&format!("{name}.verified"), verified.to_string());

  // And must not verify for another transaction
  let mut other_hash = signable_tx_hash;
  other_hash[0] ^= 1;
  let mut ed_verifier = multiexp::BatchVerifier::new(inputs);
  let mut c1_verifier = generalized_bulletproofs::Generators::batch_verifier();
  let mut c2_verifier = generalized_bulletproofs::Generators::batch_verifier();
  let accepted = proof
    .verify(
      &mut rng,
      &mut ed_verifier,
      &mut c1_verifier,
      &mut c2_verifier,
      root,
      layers,
      other_hash,
      key_images,
    )
    .is_ok();
  let verified = accepted &&
    ed_verifier.verify_vartime() &&
    SELENE_FCMP_GENERATORS.generators.verify(c1_verifier) &&
    HELIOS_FCMP_GENERATORS.generators.verify(c2_verifier);
  out.line(&format!("{name}.verified_for_other_transaction"), verified.to_string());
}

fn ser<W: Writable>(value: &W) -> Vec<u8> {
  let mut res = vec![];
  value.write(&mut res).unwrap();
  res
}

/// A `t`-of-`n` FROST signature of the SA/L proof by a legacy-format multisig account.
///
/// The key shares go through the C interface's conversion from replicated shares. The signing
/// rounds use the same upstream machines as the C interface, with fixed nonce seeds in place of
/// the operating system's randomness.
fn multisig(out: &mut Vectors, t: u16, n: u16, signers: &[u16]) {
  let name = format!("multisig[{t}-of-{n},signers={signers:?}]");
  let mut rng = rng(&format!("multisig[{t}-of-{n}]"));

  // One additive share per (t - 1)-subset of the signers, held by every signer not in it
  let mut subsets = vec![];
  for mask in 0u32 .. (1 << n) {
    if mask.count_ones() == u32::from(t - 1) {
      subsets.push(mask);
    }
  }
  let all = (1u32 << n) - 1;
  let shares =
    subsets.iter().map(|excluded| (all & !excluded, Scalar::random(&mut rng))).collect::<Vec<_>>();
  let k_s = shares.iter().map(|(_, share)| *share).sum::<Scalar>();
  let group_key = EdwardsPoint::generator() * k_s;
  out.bytes(&format!("{name}.group_key"), group_key.to_bytes());

  let mut public_shares = vec![];
  let mut masks = vec![];
  for (mask, share) in &shares {
    public_shares.extend((EdwardsPoint::generator() * share).to_bytes());
    masks.push(*mask);
  }

  let mut keys = HashMap::new();
  for i in 1 ..= n {
    let mut held = vec![];
    for (mask, share) in &shares {
      if (mask & (1 << (i - 1))) != 0 {
        held.extend(share.to_repr());
      }
    }
    let mut serialized = vec![0; msig::fcmp_pp_msig_keys_size(n)];
    let mut len = 0;
    // SAFETY: every pointer is valid for the length passed alongside it
    let res = unsafe {
      msig::fcmp_pp_msig_keys_from_replicated(
        t,
        n,
        i,
        held.as_ptr(),
        held.len() / 32,
        public_shares.as_ptr(),
        masks.as_ptr(),
        masks.len(),
        group_key.to_bytes().as_ptr(),
        serialized.as_mut_ptr(),
        serialized.len(),
        &mut len,
      )
    };
    assert_eq!(res, msig::E_OK);
    assert_eq!(len, serialized.len());
    out.bytes(&format!("{name}.keys[{i}]"), &*serialized);
    keys.insert(i, ThresholdKeys::<Ed25519>::read(&mut serialized.as_slice()).unwrap());
  }

  // The output spent: x = k_s + offset
  let offset = Scalar::random(&mut rng);
  let x = k_s + offset;
  let y = Scalar::random(&mut rng);
  let O = (EdwardsPoint::generator() * x) + (*T * y);
  let I = EdwardsPoint::random(&mut rng);
  let C = EdwardsPoint::random(&mut rng);
  let rerandomized_output = RerandomizedOutput::new(&mut rng, Output::new(O, I, C).unwrap());
  let mut signable_tx_hash = [0; 32];
  rng.fill_bytes(&mut signable_tx_hash);

  let algorithm = || {
    SalLegacyAlgorithm::new(
      rand_core::OsRng,
      RecommendedTranscript::new(msig::VEYLORAH_MSIG_TRANSCRIPT),
      signable_tx_hash,
      rerandomized_output.clone(),
      y,
    )
  };

  let mut machines = HashMap::new();
  let mut preprocesses = HashMap::new();
  for i in signers {
    let mut seed = Zeroizing::new([0; 32]);
    rng.fill_bytes(seed.as_mut());
    let (machine, preprocess) = AlgorithmSignMachine::from_cache(
      algorithm(),
      keys[i].clone().offset(offset),
      CachedPreprocess(seed),
    );
    out.bytes(&format!("{name}.preprocess[{i}]"), ser(&preprocess));
    preprocesses.insert(*i, ser(&preprocess));
    machines.insert(*i, machine);
  }

  let mut signature_machines = HashMap::new();
  let mut signature_shares = HashMap::new();
  for i in signers {
    let machine = machines.remove(i).unwrap();
    let mut others = HashMap::new();
    for (l, preprocess) in &preprocesses {
      if l != i {
        others.insert(
          Participant::new(*l).unwrap(),
          machine.read_preprocess(&mut preprocess.as_slice()).unwrap(),
        );
      }
    }
    let (machine, share) = machine.sign(others, &[]).unwrap();
    out.bytes(&format!("{name}.share[{i}]"), ser(&share));
    signature_shares.insert(*i, ser(&share));
    signature_machines.insert(*i, machine);
  }

  // Every signer completes, and all of them must arrive at the same proof
  let mut proofs = vec![];
  for i in signers {
    let machine = signature_machines.remove(i).unwrap();
    let mut others = HashMap::new();
    for (l, share) in &signature_shares {
      if l != i {
        others.insert(
          Participant::new(*l).unwrap(),
          machine.read_share(&mut share.as_slice()).unwrap(),
        );
      }
    }
    let (key_image, proof) = machine.complete(others).unwrap();
    let mut serialized = vec![];
    proof.write(&mut serialized).unwrap();
    proofs.push((key_image, proof, serialized));
  }
  assert!(proofs.iter().all(|(key_image, _, proof)| {
    (*key_image == proofs[0].0) && (proof == &proofs[0].2)
  }));
  let (key_image, proof, serialized) = proofs.swap_remove(0);
  out.bytes(&format!("{name}.key_image"), key_image.to_bytes());
  out.line(&format!("{name}.key_image_is_x_I"), (key_image == (I * x)).to_string());
  out.bytes(&format!("{name}.sal"), serialized);

  let mut verifier = multiexp::BatchVerifier::new(1);
  let accepted = proof
    .verify(&mut rng, &mut verifier, signable_tx_hash, &rerandomized_output.input(), key_image)
    .is_ok();
  out.line(&format!("{name}.verified"), (accepted && verifier.verify_vartime()).to_string());
}

fn vectors() -> String {
  let mut out = Vectors(String::new());

  field::<Field25519>(&mut out, "field25519", |base, exp| base.pow(exp));
  field::<HelioseleneField>(&mut out, "helioselene_field", |base, exp| base.pow(exp));

  // The Ed25519 field has one more public function
  {
    let mut rng = rng("sqrt_ratio_i");
    for i in 0 .. 32 {
      let u = FieldElement::random(&mut rng);
      let v = FieldElement::random(&mut rng);
      let (is_square, root) = FieldElement::sqrt_ratio_i(u, v);
      out.line(
        &format!("field25519.sqrt_ratio_i[{i}]"),
        format!("{} {}", bool::from(is_square), hex(root.to_repr())),
      );
    }
  }

  group::<EdwardsPoint>(&mut out, "ed25519", None);
  group::<HeliosPoint>(&mut out, "helios", Some(96));
  group::<SelenePoint>(&mut out, "selene", Some(96));

  hash_to_point(&mut out);
  generators(&mut out);
  tree_hashes(&mut out);

  fcmp_plus_plus(&mut out, 1, 1);
  fcmp_plus_plus(&mut out, 1, 2);
  fcmp_plus_plus(&mut out, 1, 3);
  fcmp_plus_plus(&mut out, 2, 1);
  fcmp_plus_plus(&mut out, 2, 4);

  multisig(&mut out, 2, 2, &[1, 2]);
  multisig(&mut out, 2, 3, &[1, 3]);
  multisig(&mut out, 3, 5, &[2, 3, 5]);

  out.0
}

fn first_difference(expected: &str, actual: &str) -> Option<String> {
  let mut expected_lines = expected.lines();
  let mut actual_lines = actual.lines();
  let mut line = 1;
  loop {
    match (expected_lines.next(), actual_lines.next()) {
      (None, None) => return None,
      (expected, actual) if expected == actual => {}
      (expected, actual) => {
        return Some(format!(
          "line {line}\n  expected: {}\n  actual:   {}",
          expected.unwrap_or("(end of file)"),
          actual.unwrap_or("(end of file)"),
        ))
      }
    }
    line += 1;
  }
}

fn main() {
  let args = std::env::args().collect::<Vec<_>>();
  let actual = vectors();
  match args.get(1).map(String::as_str) {
    None => print!("{actual}"),
    Some("--check") if args.len() == 3 => {
      let expected = std::fs::read_to_string(&args[2]).expect("couldn't read the file to check");
      if let Some(difference) = first_difference(&expected, &actual) {
        eprintln!("vectors differ from {}, first at {difference}", args[2]);
        std::process::exit(1);
      }
      eprintln!("{} vectors, identical to {}", actual.lines().count(), args[2]);
    }
    _ => {
      eprintln!("usage: fcmp-vectors [--check FILE]");
      std::process::exit(2);
    }
  }
}
