//! Constant-time checks for the crypto-bigint 0.7.12 operations which Veylorah's FCMP++ code
//! reaches with secret values, and for the constant-time selection underneath them, which moved
//! out of crypto-bigint into ctutils and cmov. The modulus is public; every operand which comes
//! from `PrivateRng` is secret.
//!
//! Callers: dalek-ff-group's `FieldElement` (`ConstMontyForm` and the wide reduction),
//! helioselene (`Uint` and `Limb` primitives), ec-divisors (`FixedMontyForm`) and
//! monero-ed25519's Elligator 2 (`ConstMontyForm::{invert, pow}`).

use crate::rng::PrivateRng;
use checkct_macros::checkct;
use core::hint::black_box;
use crypto_bigint::{
    Limb, NonZero, Odd, U256, U512, Word, const_monty_params,
    modular::{ConstMontyForm, ConstMontyParams, FixedMontyForm, FixedMontyParams},
};
use subtle::{ConditionallySelectable, ConstantTimeEq, ConstantTimeLess};

// 2^255 - 19, the field dalek-ff-group's FieldElement is built on.
const_monty_params!(
    Ed25519Field,
    U256,
    "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed"
);
type Fe = ConstMontyForm<Ed25519Field, { U256::LIMBS }>;

const MODULUS: U256 = *Ed25519Field::PARAMS.modulus().as_ref();

fn secret_word() -> Word {
    let mut bytes = [0u8; size_of::<Word>()];
    PrivateRng.fill_bytes(&mut bytes);
    Word::from_le_bytes(bytes)
}

fn secret_limb() -> Limb {
    Limb(secret_word())
}

fn secret_u256() -> U256 {
    let mut bytes = [0u8; 32];
    PrivateRng.fill_bytes(&mut bytes);
    U256::from_le_slice(&bytes)
}

fn secret_fe() -> Fe {
    Fe::from_montgomery(secret_u256())
}

/// A secret choice, built the way crypto-bigint builds one from a comparison.
fn secret_choice() -> ctutils::Choice {
    ctutils::Choice::from_u8_lsb(PrivateRng.next_u32() as u8)
}

// ---- ConstMontyForm, as used by dalek-ff-group's FieldElement ----

/// Montgomery multiplication.
#[checkct]
pub fn monty_mul() {
    black_box(secret_fe().mul(&secret_fe()));
}

#[checkct]
pub fn monty_square() {
    black_box(secret_fe().square());
}

#[checkct]
pub fn monty_add() {
    black_box(secret_fe().add(&secret_fe()));
}

#[checkct]
pub fn monty_sub() {
    black_box(secret_fe().sub(&secret_fe()));
}

#[checkct]
pub fn monty_neg() {
    black_box(secret_fe().neg());
}

/// Conversion into and out of Montgomery form.
#[checkct]
pub fn monty_new_retrieve() {
    black_box(Fe::new(&secret_u256()).retrieve());
}

/// `subtle` equality and selection on Montgomery form (`FieldElement`'s `ct_eq` and
/// `conditional_select`).
#[checkct]
pub fn monty_ct_eq_select() {
    let (a, b) = (secret_fe(), secret_fe());
    let equal = a.ct_eq(&b);
    black_box(Fe::conditional_select(&a, &b, equal));
}

/// Exponentiation with a secret base and a secret exponent (`FieldElement::pow`, Elligator 2).
#[checkct]
pub fn monty_pow() {
    black_box(secret_fe().pow(&secret_u256()));
}

/// Inversion. A different algorithm from 0.5.5 (safegcd). Elligator 2 calls it on a value
/// derived from a hash of an output key.
#[checkct]
pub fn monty_invert() {
    black_box(secret_fe().invert().unwrap_or(Fe::ZERO));
}

// ---- FixedMontyForm, as used by ec-divisors ----

/// Runtime-parameter multiplication (public modulus, secret operands).
#[checkct]
pub fn fixed_monty_mul() {
    let params = FixedMontyParams::new_vartime(Odd::new(MODULUS).unwrap());
    let a = FixedMontyForm::from_montgomery(secret_u256(), &params);
    let b = FixedMontyForm::from_montgomery(secret_u256(), &params);
    black_box(a.mul(&b).retrieve());
}

// ---- Uint ----

/// The 512 by 256 bit remainder behind dalek-ff-group's wide reduction. The divisor is public.
#[checkct]
pub fn uint_rem_wide() {
    let mut bytes = [0u8; 64];
    PrivateRng.fill_bytes(&mut bytes);
    black_box(U512::from_le_slice(&bytes).rem(&NonZero::<U256>::new_unwrap(MODULUS)));
}

#[checkct]
pub fn uint_widening_mul() {
    black_box(secret_u256().widening_mul(&secret_u256()));
}

#[checkct]
pub fn uint_widening_square() {
    black_box(secret_u256().widening_square());
}

#[checkct]
pub fn uint_borrowing_sub() {
    black_box(secret_u256().borrowing_sub(&secret_u256(), Limb::ZERO));
}

#[checkct]
pub fn uint_wrapping_add_sub() {
    let (a, b) = (secret_u256(), secret_u256());
    black_box((a.wrapping_add(&b), a.wrapping_sub(&b)));
}

/// Variable time in the shift only, which is the constant 1 in helioselene.
#[checkct]
pub fn uint_shl_shr_by_one() {
    let a = secret_u256();
    black_box((a.shl_vartime(1), a.shr_vartime(1)));
}

#[checkct]
pub fn uint_bytes_round_trip() {
    black_box(secret_u256().to_le_bytes());
}

#[checkct]
pub fn uint_is_odd() {
    black_box(secret_u256().is_odd());
}

/// `subtle` comparison and selection on `Uint` (`from_repr`'s range check, helioselene's
/// `ct_eq` and `conditional_select`).
#[checkct]
pub fn uint_ct_lt_eq_select() {
    let (a, b) = (secret_u256(), secret_u256());
    let less = ConstantTimeLess::ct_lt(&a, &b);
    let equal = ConstantTimeEq::ct_eq(&a, &b);
    black_box(U256::conditional_select(&a, &b, less ^ equal));
}

// ---- Limb ----

/// The primitive helioselene's carries and borrows are now taken from.
#[checkct]
pub fn limb_carrying_add() {
    black_box(secret_limb().carrying_add(secret_limb(), secret_limb()));
}

#[checkct]
pub fn limb_borrowing_sub() {
    black_box(secret_limb().borrowing_sub(secret_limb(), secret_limb()));
}

#[checkct]
pub fn limb_carrying_mul_add() {
    black_box(secret_limb().carrying_mul_add(secret_limb(), secret_limb(), secret_limb()));
}

#[checkct]
pub fn limb_wrapping_neg() {
    black_box(secret_limb().wrapping_neg());
}

#[checkct]
pub fn limb_ct_eq_select() {
    let (a, b) = (secret_limb(), secret_limb());
    let equal = ConstantTimeEq::ct_eq(&a, &b);
    black_box(Limb::conditional_select(&a, &b, equal));
}

// ---- ctutils and cmov ----

/// `Choice` built from secret comparisons, combined, and used to select.
#[checkct]
pub fn ctutils_choice() {
    let (a, b) = (PrivateRng.next_u64(), PrivateRng.next_u64());
    let choice = ctutils::Choice::from_u64_lt(a, b)
        .or(ctutils::Choice::from_u64_eq(a, b))
        .xor(ctutils::Choice::from_u64_nz(a))
        .and(ctutils::Choice::from_u64_le(a, b).not());
    black_box((choice.select_u64(a, b), choice.to_u8()));
}

/// The `CtEq` and `CtSelect` traits on words and on arrays of words.
#[checkct]
pub fn ctutils_eq_select() {
    use ctutils::{CtEq, CtSelect};
    let (a, b) = (PrivateRng.next_u64(), PrivateRng.next_u64());
    let (c, d) = ([a, b, a ^ b, !a], [b, a, !b, a & b]);
    let choice = secret_choice();
    black_box((
        CtEq::ct_eq(&a, &b),
        a.ct_select(&b, choice),
        CtEq::ct_eq(&c, &d),
        c.ct_select(&d, choice),
    ));
}

/// `CtOption` holding a secret value under a secret choice.
#[checkct]
pub fn ctutils_ct_option() {
    let option = ctutils::CtOption::new(PrivateRng.next_u64(), secret_choice());
    black_box((option.is_some(), option.unwrap_or(0)));
}

/// cmov's conditional moves and comparisons with a secret condition.
#[checkct]
pub fn cmov_moves() {
    use cmov::{Cmov, CmovEq};
    let (mut a, b) = (PrivateRng.next_u64(), PrivateRng.next_u64());
    let condition = PrivateRng.next_u32() as u8;
    a.cmovnz(&b, condition);
    a.cmovz(&b, condition);
    let mut out = 0u8;
    a.cmoveq(&b, condition, &mut out);
    a.cmovne(&b, condition, &mut out);
    let (mut c, d) = (PrivateRng.next_u32(), PrivateRng.next_u32());
    c.cmovnz(&d, out);
    black_box((a, c, out));
}

/// Other crates in this workspace enable `alloc` features, which are unified across the
/// workspace, so a freestanding build needs an allocator. Nothing here allocates; an allocation
/// would end the analysed path.
struct NoAlloc;

unsafe impl core::alloc::GlobalAlloc for NoAlloc {
    unsafe fn alloc(&self, _layout: core::alloc::Layout) -> *mut u8 {
        panic!()
    }
    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: core::alloc::Layout) {}
}

#[global_allocator]
static ALLOCATOR: NoAlloc = NoAlloc;
