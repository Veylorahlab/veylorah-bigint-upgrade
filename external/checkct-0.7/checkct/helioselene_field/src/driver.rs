//! Constant-time checks for helioselene's field, which carries most of the FCMP++ proof
//! arithmetic. Its own reduction code calls crypto-bigint primitives (`widening_mul`,
//! `widening_square`, `carrying_mul_add`, `borrowing_sub`), and its carries and borrows are
//! the part Veylorah changed: they come from two helpers built on `Limb::carrying_add` where
//! upstream converted a `bool` from `Word::overflowing_add` / `overflowing_sub`.
//!
//! The helpers and the reductions are private; `helioselene::checkct` (the `checkct` feature)
//! exposes them. The `hs_` drivers go through the public API, where the same helpers are
//! inlined into `red512` (mul, square, random, wide_reduce) and `invert`.

use crate::rng::PrivateRng;
use checkct_macros::checkct;
use core::hint::black_box;
use crypto_bigint::{Limb, U256, Word};
use ff::{Field, FromUniformBytes, PrimeField};
use helioselene::{HelioseleneField, checkct as hs};
use subtle::{ConditionallySelectable, ConstantTimeEq};

fn secret() -> HelioseleneField {
    HelioseleneField::random(PrivateRng)
}

fn secret_limb() -> Limb {
    let mut bytes = [0u8; size_of::<Word>()];
    PrivateRng.fill_bytes(&mut bytes);
    Limb(Word::from_le_bytes(bytes))
}

fn secret_u256() -> U256 {
    let mut bytes = [0u8; 32];
    PrivateRng.fill_bytes(&mut bytes);
    U256::from_le_slice(&bytes)
}

// ---- The carry and borrow helpers ----

#[checkct]
pub fn helper_overflowing_add() {
    black_box(hs::overflowing_add(secret_limb(), secret_limb()));
}

#[checkct]
pub fn helper_overflowing_sub() {
    black_box(hs::overflowing_sub(secret_limb(), secret_limb()));
}

#[checkct]
pub fn helper_add_with_bounded_overflow() {
    black_box(hs::add_with_bounded_overflow(secret_limb(), secret_limb(), secret_limb()));
}

#[checkct]
pub fn helper_sub_with_bounded_overflow() {
    black_box(hs::sub_with_bounded_overflow(secret_limb(), secret_limb(), secret_limb()));
}

// ---- The reductions, as wholes, on arbitrary secret input ----

#[checkct]
pub fn red256() {
    black_box(hs::red256(secret_u256()));
}

#[checkct]
pub fn red512() {
    black_box(hs::red512(secret_u256(), secret_u256()));
}

// ---- The public API ----

/// Sampling: 64 secret bytes through `red512`.
#[checkct]
pub fn hs_random() {
    black_box(secret());
}

#[checkct]
pub fn hs_wide_reduce() {
    let mut bytes = [0u8; 64];
    PrivateRng.fill_bytes(&mut bytes);
    black_box((HelioseleneField::wide_reduce(bytes), HelioseleneField::from_uniform_bytes(&bytes)));
}

#[checkct]
pub fn hs_mul() {
    black_box(secret() * secret());
}

#[checkct]
pub fn hs_square_double() {
    let a = secret();
    black_box((a.square(), a.double()));
}

#[checkct]
pub fn hs_add_sub_neg() {
    let (a, b) = (secret(), secret());
    black_box((a + b, a - b, -a));
}

/// The binary GCD inversion, which uses both helpers and `sub_with_bounded_overflow`.
#[checkct]
pub fn hs_invert() {
    black_box(secret().invert().unwrap_or(HelioseleneField::ZERO));
}

/// Exponentiation with a secret exponent.
#[checkct]
pub fn hs_pow() {
    black_box(secret().pow(secret()));
}

#[checkct]
pub fn hs_sqrt() {
    black_box(secret().sqrt().unwrap_or(HelioseleneField::ZERO));
}

#[checkct]
pub fn hs_to_repr_is_odd() {
    let a = secret();
    black_box((a.to_repr(), a.is_odd()));
}

/// Decoding of secret bytes, with its range check (`add_with_bounded_overflow`).
#[checkct]
pub fn hs_from_repr() {
    let mut bytes = [0u8; 32];
    PrivateRng.fill_bytes(&mut bytes);
    black_box(HelioseleneField::from_repr(bytes).unwrap_or(HelioseleneField::ZERO));
}

#[checkct]
pub fn hs_ct_eq_select_is_zero() {
    let (a, b) = (secret(), secret());
    let choice = a.ct_eq(&b) ^ a.is_zero();
    black_box(HelioseleneField::conditional_select(&a, &b, choice));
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
