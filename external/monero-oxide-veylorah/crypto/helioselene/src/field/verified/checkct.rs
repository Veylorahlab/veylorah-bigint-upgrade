//! Veylorah: entry points for the constant-time drivers in `external/checkct-0.7`.
//!
//! The carry and borrow helpers, and the two reductions, are private and `inline(always)`, so a
//! driver outside this crate cannot name them. Each function here calls exactly one of them and
//! does nothing else. This module only exists with the `checkct` feature, which nothing but the
//! drivers enables.

use super::*;

/// `overflowing_add`: the wrapped sum of two words and its carry.
#[must_use]
pub fn overflowing_add(a: Limb, b: Limb) -> (Limb, Limb) {
  super::overflowing_add(a, b)
}

/// `overflowing_sub`: the wrapped difference of two words and its borrow.
#[must_use]
pub fn overflowing_sub(a: Limb, b: Limb) -> (Limb, Limb) {
  super::overflowing_sub(a, b)
}

/// `add_with_bounded_overflow`: `a + b + c` with a carry of zero or one.
#[must_use]
pub fn add_with_bounded_overflow(a: Limb, b: Limb, c: Limb) -> (Limb, Limb) {
  super::add_with_bounded_overflow(a, b, c)
}

/// `sub_with_bounded_overflow`: `a - b - c` with a borrow of zero or one.
#[must_use]
pub fn sub_with_bounded_overflow(a: Limb, b: Limb, c: Limb) -> (Limb, Limb) {
  super::invert::sub_with_bounded_overflow(a, b, c)
}

/// `red256`: reduce any 256-bit value.
#[must_use]
pub fn red256(a: U256) -> HelioseleneField {
  super::red256(a)
}

/// `red512`: reduce any 512-bit value, given as its low and high halves.
#[must_use]
pub fn red512(lo: U256, hi: U256) -> HelioseleneField {
  super::red512((lo, hi))
}
