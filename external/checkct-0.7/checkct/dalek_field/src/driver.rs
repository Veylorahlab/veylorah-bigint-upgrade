//! Constant-time checks for the Veylorah forks of dalek-ff-group (0.5.0 and 0.4.6), whose
//! `FieldElement` is built on crypto-bigint 0.7.12's `ConstMontyForm`. Selene scalars and the
//! branch blinds are `FieldElement`s, and ec-divisors uses these operations when it converts a
//! point derived from the wallet's private blinding scalar into coordinates
//! (`DivisorCurve::to_xy`).
//!
//! 0.5.0 is what the FCMP++ crates and modular-frost use. 0.4.6 is in the graph for
//! ciphersuite 0.4.2 and gets the same checks under the `v04_` names.

use crate::rng::PrivateRng;
use checkct_macros::checkct;

macro_rules! field_drivers {
    ($module:ident, $krate:ident) => {
        pub mod $module {
            use super::*;
            use core::hint::black_box;
            use ff::{Field, FromUniformBytes, PrimeField};
            use subtle::{ConditionallySelectable, ConstantTimeEq};
            use $krate::FieldElement;

            fn secret() -> FieldElement {
                FieldElement::random(PrivateRng)
            }

            /// Sampling: 64 secret bytes through the wide reduction (`Uint::rem`).
            #[checkct]
            pub fn fe_random() {
                black_box(secret());
            }

            #[checkct]
            pub fn fe_wide_reduce() {
                let mut bytes = [0u8; 64];
                PrivateRng.fill_bytes(&mut bytes);
                black_box((
                    FieldElement::wide_reduce(bytes),
                    FieldElement::from_uniform_bytes(&bytes),
                ));
            }

            /// The `edwards_y * edwards_y` step in `to_xy`.
            #[checkct]
            pub fn fe_mul() {
                black_box(secret() * secret());
            }

            #[checkct]
            pub fn fe_square_double() {
                let a = secret();
                black_box((a.square(), a.double()));
            }

            #[checkct]
            pub fn fe_add_sub_neg() {
                let (a, b) = (secret(), secret());
                black_box((a + b, a - b, -a));
            }

            /// Exponentiation with a secret exponent, the table lookups included.
            #[checkct]
            pub fn fe_pow() {
                black_box(secret().pow(secret()));
            }

            /// Exponentiation by a fixed exponent, as used by `invert`.
            #[checkct]
            pub fn fe_invert() {
                black_box(secret().invert().unwrap_or(FieldElement::ZERO));
            }

            /// `to_xy` recovers the x coordinate with a square root.
            #[checkct]
            pub fn fe_sqrt() {
                black_box(secret().sqrt().unwrap_or(FieldElement::ZERO));
            }

            #[checkct]
            pub fn fe_sqrt_ratio() {
                black_box(FieldElement::sqrt_ratio(&secret(), &secret()));
            }

            #[checkct]
            pub fn fe_to_repr_is_odd() {
                let a = secret();
                black_box((a.to_repr(), a.is_odd()));
            }

            /// Decoding of secret bytes, with its range check (`ct_lt`).
            #[checkct]
            pub fn fe_from_repr() {
                let mut bytes = [0u8; 32];
                PrivateRng.fill_bytes(&mut bytes);
                black_box(FieldElement::from_repr(bytes).unwrap_or(FieldElement::ZERO));
            }

            #[checkct]
            pub fn fe_ct_eq_select_is_zero() {
                let (a, b) = (secret(), secret());
                let choice = a.ct_eq(&b) ^ a.is_zero();
                black_box(FieldElement::conditional_select(&a, &b, choice));
            }
        }
    };
}

field_drivers!(v05, dalek_ff_group);
field_drivers!(v04, dalek_ff_group_04);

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
