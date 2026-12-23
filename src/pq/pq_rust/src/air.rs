// Copyright (c) 2026, The Veylorah Project
//
// Payment constraint system for the post-quantum (experimental, testnet only) payment.
// Taken from VEY Lab 06 R5 (src/payment.rs) with the witness generator removed: this crate
// only verifies. The schedule, selectors and constraints below are consensus-critical and
// must stay identical to the prover that produced a frame.
//
// 80 Poseidon2 permutations, four 12-row arithmetic slots, then padding.
use super::*;

#[derive(Copy, Clone)]
enum Slot {
    Hash(usize, usize),
    Amount(usize),
    Pad,
}
use Slot::*;
fn slot(k: usize) -> Slot {
    if k < 76 {
        let s = k / 38;
        match k % 38 {
            3 => Amount(s),
            4 => Hash(s, 3),
            5 => Hash(s, 36),
            j @ 6..=37 => Hash(s, j - 2),
            j => Hash(s, j),
        }
    } else if k < 84 {
        let s = 2 + (k - 76) / 4;
        match (k - 76) % 4 {
            2 => Amount(s),
            3 => Hash(s, 3),
            j => Hash(s, j + 1),
        }
    } else {
        Pad
    }
}
const AR: usize = 16;
const PLUS: usize = 17;
const MINUS: usize = 18;
const FIRST: usize = 19;
const LAST: usize = 20;
const REAL: usize = 21;
const COPY: usize = 22;
const OWNER: usize = 23;
const LEAF: usize = 24;
const TAG: usize = 25;
const PATH: usize = 26;
const ROOT: usize = 27;
const RESULT: usize = 29;
const DOMAIN: usize = 33;
const RANGE: usize = 34;
const HASH: usize = 42;
const SECOND: usize = 43;
const HASH_LIVE: usize = 44;
const NC: usize = 45;
fn constants(r: usize) -> [F; 12] {
    match r {
        0..=3 => rc(r + 1),
        4..=6 => from_fn(|i| {
            if i < if r == 4 { 8 } else { 7 } {
                GOLDILOCKS_POSEIDON2_RC_12_INTERNAL[[0, 8, 15][r - 4] + i]
            } else {
                F::ZERO
            }
        }),
        7..=10 => rc(r + 20),
        _ => [F::ZERO; 12],
    }
}
// Linear basis expansion gives the input to each partial S-box and the final state.
fn partial_map() -> [[F; 20]; 32] {
    let mut map = [[F::ZERO; 20]; 32];
    for basis in 0..20 {
        let mut s: [F; 12] = from_fn(|i| F::from_bool(i == basis));
        for j in 0..8 {
            map[j][basis] = s[0];
            s[0] = F::from_bool(basis == 12 + j);
            L::internal_linear_layer(&mut s);
            if j == 6 {
                for i in 0..12 {
                    map[8 + i][basis] = s[i]
                }
            }
        }
        for i in 0..12 {
            map[20 + i][basis] = s[i]
        }
    }
    map
}
fn partial_word(i: usize) -> usize {
    if i < 4 { 20 + i } else { 29 + i }
}
pub(crate) struct Pay(Vec<Vec<F>>, [[F; 20]; 32]);
impl Pay {
    pub(crate) fn new() -> Self {
        let mut p = vec![vec![F::ZERO; N]; NC];
        for t in 0..N {
            let r = t % 12;
            // Transfer the second amount sum from its arithmetic slot to its root check.
            if (42 * 12..76 * 12 - 1).contains(&t) {
                p[HASH_LIVE][t] = F::ONE
            }
            match slot(t / 12) {
                Amount(s) => {
                    p[AR][t] = F::ONE;
                    if r < 8 {
                        p[RANGE + r][t] = F::ONE;
                    }
                    if r == 11 {
                        p[if s < 2 { PLUS } else { MINUS }][t] = F::ONE;
                        if s == 0 {
                            p[FIRST][t] = F::ONE
                        }
                        if s == 1 {
                            p[SECOND][t] = F::ONE
                        }
                        if s == 3 {
                            p[LAST][t] = F::ONE
                        }
                        if s % 2 == 0 {
                            p[REAL][t] = F::ONE
                        }
                    }
                }
                Hash(s, j) => {
                    p[HASH][t] = F::from_bool(r == 4);
                    for (i, c) in constants(r).into_iter().enumerate() {
                        p[i][t] = c
                    }
                    p[match r {
                        0 => 12,
                        4..=6 => 14,
                        11 => 15,
                        _ => 13,
                    }][t] = F::ONE;
                    if r == 0 {
                        p[DOMAIN][t] = F::from_usize(match j {
                            0 => 1,
                            1 => 2,
                            2 => 3,
                            3 => 4,
                            36 => 5,
                            _ => 6,
                        });
                        if j == 0 {
                            p[OWNER][t] = F::ONE
                        }
                    }
                    if r == 11 {
                        match j {
                            0..=2 => p[COPY][t] = F::ONE,
                            3 if s < 2 => p[LEAF][t] = F::ONE,
                            3 => p[RESULT + s][t] = F::ONE,
                            36 => {
                                p[RESULT + s][t] = F::ONE;
                                p[TAG][t] = F::ONE;
                            }
                            4..=34 => p[PATH][t] = F::ONE,
                            35 => p[ROOT + s][t] = F::ONE,
                            _ => unreachable!(),
                        }
                    }
                }
                Pad => (),
            }
        }
        Self(p, partial_map())
    }
}
impl BaseAir<F> for Pay {
    fn width(&self) -> usize {
        W
    }
    fn num_public_values(&self) -> usize {
        PUBLIC
    }
    fn num_periodic_columns(&self) -> usize {
        NC
    }
    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> {
        Cow::Borrowed(&self.0)
    }
}
impl<B: AirBuilder<F = F>> Air<B> for Pay {
    fn eval(&self, b: &mut B) {
        let win = b.main();
        let a = win.current_slice();
        let n = win.next_slice();
        let p: Vec<B::Expr> = b.periodic_values().iter().map(|v| (*v).into()).collect();
        let v: Vec<B::Expr> = b.public_values().iter().map(|v| (*v).into()).collect();
        let mut init: [B::Expr; 12] = from_fn(|i| a[i].into());
        L::external_linear_layer(&mut init);
        let mut first: [B::Expr; 12] = from_fn(|i| {
            let x = init[i].clone() + p[i].clone();
            b.when(p[12].clone()).assert_eq(a[12 + i], x.cube());
            a[12 + i] * a[12 + i] * x
        });
        let mut full: [B::Expr; 12] = from_fn(|i| {
            let x = a[i] + p[i].clone();
            b.when(p[13].clone()).assert_eq(a[12 + i], x.cube());
            a[12 + i] * a[12 + i] * x
        });
        let linear = |row: usize| -> B::Expr {
            let x: B::Expr = (0..12).map(|k| a[k] * self.1[row][k]).sum();
            let y: B::Expr = (0..7)
                .map(|k| a[partial_word(k)] * self.1[row][12 + k])
                .sum();
            x + y
        };
        for j in 0..7 {
            let x = linear(j) + p[j].clone();
            b.when(p[14].clone()).assert_eq(a[12 + j], x.cube());
            b.when(p[14].clone())
                .assert_eq(a[partial_word(j)], a[12 + j] * a[12 + j] * x)
        }
        let x = linear(7) + p[7].clone();
        b.when(p[HASH].clone()).assert_eq(a[19], x.cube());
        let last = a[19] * a[19] * x;
        L::external_linear_layer(&mut first);
        L::external_linear_layer(&mut full);
        for i in 0..12 {
            b.when(p[12].clone()).assert_eq(n[i], first[i].clone());
            b.when(p[13].clone()).assert_eq(n[i], full[i].clone());
            b.when(p[14].clone() - p[HASH].clone())
                .assert_eq(n[i], linear(8 + i));
            b.when(p[HASH].clone())
                .assert_eq(n[i], linear(20 + i) + last.clone() * self.1[20 + i][19]);
        }
        b.when(p[12].clone()).assert_eq(a[8], p[DOMAIN].clone());
        for i in 9..12 {
            b.when(p[12].clone()).assert_zero(a[i])
        }
        // Ordinary hash rows use 0..11 for state, 12..23 for cubing. In arithmetic
        // slots those columns instead hold digest, limbs and 16 Boolean bits.
        let end = p[PLUS].clone() + p[MINUS].clone();
        let bitrow: B::Expr = (0..8).map(|i| p[RANGE + i].clone()).sum();
        let mut limb = B::Expr::ZERO;
        for i in 0..16 {
            b.when(bitrow.clone()).assert_bool(a[8 + i]);
            limb += a[8 + i] * F::from_u64(1 << i);
        }
        for i in 0..4 {
            b.when(p[RANGE + i].clone())
                .assert_eq(a[4 + i], limb.clone());
            b.when(p[RANGE + 4 + i].clone())
                .assert_eq(a[32 + i], limb.clone());
        }
        let amount_sum: B::Expr = (4..8).map(|i| a[i].into()).sum();
        b.when(p[REAL].clone())
            .assert_one(amount_sum.clone() * a[12]);
        b.when(p[SECOND].clone()).assert_eq(n[32], amount_sum);
        b.when(p[HASH_LIVE].clone()).assert_eq(a[32], n[32]);
        b.when(p[12].clone()).assert_bool(a[33]);
        for i in 0..4 {
            // Addition and subtraction operate on four base-65536 digits. New and
            // old totals are bounded. Final carry and borrow must both be zero.
            let before = a[28 + i];
            let after = a[32 + i];
            let carry = a[8 + i];
            b.when(p[FIRST].clone()).assert_zero(before);
            b.when(p[LAST].clone()).assert_eq(after, v[20 + i].clone());
            b.when(end.clone()).assert_bool(carry);
            if i == 3 {
                b.when(end.clone()).assert_zero(carry)
            }
            let mut inc: B::Expr = a[4 + i].into();
            if i > 0 {
                inc += a[7 + i].into()
            }
            let delta = inc - carry * F::from_u64(65536);
            b.when(p[PLUS].clone())
                .assert_eq(after, before + delta.clone());
            b.when(p[MINUS].clone()).assert_eq(before, after + delta);
            b.when_transition()
                .when(B::Expr::ONE - end.clone())
                .assert_eq(before, n[28 + i]);
            b.when(end.clone()).assert_eq(after, n[28 + i]);
            b.when(p[AR].clone() - end.clone())
                .assert_eq(after, n[32 + i]);
            b.when(p[AR].clone()).assert_eq(a[i], n[i]);
            b.when(p[AR].clone()).assert_eq(a[4 + i], n[4 + i]);
            b.when(p[COPY].clone()).assert_eq(a[i], n[i]);
            // Keep the spend secret only until its tag hash input has been set.
            // Reuse that register for the leaf during tag computation.
            b.when(p[OWNER].clone()).assert_eq(a[i], a[24 + i]);
            b.when(p[OWNER].clone()).assert_zero(a[4 + i]);
            let keep = B::Expr::ONE - p[LEAF].clone() - p[ROOT].clone() - p[ROOT + 1].clone();
            b.when_transition()
                .when(keep)
                .assert_eq(a[24 + i], n[24 + i]);
            b.when(p[LEAF].clone()).assert_eq(a[i], n[i]);
            b.when(p[LEAF].clone()).assert_eq(a[24 + i], n[4 + i]);
            b.when(p[LEAF].clone()).assert_eq(a[i], n[24 + i]);
            let selected = n[i] + n[33] * (n[4 + i] - n[i]);
            b.when(p[TAG].clone())
                .assert_eq(a[24 + i], selected.clone());
            b.when(p[PATH].clone()).assert_eq(a[i], selected);
            b.when(p[ROOT].clone()).assert_eq(a[i], v[i].clone());
            b.when(p[ROOT + 1].clone() * a[32])
                .assert_eq(a[i], v[i].clone());
            for s in 0..4 {
                b.when(p[RESULT + s].clone())
                    .assert_eq(a[i], v[4 + s * 4 + i].clone());
            }
        }
    }
}
