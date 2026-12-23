// Copyright (c) 2026, The Veylorah Project
//
//! Experimental layout adapter for the single, fixed payment AIR (from VEY Lab 06 R5,
//! src/joint.rs). The quotient and randomizing polynomial are committed at the same
//! transcript boundary and share one root. The trace remains in its own earlier
//! commitment. No other AIR is supported.
//!
//! This build is verifier-only. Every prover entry point of the commitment scheme
//! panics; the C interface never reaches one, and a panic there is caught and reported
//! as a rejection.
use super::*;
use p3_commit::{CommitmentOpening, OpenedValues, OpeningRequest, Pcs, UnivariateStarkPcs};
type D = <P as Pcs<E, C>>::Domain;
type Root = <P as Pcs<E, C>>::Commitment;
type Data = <P as Pcs<E, C>>::ProverData;
type Row = RowMajorMatrix<F>;
type Claim = CommitmentOpening<E, Root, D>;
const EXT: usize = 3;
const CHUNKS: usize = 8;
const PROVER: &str = "verifier-only build: no prover entry point is available";
#[derive(Clone)]
pub struct Joint {
    base: P,
}
impl Joint {
    pub fn new(base: P) -> Self {
        Self { base }
    }
}
// Prover-side storage. Never constructed in this build.
#[allow(dead_code)]
pub enum Store {
    Trace(Data),
}
type Req<'a> = OpeningRequest<'a, Store, E>;

impl Pcs<E, C> for Joint {
    type Domain = D;
    type Commitment = Root;
    type ProverData = Store;
    type Proof = <P as Pcs<E, C>>::Proof;
    type Error = &'static str;
    type ProverError = <P as Pcs<E, C>>::ProverError;
    fn natural_domain_for_degree(&self, n: usize) -> D {
        <P as Pcs<E, C>>::natural_domain_for_degree(&self.base, n)
    }
    fn commit(
        &self,
        _: impl IntoIterator<Item = (D, Row)>,
    ) -> Result<(Root, Store), Self::ProverError> {
        panic!("{PROVER}")
    }
    fn open(
        &self,
        _: Vec<Req<'_>>,
        _: &mut C,
    ) -> Result<(OpenedValues<E>, Self::Proof), Self::ProverError> {
        panic!("{PROVER}")
    }
    fn verify(&self, claims: Vec<Claim>, p: &Self::Proof, c: &mut C) -> Result<(), Self::Error> {
        let [mut r, t, q]: [Claim; 3] = claims.try_into().map_err(|_| "role count")?;
        if r.commitment != q.commitment
            || r.matrices.len() != 1
            || t.matrices.len() != 1
            || q.matrices.len() != CHUNKS
        {
            return Err("joint reference or layout");
        }
        let m = &mut r.matrices[0];
        let trace = &t.matrices[0];
        if m.domain.size() != N * 2
            || trace.domain.size() != N * 2
            || m.points.len() != 1
            || m.points[0].values.len() != EXT
            || trace.points.len() != 2
            || trace.points.iter().any(|x| x.values.len() != W)
            || trace.points[0].point != m.points[0].point
        {
            return Err("opening dimensions");
        }
        for sub in q.matrices {
            if sub.domain.size() != N * 2
                || sub.points.len() != 1
                || sub.points[0].point != m.points[0].point
                || sub.points[0].values.len() != EXT
            {
                return Err("chunk claim");
            }
            m.points[0].values.extend_from_slice(&sub.points[0].values);
        }
        <P as Pcs<E, C>>::verify(&self.base, vec![r, t], p, c).map_err(|_| "hiding proof")
    }
}
impl UnivariateStarkPcs<E, C> for Joint {
    const ZK: bool = true;
    type EvaluationsOnDomain<'a> = <P as UnivariateStarkPcs<E, C>>::EvaluationsOnDomain<'a>;
    fn log_max_trace_height(&self) -> usize {
        <P as UnivariateStarkPcs<E, C>>::log_max_trace_height(&self.base)
    }
    fn log_min_trace_height(&self) -> usize {
        <P as UnivariateStarkPcs<E, C>>::log_min_trace_height(&self.base)
    }
    fn get_quotient_ldes(
        &self,
        _: impl IntoIterator<Item = (D, Row)>,
        _: usize,
    ) -> Result<Vec<Row>, Self::ProverError> {
        panic!("{PROVER}")
    }
    fn commit_ldes(&self, _: Vec<Row>) -> Result<(Root, Store), Self::ProverError> {
        panic!("{PROVER}")
    }
    fn get_opt_randomization_poly_commitment(
        &self,
        _: impl IntoIterator<Item = D>,
    ) -> Result<Option<(Root, Store)>, Self::ProverError> {
        panic!("{PROVER}")
    }
    fn get_evaluations_on_domain<'a>(
        &self,
        d: &'a Store,
        i: usize,
        domain: D,
    ) -> Self::EvaluationsOnDomain<'a> {
        let Store::Trace(t) = d;
        <P as UnivariateStarkPcs<E, C>>::get_evaluations_on_domain(&self.base, t, i, domain)
    }
    fn open_with_preprocessing(
        &self,
        _: Vec<Req<'_>>,
        _: &mut C,
        _: Option<usize>,
    ) -> Result<(OpenedValues<E>, Self::Proof), Self::ProverError> {
        panic!("{PROVER}")
    }
    fn verify_with_preprocessing(
        &self,
        r: Vec<Claim>,
        p: &Self::Proof,
        c: &mut C,
        index: Option<usize>,
    ) -> Result<(), Self::Error> {
        if index.is_some() {
            return Err("preprocessing disabled");
        }
        self.verify(r, p, c)
    }
    fn build_periodic_lde_table(
        &self,
        cols: &[Vec<F>],
        t: D,
        q: D,
    ) -> p3_commit::PeriodicLdeTable<F> {
        <P as UnivariateStarkPcs<E, C>>::build_periodic_lde_table(&self.base, cols, t, q)
    }
}
