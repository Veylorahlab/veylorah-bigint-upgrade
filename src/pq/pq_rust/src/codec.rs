// Copyright (c) 2026, The Veylorah Project
//
// From VEY Lab 06 R5 (src/codec.rs).
// Lossless envelope for the locked bincode/Plonky3 schema. Keep every field,
// digest, proof-of-work witness and option tag. Store vector lengths separately
// by nesting depth. Consecutive equal lengths become (length, repetition) pairs.
// No AIR width, FRI queries, round counts, path lengths or matrix dimensions
// are inferred from examples. An upstream type change needs a schema review.
use super::*;
use bincode::Options;

const BUDGET: usize = 1 << 20;
const WORD: usize = 8;
const EXT: usize = 3 * WORD;
const DIGEST: usize = 4 * WORD;
const LANES: usize = 5;

fn put(out: &mut Vec<u8>, mut n: usize) {
    while n >= 128 {
        out.push((n as u8 & 127) | 128);
        n >>= 7;
    }
    out.push(n as u8);
}
fn get(data: &mut &[u8]) -> Option<usize> {
    let mut value = 0;
    for shift in [0, 7, 14] {
        let (&b, tail) = data.split_first()?;
        *data = tail;
        value |= ((b & 127) as usize) << shift;
        if b < 128 {
            if (shift > 0 && b == 0) || value > BUDGET / WORD {
                return None;
            }
            return Some(value);
        }
    }
    None
}
#[derive(Default)]
struct Shape {
    lanes: [Vec<usize>; LANES],
}
impl Shape {
    fn emit(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for lane in &self.lanes {
            put(&mut out, lane.len());
            let mut i = 0;
            while i < lane.len() {
                let start = i;
                i += 1;
                while i < lane.len() && lane[i] == lane[start] {
                    i += 1;
                }
                put(&mut out, lane[start]);
                put(&mut out, i - start);
            }
        }
        out
    }
    fn read(data: &mut &[u8]) -> Option<Self> {
        let mut shape = Self::default();
        let mut remaining = BUDGET / WORD;
        for lane in &mut shape.lanes {
            let n = get(data)?;
            remaining = remaining.checked_sub(n)?;
            while lane.len() < n {
                let value = get(data)?;
                let count = get(data)?;
                if count == 0 || count > n - lane.len() || lane.last() == Some(&value) {
                    return None;
                }
                lane.resize(lane.len() + count, value);
            }
        }
        Some(shape)
    }
}
struct Walk<'a, const PACK: bool> {
    src: &'a [u8],
    dst: Vec<u8>,
    shape: Shape,
    next: [usize; LANES],
}
impl<'a, const PACK: bool> Walk<'a, PACK> {
    fn bytes(&mut self, n: usize) -> Option<()> {
        if n > BUDGET - self.dst.len() {
            return None;
        }
        self.dst.extend_from_slice(self.src.get(..n)?);
        self.src = self.src.get(n..)?;
        Some(())
    }
    fn count(&mut self, depth: usize) -> Option<usize> {
        if PACK {
            let value =
                usize::try_from(u64::from_le_bytes(self.src.get(..WORD)?.try_into().ok()?)).ok()?;
            if value > BUDGET / WORD {
                return None;
            }
            self.src = &self.src[WORD..];
            self.shape.lanes[depth].push(value);
            Some(value)
        } else {
            let value = *self.shape.lanes[depth].get(self.next[depth])?;
            self.next[depth] += 1;
            if WORD > BUDGET - self.dst.len() {
                return None;
            }
            self.dst.extend_from_slice(&(value as u64).to_le_bytes());
            Some(value)
        }
    }
    fn array(&mut self, rank: usize, element: usize) -> Option<()> {
        let n = self.count(rank)?;
        if rank == 1 {
            self.bytes(n.checked_mul(element)?)?;
        } else {
            for _ in 0..n {
                self.array(rank - 1, element)?;
            }
        }
        Some(())
    }
    fn optional(&mut self, element: usize) -> Option<()> {
        let tag = *self.src.first()?;
        self.bytes(1)?;
        match tag {
            0 => Some(()),
            1 => self.array(1, element),
            _ => None,
        }
    }
    fn paths(&mut self) -> Option<()> {
        self.array(3, WORD)?; // salts
        self.array(1, DIGEST) // shared boundary siblings
    }
    fn walk(&mut self) -> Option<()> {
        self.array(1, DIGEST)?; // trace
        self.array(1, DIGEST)?; // quotient
        self.optional(DIGEST)?; // random commitment
        self.array(1, EXT)?; // local values
        self.optional(EXT)?; // next
        self.optional(EXT)?; // preprocessed local
        self.optional(EXT)?; // preprocessed next
        self.array(2, EXT)?; // quotient chunks
        self.optional(EXT)?; // random evaluation
        self.array(4, EXT)?; // hiding evaluations
        self.bytes(WORD)?; // batch grinding witness
        self.array(2, DIGEST)?; // commit phase
        self.array(1, WORD)?; // commit grinding witnesses
        for _ in 0..self.count(0)? {
            self.array(3, WORD)?; // input evaluations
            self.paths()?;
        }
        for _ in 0..self.count(0)? {
            self.array(2, EXT)?; // FRI siblings
            self.paths()?;
        }
        self.array(1, EXT)?; // final polynomial
        self.bytes(3 * WORD)?; // query grinding witness, degree bits, OOD witness
        if !self.src.is_empty() {
            return None;
        }
        if !PACK && (0..LANES).any(|i| self.next[i] != self.shape.lanes[i].len()) {
            return None;
        }
        Some(())
    }
}
fn pack(fixed: &[u8]) -> Option<Vec<u8>> {
    if fixed.len() > BUDGET {
        return None;
    }
    let mut w = Walk::<true> {
        src: fixed,
        dst: Vec::with_capacity(fixed.len()),
        shape: Shape::default(),
        next: [0; LANES],
    };
    w.walk()?;
    let mut data = w.shape.emit();
    data.extend_from_slice(&w.dst);
    if data.len() > BUDGET {
        return None;
    }
    Some(data)
}
fn unpack(mut data: &[u8]) -> Option<Vec<u8>> {
    if data.len() > BUDGET {
        return None;
    }
    let shape = Shape::read(&mut data)?;
    let mut w = Walk::<false> {
        src: data,
        dst: Vec::with_capacity(data.len()),
        shape,
        next: [0; LANES],
    };
    w.walk()?;
    Some(w.dst)
}
#[cfg(test)]
pub fn encode(proof: &Proof<Config>) -> Vec<u8> {
    pack(&bincode::serialize(proof).expect("proof serialization"))
        .expect("locked hiding FRI schema or byte limit")
}
pub fn decode(raw: &[u8]) -> Option<Proof<Config>> {
    let fixed = unpack(raw)?;
    let proof: Proof<Config> = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(BUDGET as u64)
        .reject_trailing_bytes()
        .deserialize(&fixed)
        .ok()?;
    if bincode::serialize(&proof).ok()? != fixed || pack(&fixed)?.as_slice() != raw {
        return None;
    }
    Some(proof) // Caller must still check pinned profile, public values, and verify().
}
#[cfg(test)]
mod codec_tests {
    use super::*;
    #[test]
    fn lengths_roundtrip() {
        for n in [0, 1, 127, 128, 4095, 16383, 16384, BUDGET / WORD] {
            let mut out = vec![];
            put(&mut out, n);
            let mut input = out.as_slice();
            assert_eq!(get(&mut input), Some(n));
            assert!(input.is_empty());
        }
        assert_eq!(get(&mut &[0x80u8, 0][..]), None);
        assert!(decode(&[]).is_none());
    }
    #[test]
    fn fixtures_reencode_exactly() {
        for name in [
            "pilot.a8",
            "two.a8",
            "padded.a8",
            "capacity.a8",
            "standalone.a9",
        ] {
            let frame = crate::tests::fixture(name);
            let n = u32::from_le_bytes(frame[2584..2588].try_into().unwrap()) as usize;
            let mut raw = frame[2588..2588 + n].to_vec();
            let proof = decode(&raw).unwrap();
            assert_eq!(encode(&proof), raw);
            assert_eq!(bincode::serialize(&proof).unwrap(), unpack(&raw).unwrap());
            assert!(decode(&raw[..raw.len() - 1]).is_none());
            raw.push(0);
            assert!(decode(&raw).is_none());
        }
    }
}
