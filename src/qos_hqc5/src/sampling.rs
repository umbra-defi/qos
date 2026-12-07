//! Vector sampling (spec §3.3).

use crate::ct;
use crate::gf2x::{self, Poly};
use crate::keccak::Shake256;
use crate::params::{MASK_N, N, N_BYTES, N_WORDS, REJECTION_THRESHOLD};

const MAX_W: usize = 150;

/// `c mod N` for c < REJECTION_THRESHOLD, by multiply-and-shift.
///
/// A `%` by a constant can compile to a hardware divide at opt-level 0, and divide
/// latency depends on the operand on most CPUs. ⌊c·19076490 / 2^40⌋ = ⌊c / N⌋
/// exactly for every c < 2^24 below the threshold (checked exhaustively in the tests).
#[inline]
fn reduce_mod_n(c: u32) -> u32 {
    const MAGIC: u64 = 0x0123_158A;
    let q = ((c as u64).wrapping_mul(MAGIC) >> 40) as u32;
    c.wrapping_sub(q.wrapping_mul(N as u32))
}

/// SampleVect: uniform vector of R.
pub fn sample_vect(xof: &mut Shake256) -> Poly {
    let mut v = [0u8; N_BYTES];
    xof.squeeze(&mut v);
    v[N_BYTES - 1] &= MASK_N;
    gf2x::from_bytes(&v)
}

/// ComputeVectorFromSupport without secret-dependent memory addresses:
/// every output word scans the whole support.
fn vector_from_support(support: &[u32]) -> Poly {
    let mut word_idx = [0u32; MAX_W];
    let mut bit = [0u64; MAX_W];
    for n in 0..support.len() {
        let p = support[n];
        word_idx[n] = p >> 6;
        bit[n] = ct::pow2_u64(p & 63);
    }
    let w = support.len();
    let mut v = [0u64; N_WORDS];
    for k in 0..N_WORDS {
        let mut acc = 0u64;
        for n in 0..w {
            let m = ct::eq_u32(word_idx[n], k as u32) as u64;
            acc |= (m | (m << 32)) & bit[n];
        }
        v[k] = acc;
    }
    ct::wipe(&mut word_idx);
    ct::wipe(&mut bit);
    v
}

/// SampleFixedWeightVect$ (SampleSupport1): uniform weight-w vector by rejection.
///
/// Timing reveals only how many 3-byte candidates were discarded, which is
/// inherent to the spec's rejection sampler and independent of the output.
pub fn sample_fixed_weight_uniform(xof: &mut Shake256, w: usize) -> Poly {
    debug_assert!(w <= MAX_W);
    let mut support = [0u32; MAX_W];
    let mut buf = [0u8; 3];
    let mut i = 0usize;
    while i < w {
        xof.squeeze(&mut buf);
        let c = buf[0] as u32 | (buf[1] as u32) << 8 | (buf[2] as u32) << 16;
        if c >= REJECTION_THRESHOLD {
            continue;
        }
        let c = reduce_mod_n(c);
        // Scan every slot (fixed trip count) and keep only matches below i.
        let mut dup = 0u32;
        for j in 0..w {
            dup |= ct::eq_u32(support[j], c) & ct::lt_i32(j as i32, i as i32) as u32;
        }
        // Store unconditionally; the slot is only kept when the candidate is fresh.
        support[i] = c;
        i = i.wrapping_add((!dup & 1) as usize);
    }
    let v = vector_from_support(&support[..w]);
    ct::wipe(&mut support);
    ct::wipe(&mut buf);
    v
}

/// SampleFixedWeightVect (SampleSupport2): Lemire reduction, no rejection.
pub fn sample_fixed_weight(xof: &mut Shake256, w: usize) -> Poly {
    debug_assert!(w <= MAX_W);
    let mut rnd = [0u8; 4 * MAX_W];
    xof.squeeze(&mut rnd[..4 * w]);
    let mut support = [0u32; MAX_W];
    for i in 0..w {
        let r = (rnd[4 * i] as u64)
            | (rnd[4 * i + 1] as u64) << 8
            | (rnd[4 * i + 2] as u64) << 16
            | (rnd[4 * i + 3] as u64) << 24; // u32::from_le_bytes
        support[i] = (i as u32).wrapping_add((r.wrapping_mul((N - i) as u64) >> 32) as u32);
    }
    for k in 0..w {
        let i = w - 1 - k;
        for j in i + 1..w {
            let eq = ct::eq_u32(support[i], support[j]);
            support[i] ^= eq & (support[i] ^ i as u32);
        }
    }
    let v = vector_from_support(&support[..w]);
    ct::wipe(&mut support);
    ct::wipe(&mut rnd);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn weight(v: &Poly) -> u32 {
        v.iter().map(|w| w.count_ones()).sum()
    }

    #[test]
    fn pow2_exhaustive() {
        for s in 0..64 {
            assert_eq!(ct::pow2_u64(s), 1u64 << s);
        }
    }

    #[test]
    fn reduce_mod_n_exhaustive() {
        for c in 0..REJECTION_THRESHOLD {
            assert_eq!(reduce_mod_n(c), c % N as u32, "c = {c}");
        }
    }

    #[test]
    fn weights_are_exact() {
        for seed in 0..50u8 {
            let mut x = Shake256::new();
            x.absorb(&[seed; 32]);
            assert_eq!(weight(&sample_fixed_weight_uniform(&mut x, 132)), 132);
            assert_eq!(weight(&sample_fixed_weight(&mut x, 150)), 150);
            let v = sample_vect(&mut x);
            assert_eq!(v[N_WORDS - 1] >> (N % 64), 0);
        }
    }
}
