//! Dense, constant-time multiplication in F_2[X]/(X^N − 1).
//!
//! The spec (§3.4) describes Toom-Cook/Karatsuba; any exact product is bit-identical,
//! so we use an uneven-split Karatsuba over 64-bit words down to a schoolbook base,
//! with a carry-less 64×64 multiply that is constant time on every path: PMULL on
//! aarch64, PCLMULQDQ on x86-64, or a portable integer-multiply method elsewhere.
//! Sparsity of the operands is never exploited.

use crate::ct::clmul32;
use crate::params::{N, N_WORDS};

/// An element of R, little-endian bit order; bits ≥ N are always zero.
pub type Poly = [u64; N_WORDS];

const BASE: usize = 16;
const SCRATCH: usize = 4 * 1024;
const TAIL_BITS: usize = N % 64;
const TAIL_MASK: u64 = (1u64 << TAIL_BITS) - 1;

/// Portable 64×64 → 128 carry-less multiply (one Karatsuba step over `ct::clmul32`).
#[inline]
#[cfg_attr(not(any(test, feature = "force-portable")), allow(dead_code))]
pub(crate) fn clmul64_portable(a: u64, b: u64) -> (u64, u64) {
    let (a0, a1) = (a as u32, (a >> 32) as u32);
    let (b0, b1) = (b as u32, (b >> 32) as u32);
    let p0 = clmul32(a0, b0);
    let p2 = clmul32(a1, b1);
    let p1 = clmul32(a0 ^ a1, b0 ^ b1) ^ p0 ^ p2;
    (p0 ^ (p1 << 32), p2 ^ (p1 >> 32))
}

#[cfg(all(
    target_arch = "aarch64",
    target_feature = "aes",
    not(feature = "force-portable")
))]
#[inline]
#[allow(unsafe_code)]
fn clmul64(a: u64, b: u64) -> (u64, u64) {
    // SAFETY: the `aes` target feature (which provides PMULL) is enabled at compile time.
    let r: u128 = unsafe { core::arch::aarch64::vmull_p64(a, b) };
    (r as u64, (r >> 64) as u64)
}

#[cfg(all(
    target_arch = "x86_64",
    target_feature = "pclmulqdq",
    not(feature = "force-portable")
))]
#[inline]
#[allow(unsafe_code)]
fn clmul64(a: u64, b: u64) -> (u64, u64) {
    use core::arch::x86_64::*;
    // SAFETY: `pclmulqdq` (and SSE2, baseline on x86-64) are enabled at compile time.
    unsafe {
        let r = _mm_clmulepi64_si128(_mm_set_epi64x(0, a as i64), _mm_set_epi64x(0, b as i64), 0);
        (
            _mm_cvtsi128_si64(r) as u64,
            _mm_cvtsi128_si64(_mm_srli_si128(r, 8)) as u64,
        )
    }
}

#[cfg(not(any(
    all(
        target_arch = "aarch64",
        target_feature = "aes",
        not(feature = "force-portable")
    ),
    all(
        target_arch = "x86_64",
        target_feature = "pclmulqdq",
        not(feature = "force-portable")
    )
)))]
#[inline]
fn clmul64(a: u64, b: u64) -> (u64, u64) {
    clmul64_portable(a, b)
}

/// r (len 2n) = a · b (len n each), schoolbook.
fn schoolbook(r: &mut [u64], a: &[u64], b: &[u64]) {
    r.fill(0);
    for i in 0..a.len() {
        for j in 0..b.len() {
            let (lo, hi) = clmul64(a[i], b[j]);
            r[i + j] ^= lo;
            r[i + j + 1] ^= hi;
        }
    }
}

/// r (len 2n) = a · b (len n each), Karatsuba with uneven split h = ⌈n/2⌉.
fn karatsuba(r: &mut [u64], a: &[u64], b: &[u64], scratch: &mut [u64]) {
    let n = a.len();
    debug_assert!(b.len() == n && r.len() == 2 * n);
    if n <= BASE {
        schoolbook(r, a, b);
        return;
    }
    let h = (n + 1) >> 1; // ⌈n/2⌉
    let l = n - h;
    {
        let (z0, z2) = r.split_at_mut(2 * h);
        karatsuba(z0, &a[..h], &b[..h], scratch);
        karatsuba(z2, &a[h..], &b[h..], scratch);
    }
    let (sa, rest) = scratch.split_at_mut(h);
    let (sb, rest) = rest.split_at_mut(h);
    let (z1, rest) = rest.split_at_mut(2 * h);
    sa.copy_from_slice(&a[..h]);
    sb.copy_from_slice(&b[..h]);
    for i in 0..l {
        sa[i] ^= a[h + i];
        sb[i] ^= b[h + i];
    }
    karatsuba(z1, sa, sb, rest);
    for i in 0..2 * h {
        z1[i] ^= r[i];
    }
    for i in 0..2 * l {
        z1[i] ^= r[2 * h + i];
    }
    for i in 0..2 * h {
        r[h + i] ^= z1[i];
    }
    crate::ct::wipe(&mut scratch[..4 * h]);
}

/// a · b mod (X^N − 1).
pub fn mul(a: &Poly, b: &Poly) -> Poly {
    let mut prod = [0u64; 2 * N_WORDS];
    let mut scratch = [0u64; SCRATCH];
    karatsuba(&mut prod, a, b, &mut scratch);
    let q = N / 64;
    let mut r = [0u64; N_WORDS];
    for i in 0..N_WORDS {
        let hi = (prod[q + i] >> TAIL_BITS) | (prod[q + i + 1] << (64 - TAIL_BITS));
        r[i] = prod[i] ^ hi;
    }
    r[N_WORDS - 1] &= TAIL_MASK;
    crate::ct::wipe(&mut prod);
    r
}

pub fn add_assign(a: &mut Poly, b: &Poly) {
    for i in 0..N_WORDS {
        a[i] ^= b[i];
    }
}

/// Little-endian bytes → words (input of at most N_WORDS·8 bytes).
pub fn from_bytes(bytes: &[u8]) -> Poly {
    let mut p = [0u64; N_WORDS];
    for i in 0..bytes.len() {
        p[i >> 3] |= (bytes[i] as u64) << (8 * (i & 7));
    }
    p
}

/// Words → little-endian bytes, writing exactly `out.len()` bytes.
pub fn to_bytes(p: &[u64], out: &mut [u8]) {
    for i in 0..out.len() {
        out[i] = (p[i >> 3] >> (8 * (i & 7))) as u8;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xorshift(s: &mut u64) -> u64 {
        *s ^= *s << 13;
        *s ^= *s >> 7;
        *s ^= *s << 17;
        *s
    }

    fn clmul_ref(a: u64, b: u64) -> u128 {
        let mut r = 0u128;
        for i in 0..64 {
            if (b >> i) & 1 == 1 {
                r ^= (a as u128) << i;
            }
        }
        r
    }

    #[test]
    fn clmul_paths_agree() {
        let mut s = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..20_000 {
            let (a, b) = (xorshift(&mut s), xorshift(&mut s));
            let want = clmul_ref(a, b);
            let (lo, hi) = clmul64_portable(a, b);
            assert_eq!((hi as u128) << 64 | lo as u128, want);
            let (lo, hi) = clmul64(a, b);
            assert_eq!((hi as u128) << 64 | lo as u128, want);
        }
        let m = u64::MAX;
        let (lo, hi) = clmul64_portable(m, m);
        assert_eq!((hi as u128) << 64 | lo as u128, clmul_ref(m, m));
    }

    /// Compare against a sparse rotate-and-xor reference.
    #[test]
    fn ring_mul_matches_reference() {
        let mut s = 0x1234_5678_9ABC_DEF1u64;
        let mut a = [0u64; N_WORDS];
        for w in a.iter_mut() {
            *w = xorshift(&mut s);
        }
        a[N_WORDS - 1] &= TAIL_MASK;
        let support: Vec<usize> = (0..40).map(|_| (xorshift(&mut s) as usize) % N).collect();
        let mut b = [0u64; N_WORDS];
        for &p in &support {
            b[p / 64] ^= 1 << (p % 64);
        }
        let get = |v: &Poly, i: usize| (v[i / 64] >> (i % 64)) & 1;
        let mut want = [0u64; N_WORDS];
        for p in 0..N {
            if get(&b, p) == 1 {
                for i in 0..N {
                    if get(&a, i) == 1 {
                        let k = (i + p) % N;
                        want[k / 64] ^= 1 << (k % 64);
                    }
                }
            }
        }
        assert_eq!(mul(&a, &b), want);
        assert_eq!(mul(&b, &a), want);
    }
}
