//! Constant-time helpers. Every mask is all-ones (true) or all-zeros (false).
//! `black_box` discourages the optimiser from turning masks back into branches.

use core::hint::black_box;

/// All-ones if bit 0 of `x` is set, else zero.
#[inline]
pub fn bit_mask_u8(x: u8) -> u8 {
    black_box(0u8.wrapping_sub(black_box(x) & 1))
}

/// Constant-time 32×32 → 64 carry-less multiply using only integer multiplies.
///
/// Operands are split into four interleaved bit classes so each integer product
/// has at most 8 contributing terms per output position. A sum of at most 8 needs
/// 4 bits, so carries never reach the next bit of the same class. There are no
/// masks derived from operand bits, so the compiler has nothing to turn into a branch.
#[inline]
pub fn clmul32(x: u32, y: u32) -> u64 {
    const M0: u64 = 0x1111_1111;
    const M1: u64 = 0x2222_2222;
    const M2: u64 = 0x4444_4444;
    const M3: u64 = 0x8888_8888;
    let (x, y) = (x as u64, y as u64);
    let (x0, x1, x2, x3) = (x & M0, x & M1, x & M2, x & M3);
    let (y0, y1, y2, y3) = (y & M0, y & M1, y & M2, y & M3);
    let z0 = x0.wrapping_mul(y0) ^ x1.wrapping_mul(y3) ^ x2.wrapping_mul(y2) ^ x3.wrapping_mul(y1);
    let z1 = x0.wrapping_mul(y1) ^ x1.wrapping_mul(y0) ^ x2.wrapping_mul(y3) ^ x3.wrapping_mul(y2);
    let z2 = x0.wrapping_mul(y2) ^ x1.wrapping_mul(y1) ^ x2.wrapping_mul(y0) ^ x3.wrapping_mul(y3);
    let z3 = x0.wrapping_mul(y3) ^ x1.wrapping_mul(y2) ^ x2.wrapping_mul(y1) ^ x3.wrapping_mul(y0);
    (z0 & 0x1111_1111_1111_1111)
        | (z1 & 0x2222_2222_2222_2222)
        | (z2 & 0x4444_4444_4444_4444)
        | (z3 & 0x8888_8888_8888_8888)
}

/// 2^s for s in 0..64 without a variable shift.
///
/// Shifts by a secret amount carry a std precondition check (a branch) in debug
/// builds, so the exponent is applied bit by bit with constant shifts and multiplies.
#[inline]
pub fn pow2_u64(s: u32) -> u64 {
    let s = black_box(s);
    let mut v = 1u64;
    for k in 0..6 {
        let bit = ((s >> k) & 1) as u64;
        let step = (1u64 << (1u32 << k)).wrapping_sub(1); // 2^(2^k) − 1, public
        v = v.wrapping_mul(1u64.wrapping_add(bit.wrapping_mul(step)));
    }
    v
}

/// All-ones if `a == b`.
#[inline]
pub fn eq_u32(a: u32, b: u32) -> u32 {
    let x = a ^ b;
    let nz = (x | x.wrapping_neg()) >> 31; // 1 if x != 0
    black_box(nz.wrapping_sub(1))
}

/// All-ones if `x != 0`.
#[inline]
pub fn nonzero_u8(x: u8) -> u8 {
    let x = x as u32;
    let nz = (x | x.wrapping_neg()) >> 31;
    black_box(0u8.wrapping_sub(nz as u8))
}

/// All-ones (−1) if `a < b`; inputs must be small enough that `a − b` cannot overflow.
#[inline]
pub fn lt_i32(a: i32, b: i32) -> i32 {
    black_box(a.wrapping_sub(b) >> 31)
}

/// All-ones (−1) if `a > b`.
#[inline]
pub fn gt_i32(a: i32, b: i32) -> i32 {
    lt_i32(b, a)
}

/// All-ones (−1) if `a == b`.
#[inline]
pub fn eq_i32(a: i32, b: i32) -> i32 {
    eq_u32(a as u32, b as u32) as i32
}

/// `mask ? a : b`.
#[inline]
pub fn sel_i32(mask: i32, a: i32, b: i32) -> i32 {
    b ^ (mask & (a ^ b))
}

/// `mask ? a : b`.
#[inline]
pub fn sel_u8(mask: u8, a: u8, b: u8) -> u8 {
    b ^ (mask & (a ^ b))
}

#[inline]
pub fn min_i32(a: i32, b: i32) -> i32 {
    sel_i32(lt_i32(a, b), a, b)
}

#[inline]
pub fn max_i32(a: i32, b: i32) -> i32 {
    sel_i32(gt_i32(a, b), a, b)
}

/// Constant-time absolute value.
#[inline]
pub fn abs_i32(x: i32) -> i32 {
    let m = x >> 31;
    (x ^ m).wrapping_sub(m)
}

/// All-ones if the two slices are equal (lengths are public).
pub fn eq_bytes(a: &[u8], b: &[u8]) -> u8 {
    debug_assert_eq!(a.len(), b.len());
    let mut acc = 0u8;
    let n = if a.len() < b.len() { a.len() } else { b.len() };
    for i in 0..n {
        acc |= a[i] ^ b[i];
    }
    !nonzero_u8(acc)
}

/// `dst = mask ? src : dst`, byte-wise.
pub fn cmov(dst: &mut [u8], src: &[u8], mask: u8) {
    let n = if dst.len() < src.len() {
        dst.len()
    } else {
        src.len()
    };
    for i in 0..n {
        dst[i] = sel_u8(mask, src[i], dst[i]);
    }
}

/// Overwrite a secret buffer with zeros in a way the compiler will not elide.
pub fn wipe<T: Copy + Default>(buf: &mut [T]) {
    for i in 0..buf.len() {
        buf[i] = black_box(T::default());
    }
    black_box(&buf);
}
