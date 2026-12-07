//! Arithmetic in F_2^8 = F_2[X]/(X^8 + X^4 + X^3 + X + 1), alpha = 0x03.
//!
//! Two multipliers exist on purpose:
//! * [`mul`] is the runtime multiplier used on secret data. It is built only from
//!   integer multiplies (`ct::clmul32`), so there is no operand-derived mask for
//!   the compiler to turn back into a branch.
//! * [`mul_const`] is a `const fn` bit loop. It is used only to build the public
//!   alpha-power table at compile time and must never touch secret data.

use crate::ct::clmul32;

/// Runtime constant-time multiplication modulo 0x11B (safe on secret operands).
#[inline]
pub fn mul(a: u8, b: u8) -> u8 {
    // 8×8 carry-less product (degree ≤ 14), then fold X^8 ≡ X^4 + X^3 + X + 1 twice:
    // degree ≤ 10 after the first fold, ≤ 6 contributed by the second.
    let p = clmul32(a as u32, b as u32);
    let p = (p & 0xFF) ^ clmul32((p >> 8) as u32, 0x1B);
    let p = (p & 0xFF) ^ clmul32((p >> 8) as u32, 0x1B);
    p as u8
}

/// Compile-time multiplication for public constant tables only. Not constant time.
const fn mul_const(a: u8, b: u8) -> u8 {
    let mut r = 0u8;
    let mut a = a;
    let mut i = 0;
    while i < 8 {
        r ^= a & 0u8.wrapping_sub((b >> i) & 1);
        let hi = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (hi & 0x1B);
        i += 1;
    }
    r
}

/// a^254 = a^{-1} for a ≠ 0, and 0 for a = 0. Fixed sequence of operations.
#[inline]
pub fn inv(a: u8) -> u8 {
    let mut s = a;
    let mut r = 1u8;
    let mut i = 0;
    while i < 7 {
        s = mul(s, s); // a^(2^(i+1))
        r = mul(r, s);
        i += 1;
    }
    r
}

pub const ALPHA: u8 = 0x03;

/// ALPHA_POW[i] = alpha^i for i in 0..255 (public).
pub const ALPHA_POW: [u8; 255] = {
    let mut t = [0u8; 255];
    let mut x = 1u8;
    let mut i = 0;
    while i < 255 {
        t[i] = x;
        x = mul_const(x, ALPHA);
        i += 1;
    }
    t
};

/// alpha^{-i} for public i.
#[inline]
pub const fn alpha_inv_pow(i: usize) -> u8 {
    ALPHA_POW[(255 - i % 255) % 255]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_mul_matches_reference() {
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                assert_eq!(mul(a, b), mul_const(a, b), "{a} * {b}");
            }
        }
    }

    #[test]
    fn field_axioms() {
        for a in 0..=255u8 {
            if a != 0 {
                assert_eq!(mul(a, inv(a)), 1);
            }
            for b in [0u8, 1, 2, 3, 0x53, 0xCA, 0xFF] {
                assert_eq!(mul(a, b), mul(b, a));
            }
        }
        assert_eq!(mul(0x53, 0xCA), 0x01); // classic AES-field pair
        assert_eq!(inv(0), 0);
    }

    #[test]
    fn alpha_is_primitive() {
        let mut seen = [false; 256];
        for &x in ALPHA_POW.iter() {
            assert!(!seen[x as usize]);
            seen[x as usize] = true;
        }
        assert_eq!(mul(ALPHA_POW[254], ALPHA), 1);
    }
}
