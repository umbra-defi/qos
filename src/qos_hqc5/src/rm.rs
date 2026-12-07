//! Duplicated Reed–Muller code: RM(1,7) [128, 8, 64] repeated 5 times (spec §3.5.3).

use crate::ct;
use crate::params::{N1, N2_BYTES, N3, RM_MULT};

const ROW_BYTES: usize = N3 / 8;

/// rm_generator_matrix (k3 × 16 bytes); row i is selected by message bit 7 − i.
const GEN: [[u8; ROW_BYTES]; 8] = {
    let mut g = [[0u8; ROW_BYTES]; 8];
    let mut j = 0;
    while j < ROW_BYTES {
        g[0][j] = 0xFF;
        g[1][j] = if j & 8 != 0 { 0xFF } else { 0x00 };
        g[2][j] = if j & 4 != 0 { 0xFF } else { 0x00 };
        g[3][j] = if j & 2 != 0 { 0xFF } else { 0x00 };
        g[4][j] = if j & 1 != 0 { 0xFF } else { 0x00 };
        g[5][j] = 0x0F;
        g[6][j] = 0x33;
        g[7][j] = 0x55;
        j += 1;
    }
    g
};

/// RM.Encode of one byte (branch-free).
fn encode_byte(m: u8) -> [u8; ROW_BYTES] {
    let mut cw = [0u8; ROW_BYTES];
    for i in 0..8 {
        let mask = ct::bit_mask_u8(m >> (7 - i));
        for j in 0..ROW_BYTES {
            cw[j] ^= GEN[i][j] & mask;
        }
    }
    cw
}

/// dRM.Encode: n1 bytes → n1·n2 bytes.
pub fn encode(msg: &[u8; N1], out: &mut [u8; N1 * N2_BYTES]) {
    for i in 0..N1 {
        let cw = encode_byte(msg[i]);
        for rep in 0..RM_MULT {
            for j in 0..ROW_BYTES {
                out[i * N2_BYTES + rep * ROW_BYTES + j] = cw[j];
            }
        }
    }
}

/// Decode one n2-byte duplicated block (ExpandAndSum, Hadamard, FindPeaks).
fn decode_block(w: &[u8]) -> u8 {
    // ExpandAndSum
    let mut a = [0i32; N3];
    for rep in 0..RM_MULT {
        for j in 0..ROW_BYTES {
            let b = w[rep * ROW_BYTES + j];
            for k in 0..8 {
                a[8 * j + k] = a[8 * j + k].wrapping_add(((b >> (7 - k)) & 1) as i32);
            }
        }
    }
    // Hadamard transform, 7 stages of 64 butterflies.
    let mut b = [0i32; N3];
    for _ in 0..7 {
        for j in 0..N3 / 2 {
            let (x, y) = (a[2 * j], a[2 * j + 1]);
            b[j] = x.wrapping_add(y);
            b[j + N3 / 2] = x.wrapping_sub(y);
        }
        core::mem::swap(&mut a, &mut b);
    }
    let hc = &mut a;
    hc[0] = hc[0].wrapping_sub((N3 / 2 * RM_MULT) as i32);

    // FindPeaks: first index of strictly maximal |coeff|; MSB from its sign.
    let mut peak_mag = 0i32;
    let mut peak_idx = 0i32;
    let mut peak_val = hc[0];
    for i in 0..N3 {
        let c = hc[i];
        let mag = ct::abs_i32(c);
        let gt = ct::gt_i32(mag, peak_mag);
        peak_mag = ct::sel_i32(gt, mag, peak_mag);
        peak_idx = ct::sel_i32(gt, i as i32, peak_idx);
        peak_val = ct::sel_i32(gt, c, peak_val);
    }
    let pos = ct::gt_i32(peak_val, 0) as u8;
    let r = (peak_idx as u8) | (pos & 0x80);
    ct::wipe(&mut a);
    ct::wipe(&mut b);
    r
}

/// dRM.Decode: n1·n2 bytes → n1 bytes.
pub fn decode(w: &[u8; N1 * N2_BYTES]) -> [u8; N1] {
    let mut m = [0u8; N1];
    for i in 0..N1 {
        m[i] = decode_block(&w[i * N2_BYTES..(i + 1) * N2_BYTES]);
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generator_rows_match_spec_table() {
        assert_eq!(
            GEN[1],
            [0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255]
        );
        assert_eq!(
            GEN[2],
            [0, 0, 0, 0, 255, 255, 255, 255, 0, 0, 0, 0, 255, 255, 255, 255]
        );
        assert_eq!(
            GEN[3],
            [0, 0, 255, 255, 0, 0, 255, 255, 0, 0, 255, 255, 0, 0, 255, 255]
        );
        assert_eq!(
            GEN[4],
            [0, 255, 0, 255, 0, 255, 0, 255, 0, 255, 0, 255, 0, 255, 0, 255]
        );
    }

    #[test]
    fn roundtrip_all_bytes_with_errors() {
        for m in 0..=255u8 {
            let cw = encode_byte(m);
            let mut blk = [0u8; N2_BYTES];
            for rep in blk.chunks_exact_mut(ROW_BYTES) {
                rep.copy_from_slice(&cw);
            }
            assert_eq!(decode_block(&blk), m);
            // 159 flipped bits (< d2/2 = 160) must still decode.
            for e in 0..159usize {
                let p = (e * 37 + m as usize * 11) % (N2_BYTES * 8);
                blk[p / 8] ^= 1 << (p % 8);
            }
            // positions may repeat; only assert when the distance is really < 160
            let dist: u32 = blk
                .chunks_exact(ROW_BYTES)
                .flat_map(|r| r.iter().zip(&cw).map(|(a, b)| (a ^ b).count_ones()))
                .sum();
            if dist < 160 {
                assert_eq!(decode_block(&blk), m);
            }
        }
    }
}
