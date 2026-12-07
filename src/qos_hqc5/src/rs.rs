//! Shortened Reed–Solomon code sRS[90, 32, 59] over F_2^8 (spec §3.5.2).
//!
//! The decoder follows the spec algorithms step for step, but every data-dependent
//! branch and secret-indexed memory access is replaced by masked arithmetic, so its
//! output is bit-identical to the spec's pseudocode while running in constant time.

use crate::ct;
use crate::gf256::{self, alpha_inv_pow, mul, ALPHA_POW};
use crate::params::{K1, N1, PAR, T1};

/// Generator polynomial g5(X) of sRS[90, 32, 59], low degree first (spec §3.5.2).
pub const GENERATOR: [u8; PAR + 1] = [
    35, 203, 35, 52, 165, 121, 125, 73, 136, 42, 235, 82, 232, 122, 67, 98, 51, 188, 230, 82, 164,
    117, 103, 184, 209, 218, 244, 181, 122, 10, 25, 138, 216, 182, 225, 145, 100, 244, 5, 142, 213,
    238, 15, 150, 59, 28, 244, 222, 252, 85, 125, 59, 52, 215, 180, 34, 173, 208, 1,
];

/// One LFSR step: `cw[j] = cw[j-1] ^ gate·g_j` for j = 57 down to 1, then `cw[0] = gate·g_0`.
fn lfsr_step(cw: &mut [u8; N1], gate: u8) {
    for k in 1..PAR {
        let j = PAR - k;
        cw[j] = cw[j - 1] ^ mul(gate, GENERATOR[j]);
    }
    cw[0] = mul(gate, GENERATOR[0]);
}

/// RS.Encode: systematic LFSR encoding; parity in [0, 58), message in [58, 90).
pub fn encode(msg: &[u8; K1]) -> [u8; N1] {
    let mut cw = [0u8; N1];
    for i in 0..K1 {
        let gate = msg[K1 - 1 - i] ^ cw[PAR - 1];
        lfsr_step(&mut cw, gate);
    }
    cw[PAR..].copy_from_slice(msg);
    cw
}

/// RS.Decode.EvaluatePoly at a public point.
fn eval(poly: &[u8], degree: usize, point: u8) -> u8 {
    let mut pp = point;
    let mut e = poly[0];
    for i in 1..degree + 1 {
        e ^= mul(poly[i], pp);
        pp = mul(pp, point);
    }
    e
}

/// RS.Decode.ComputeSyndromes.
pub fn syndromes(rw: &[u8; N1]) -> [u8; 2 * T1] {
    let mut s = [0u8; 2 * T1];
    for i in 0..2 * T1 {
        s[i] = eval(rw, N1 - 1, ALPHA_POW[i + 1]);
    }
    s
}

/// `sigma_rho[i]` if 0 ≤ i ≤ T1, else 0, scanning every slot (no secret index).
fn select_coef(sigma_rho: &[u8; T1 + 1], i: i32) -> u8 {
    let mut src = 0u8;
    for k in 0..T1 + 1 {
        src |= sigma_rho[k] & ct::eq_i32(k as i32, i) as u8;
    }
    src
}

/// RS.Decode.ComputeErrorLocatorPolynomial (Berlekamp), constant time.
pub fn error_locator(syn: &[u8; 2 * T1]) -> [u8; T1 + 1] {
    let t = T1 as i32;
    let mut sigma = [0u8; T1 + 1];
    let mut d: i32 = 0;
    let mut sigma_rho = [0u8; T1 + 1];
    let mut deg_rho: i32 = 0;
    sigma[0] = 1;
    let mut dmu = syn[0];
    let mut rho: i32 = -1;
    sigma_rho[0] = 1;
    let mut drho: u8 = 1;

    for mu in 0..2 * T1 {
        let mu_i = mu as i32;
        let nz = ct::nonzero_u8(dmu) as i8 as i32; // −1 iff dmu ≠ 0

        // (sigma_mu, deg_sigma_mu) ← (sigma, d); only consumed when dmu ≠ 0.
        let sigma_mu = sigma;
        let deg_mu = d;

        // sigma[i + mu − rho] ⊕= dmu·drho⁻¹·sigma_rho[i] for 0 ≤ i ≤ min(deg_rho, t − (mu − rho)).
        let shift = mu_i.wrapping_sub(rho);
        let bound = ct::min_i32(deg_rho, t.wrapping_sub(shift));
        let coef = mul(dmu, gf256::inv(drho));
        for p in 0..=T1 {
            let i = (p as i32).wrapping_sub(shift);
            let valid = !ct::lt_i32(i, 0) & !ct::gt_i32(i, bound) & nz;
            let src = select_coef(&sigma_rho, i);
            sigma[p] ^= mul(coef, src) & valid as u8;
        }
        d = ct::sel_i32(
            nz,
            ct::min_i32(t, ct::max_i32(d, shift.wrapping_add(deg_rho))),
            d,
        );

        // Update sigma_rho when (mu − deg_sigma_mu) > (rho − deg_sigma_rho).
        let upd = nz & ct::gt_i32(mu_i.wrapping_sub(deg_mu), rho.wrapping_sub(deg_rho));
        ct::cmov(&mut sigma_rho, &sigma_mu, upd as u8);
        deg_rho = ct::sel_i32(upd, deg_mu, deg_rho);
        rho = ct::sel_i32(upd, mu_i, rho);
        drho = ct::sel_u8(upd as u8, dmu, drho);

        // Next discrepancy.
        if mu + 1 < 2 * T1 {
            dmu = syn[mu + 1];
            let top = if T1 < mu + 1 { T1 } else { mu + 1 };
            for i in 1..top + 1 {
                let m = !ct::gt_i32(i as i32, d) as u8;
                dmu ^= mul(sigma[i], syn[mu + 1 - i]) & m;
            }
        }
    }
    sigma
}

/// RS.Decode.ComputeErrorPositions: 0x01 at message positions that are roots' inverses.
pub fn error_positions(sigma: &[u8; T1 + 1]) -> [u8; K1] {
    let mut ep = [0u8; K1];
    for i in 0..K1 {
        let v = eval(sigma, T1, alpha_inv_pow(PAR + i));
        ep[i] = !ct::nonzero_u8(v) & 1;
    }
    ep
}

/// RS.Decode.CorrectErrors.
fn correct(cw: &[u8; N1], syn: &[u8; 2 * T1], sigma: &[u8; T1 + 1], ep: &[u8; K1]) -> [u8; K1] {
    let mut z = [0u8; T1 + 1];
    z[0] = 1;
    for i in 0..T1 {
        let mut zi = syn[i];
        for j in 0..i {
            zi ^= mul(sigma[j + 1], syn[i - 1 - j]);
        }
        z[i + 1] = zi ^ sigma[i + 1];
    }
    let mut sigma_odd = [0u8; T1 + 1];
    #[allow(clippy::manual_div_ceil)]
    // HACK: Aeneas cannot translate `div_ceil`. Remove when it can.
    for k in 0..(T1 + 1) / 2 {
        sigma_odd[2 * k + 1] = sigma[2 * k + 1];
    }
    let mut msg = [0u8; K1];
    for i in 0..K1 {
        let x = alpha_inv_pow(PAR + i);
        let num = eval(&z, T1, x);
        let den = eval(&sigma_odd, T1, x);
        let m = ct::bit_mask_u8(ep[i]) & ct::nonzero_u8(den);
        msg[i] = cw[PAR + i] ^ (mul(num, gf256::inv(den)) & m);
    }
    ct::wipe(&mut z);
    msg
}

/// RS.Decode: best-effort, never signals failure.
pub fn decode(rw: &[u8; N1]) -> [u8; K1] {
    let mut syn = syndromes(rw);
    let mut sigma = error_locator(&syn);
    let mut ep = error_positions(&sigma);
    let msg = correct(rw, &syn, &sigma, &ep);
    ct::wipe(&mut syn);
    ct::wipe(&mut sigma);
    ct::wipe(&mut ep);
    msg
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::read_vector;

    #[test]
    fn generator_matches_roots() {
        // Π_{i=1}^{58} (X + alpha^i)
        let mut g = [0u8; PAR + 1];
        g[0] = 1;
        for i in 1..=PAR {
            let r = ALPHA_POW[i];
            for j in (1..=i).rev() {
                g[j] = g[j - 1] ^ mul(g[j], r);
            }
            g[0] = mul(g[0], r);
        }
        assert_eq!(g, GENERATOR);
    }

    fn bytes(s: &str) -> Vec<u8> {
        s.split_whitespace()
            .map(|b| u8::from_str_radix(b, 16).unwrap())
            .collect()
    }

    /// All 800 official RS test vectors, including beyond-capacity corruption,
    /// checked at every intermediate (syndromes, sigma, positions, output).
    #[test]
    fn official_rs_vectors() {
        let text = read_vector("rs.tv");
        let mut n = 0;
        let mut cur: std::collections::HashMap<&str, Vec<u8>> = Default::default();
        for line in text.lines().chain(core::iter::once("---")) {
            if line.starts_with("---") {
                if cur.contains_key("decoded") {
                    let msg: [u8; K1] = cur["message"].as_slice().try_into().unwrap();
                    assert_eq!(encode(&msg).to_vec(), cur["codeword"]);
                    let rw: [u8; N1] = cur["corrupted"].as_slice().try_into().unwrap();
                    let syn = syndromes(&rw);
                    assert_eq!(syn.to_vec(), cur["syndromes"], "syndromes #{n}");
                    let sigma = error_locator(&syn);
                    assert_eq!(sigma.to_vec(), cur["sigma"], "sigma #{n}");
                    assert_eq!(
                        error_positions(&sigma).to_vec(),
                        cur["error_positions"],
                        "pos #{n}"
                    );
                    assert_eq!(decode(&rw).to_vec(), cur["decoded"], "decoded #{n}");
                    n += 1;
                }
                cur.clear();
            } else if let Some((k, v)) = line.split_once(" = ") {
                cur.insert(k, bytes(v));
            }
        }
        assert_eq!(n, 800);
    }
}
