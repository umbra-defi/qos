//! HQC-PKE (spec §3.5.1 concatenated code and §3.6).

use crate::ct;
use crate::gf2x::{self, Poly};
use crate::keccak::{Sha3_512, Shake256};
use crate::params::*;
use crate::{rm, rs};

/// Domain separator for the hash function I.
const I_DS: u8 = 0x02;

/// C.Encode(m) as a vector of N1N2 bits (higher words zero).
fn code_encode(m: &[u8; K1]) -> Poly {
    let rs_cw = rs::encode(m);
    let mut cw = [0u8; N1N2_BYTES];
    rm::encode(&rs_cw, &mut cw);
    let p = gf2x::from_bytes(&cw);
    ct::wipe(&mut cw);
    p
}

/// C.Decode(w) for w given as N1N2 bytes.
fn code_decode(w: &[u8; N1N2_BYTES]) -> [u8; K1] {
    let mut rs_word = rm::decode(w);
    let m = rs::decode(&rs_word);
    ct::wipe(&mut rs_word);
    m
}

pub(crate) fn sample_y_x(seed_dk: &[u8; SEED_BYTES], want_x: bool) -> (Poly, Option<Poly>) {
    let mut xof = Shake256::new();
    xof.absorb(seed_dk);
    let y = crate::sampling::sample_fixed_weight_uniform(&mut xof, OMEGA);
    if want_x {
        let x = crate::sampling::sample_fixed_weight_uniform(&mut xof, OMEGA);
        (y, Some(x))
    } else {
        (y, None)
    }
}

pub(crate) fn expand_h(seed_ek: &[u8]) -> Poly {
    let mut xof = Shake256::new();
    xof.absorb(seed_ek);
    crate::sampling::sample_vect(&mut xof)
}

/// HQC-PKE.Keygen(seed_pke) → (ek_pke, dk_pke = seed_dk).
pub fn keygen(seed_pke: &[u8; SEED_BYTES]) -> ([u8; EK_BYTES], [u8; SEED_BYTES]) {
    let mut hs = Sha3_512::new();
    hs.absorb(seed_pke);
    hs.absorb(&[I_DS]);
    let mut seeds = hs.finish();
    let mut seed_dk = [0u8; SEED_BYTES];
    seed_dk.copy_from_slice(&seeds[..SEED_BYTES]);
    let seed_ek = &seeds[SEED_BYTES..];

    let (mut y, x) = sample_y_x(&seed_dk, true);
    let mut x = x.unwrap();
    let h = expand_h(seed_ek);

    let mut s = gf2x::mul(&h, &y);
    gf2x::add_assign(&mut s, &x);

    let mut ek = [0u8; EK_BYTES];
    ek[..SEED_BYTES].copy_from_slice(seed_ek);
    gf2x::to_bytes(&s, &mut ek[SEED_BYTES..]);

    ct::wipe(&mut seeds);
    ct::wipe(&mut y);
    ct::wipe(&mut x);
    (ek, seed_dk)
}

/// HQC-PKE.Encrypt(ek, m, θ) → (u ‖ v).
pub fn encrypt(ek: &[u8; EK_BYTES], m: &[u8; K1], theta: &[u8; SEED_BYTES]) -> [u8; CT_PKE_BYTES] {
    let h = expand_h(&ek[..SEED_BYTES]);
    let s = gf2x::from_bytes(&ek[SEED_BYTES..]);

    let mut xof = Shake256::new();
    xof.absorb(theta);
    let mut r2 = crate::sampling::sample_fixed_weight(&mut xof, OMEGA_R);
    let mut e = crate::sampling::sample_fixed_weight(&mut xof, OMEGA_E);
    let mut r1 = crate::sampling::sample_fixed_weight(&mut xof, OMEGA_R);

    let mut u = gf2x::mul(&h, &r2);
    gf2x::add_assign(&mut u, &r1);

    let mut v = gf2x::mul(&s, &r2);
    gf2x::add_assign(&mut v, &e);
    let mut cw = code_encode(m);
    gf2x::add_assign(&mut v, &cw);

    let mut c = [0u8; CT_PKE_BYTES];
    gf2x::to_bytes(&u, &mut c[..N_BYTES]);
    gf2x::to_bytes(&v[..N1N2_WORDS], &mut c[N_BYTES..]); // Truncate(·, ℓ)

    ct::wipe(&mut r1);
    ct::wipe(&mut r2);
    ct::wipe(&mut e);
    ct::wipe(&mut v);
    ct::wipe(&mut cw);
    c
}

/// HQC-PKE.Decrypt(dk, (u ‖ v)) → m.
pub fn decrypt(seed_dk: &[u8; SEED_BYTES], c: &[u8; CT_PKE_BYTES]) -> [u8; K1] {
    let (mut y, _) = sample_y_x(seed_dk, false);
    let mut u = gf2x::from_bytes(&c[..N_BYTES]);
    // Padding bits of a malformed u never reach the multiplication; such ciphertexts
    // are rejected anyway by the re-encryption check, which compares raw bytes.
    u[N_WORDS - 1] &= (1u64 << (N % 64)) - 1;
    let mut uy = gf2x::mul(&u, &y);
    let mut w = [0u8; N1N2_BYTES];
    gf2x::to_bytes(&uy[..N1N2_WORDS], &mut w);
    for i in 0..N1N2_BYTES {
        w[i] ^= c[N_BYTES + i];
    }
    let m = code_decode(&w);
    ct::wipe(&mut y);
    ct::wipe(&mut uy);
    ct::wipe(&mut w);
    m
}
