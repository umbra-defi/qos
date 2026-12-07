//! Step-by-step check against the official HQC-5 intermediate values, plus
//! implicit-rejection tests the KATs cannot cover.

use crate::gf2x::{self, Poly};
use crate::keccak::{sha3_256, sha3_512, Shake256};
use crate::params::*;
use crate::test_util::{hex, read_vector};
use crate::*;
use std::collections::HashMap;

/// Parse "label: hex" lines, keyed by section (K = keygen, E = encaps, D = decaps).
fn intermediates() -> HashMap<String, Vec<u8>> {
    let text = read_vector("intermediates_values");
    let mut sec = 'K';
    let mut map = HashMap::new();
    for line in text.lines() {
        if line.contains("### ENCAPS") {
            sec = 'E';
        } else if line.contains("### DECAPS") {
            sec = 'D';
        }
        if let Some((k, v)) = line.split_once(": ") {
            let v = v.trim();
            if !v.is_empty() && v.len() % 2 == 0 && v.bytes().all(|c| c.is_ascii_hexdigit()) {
                map.entry(format!("{sec}:{k}")).or_insert_with(|| hex(v));
            }
        }
    }
    map
}

fn poly_bytes(p: &Poly) -> Vec<u8> {
    let mut b = vec![0u8; N_BYTES];
    gf2x::to_bytes(p, &mut b);
    b
}

#[test]
fn official_intermediate_values() {
    let iv = intermediates();
    let g = |k: &str| iv.get(k).unwrap_or_else(|| panic!("missing {k}")).clone();
    let arr32 = |k: &str| -> [u8; 32] { g(k).try_into().unwrap() };

    // ---- KEM keygen ----
    let seed_kem = arr32("K:seed_kem");
    let (seed_pke, sigma) = expand_seed_kem(&seed_kem);
    assert_eq!(seed_pke.to_vec(), g("K:seed_pke"));
    assert_eq!(sigma.to_vec(), g("D:sigma"));

    let seeds = sha3_512(&[&seed_pke, &[0x02]]);
    assert_eq!(seeds[..32].to_vec(), g("K:seed_dk"));
    assert_eq!(seeds[32..].to_vec(), g("K:seed_ek"));

    let (y, x) = pke::sample_y_x(&arr32("K:seed_dk"), true);
    assert_eq!(poly_bytes(&y), g("K:y"));
    assert_eq!(poly_bytes(&x.unwrap()), g("K:x"));
    let h = pke::expand_h(&g("K:seed_ek"));
    assert_eq!(poly_bytes(&h), g("K:h"));

    let (ek, dk) = keygen_derand(&seed_kem);
    assert_eq!(ek.as_bytes().to_vec(), g("K:ek_pke"));
    assert_eq!(ek.as_bytes()[SEED_BYTES..].to_vec(), g("K:s"));
    assert_eq!(dk.as_bytes().to_vec(), seed_kem.to_vec());

    // ---- Encaps ----
    let m = arr32("E:m");
    let salt: [u8; 16] = g("E:salt").try_into().unwrap();
    let h_ek = sha3_256(&[ek.as_bytes(), &[0x01]]);
    assert_eq!(h_ek.to_vec(), g("E:H(ek_kem)"));
    let gk = sha3_512(&[&h_ek, &m, &salt, &[0x00]]);
    assert_eq!(gk[..32].to_vec(), g("E:K"));
    assert_eq!(gk[32..].to_vec(), g("E:theta"));

    let mut xof = Shake256::new();
    xof.absorb(&g("E:theta"));
    let r2 = sampling::sample_fixed_weight(&mut xof, OMEGA_R);
    let e = sampling::sample_fixed_weight(&mut xof, OMEGA_E);
    let r1 = sampling::sample_fixed_weight(&mut xof, OMEGA_R);
    assert_eq!(poly_bytes(&r2), g("E:r2"));
    assert_eq!(poly_bytes(&e), g("E:e"));
    assert_eq!(poly_bytes(&r1), g("E:r1"));

    let rs_cw = rs::encode(&m);
    assert_eq!(rs_cw.to_vec(), g("E:Reed-Solomon code word"));
    let mut cw = [0u8; N1N2_BYTES];
    rm::encode(&rs_cw, &mut cw);
    assert_eq!(cw.to_vec(), g("E:Concatenated code word"));

    let (k, c) = encaps_derand(&ek, &m, &salt);
    assert_eq!(k.as_bytes().to_vec(), g("E:K"));
    assert_eq!(c.as_bytes()[..N_BYTES].to_vec(), g("E:u"));
    assert_eq!(c.as_bytes()[N_BYTES..CT_PKE_BYTES].to_vec(), g("E:v"));
    assert_eq!(c.as_bytes().to_vec(), g("E:c_kem"));

    // ---- Decaps ----
    let rm_out = rm::decode(&g("D:v - Truncate(u.y)").try_into().unwrap());
    assert_eq!(
        rm_out.to_vec(),
        g("D:Reed-Muller decoding result (the input for the Reed-Solomon decoding algorithm)")
    );
    let tr = decaps_inner(&dk, &c);
    assert!(tr.accept);
    assert_eq!(tr.k_bar.to_vec(), g("D:K_bar"));
    assert_eq!(tr.k_prime.to_vec(), g("D:K_prime"));
    assert_eq!(decaps(&dk, &c).as_bytes().to_vec(), g("D:ss_decaps"));
}

fn fixture() -> (
    EncapsulationKey,
    DecapsulationKey,
    SharedSecret,
    Ciphertext,
    [u8; 32],
) {
    let (ek, dk) = keygen_derand(&[7u8; 32]);
    let (k, c) = encaps_derand(&ek, &[9u8; 32], &[5u8; 16]);
    let (_, sigma) = expand_seed_kem(dk.as_bytes());
    (ek, dk, k, c, sigma)
}

/// Flipping any part of the ciphertext must yield exactly K̄ = J(H(ek) ‖ σ ‖ c).
#[test]
fn implicit_rejection() {
    let (ek, dk, k, c, sigma) = fixture();
    assert_eq!(decaps(&dk, &c).as_bytes(), k.as_bytes());
    let h_ek = sha3_256(&[ek.as_bytes(), &[0x01]]);
    let positions = [
        0,                // u, first byte
        N_BYTES - 1,      // u, padding bits of the last byte
        N_BYTES + 17,     // v
        CT_PKE_BYTES - 1, // v, last byte
        CT_PKE_BYTES,     // salt
        CT_BYTES - 1,     // salt, last byte
    ];
    for &p in &positions {
        for bit in [0u8, 7] {
            let mut bad = *c.as_bytes();
            bad[p] ^= 1 << bit;
            let bad = Ciphertext(bad);
            let tr = decaps_inner(&dk, &bad);
            let want = sha3_256(&[&h_ek, &sigma, bad.as_bytes(), &[0x03]]);
            assert!(!tr.accept, "byte {p} bit {bit} accepted");
            assert_eq!(tr.k_prime, want);
            assert_ne!(tr.k_prime, *k.as_bytes());
        }
    }
}

/// Small v errors are corrected by the code; the re-encryption check must
/// still reject because the ciphertext differs from the honest one.
#[test]
fn corrected_but_modified_ciphertext_rejected() {
    let (_ek, dk, k, c, _) = fixture();
    let mut bad = *c.as_bytes();
    for i in 0..40 {
        bad[N_BYTES + 100 * i] ^= 0x10;
    }
    let tr = decaps_inner(&dk, &Ciphertext(bad));
    assert!(!tr.accept);
    assert_ne!(tr.k_prime, *k.as_bytes());
}

#[test]
fn encoding_checks() {
    let (ek, _, _, c, _) = fixture();
    assert!(EncapsulationKey::from_bytes(ek.as_bytes()).is_ok());
    let mut bad = *ek.as_bytes();
    bad[EK_BYTES - 1] |= 0x80;
    assert!(EncapsulationKey::from_bytes(&bad).is_err());
    assert!(EncapsulationKey::from_bytes(&bad[1..]).is_err());
    assert!(Ciphertext::from_bytes(&c.as_bytes()[1..]).is_err());
    assert!(DecapsulationKey::from_bytes(&[0u8; 31]).is_err());
}

#[test]
fn random_roundtrips() {
    let mut s = 0xDEAD_BEEFu64;
    let mut rng = |buf: &mut [u8]| {
        for b in buf {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            *b = s as u8;
        }
    };
    for _ in 0..10 {
        let (ek, dk) = keygen(&mut rng);
        let (k, c) = encaps(&ek, &mut rng);
        assert!(decaps(&dk, &c).ct_eq(&k));
    }
}
