//! # hqc5
//!
//! A from-scratch, dependency-free Rust implementation of **HQC-5**, the NIST
//! security level 5 parameter set of the HQC key encapsulation mechanism,
//! following the HQC specification v5.1 published at pqc-hqc.org (not a final
//! FIPS standard; not compatible with pre-2025 HQC versions). Every building block is implemented in this crate:
//! Keccak/SHA-3/SHAKE256, F_2^8 arithmetic, the shortened Reed–Solomon and
//! duplicated Reed–Muller codes, the samplers, and arithmetic in F_2[X]/(X^n − 1).
//!
//! Output is bit-identical to the official Known Answer Tests. All 100 HQC-5 KATs
//! and the official intermediate values are checked in `tests/`.
//!
//! ```
//! # fn rng(buf: &mut [u8]) { for (i, b) in buf.iter_mut().enumerate() { *b = i as u8 } }
//! let (ek, dk) = hqc5::keygen(rng);
//! let (ss_sender, ct) = hqc5::encaps(&ek, rng);
//! let ss_receiver = hqc5::decaps(&dk, &ct);
//! assert_eq!(ss_sender.as_bytes(), ss_receiver.as_bytes());
//! ```
//!
//! ## Side channels
//! Secret-dependent code paths avoid branches, secret-indexed memory accesses and
//! lookup tables. Ring multiplication is dense and never exploits sparsity, and the
//! decapsulation comparison and key selection are constant time. Rejection sampling
//! of the secret key reveals only how many candidates were discarded, as in the
//! spec. These are best-effort source-level guarantees and have not been audited.

#![cfg_attr(not(feature = "std"), no_std)]
#![deny(unsafe_code)]
#![warn(missing_docs)]
// Loops mirror the spec pseudocode index-for-index on purpose.
#![allow(clippy::needless_range_loop)]

mod ct;
mod gf256;
mod gf2x;
mod keccak;
pub mod params;
mod pke;
mod rm;
mod rs;
mod sampling;

#[cfg(test)]
mod test_util;
#[cfg(test)]
mod tests;

use keccak::{Sha3_256, Sha3_512, Shake256};
use params::*;

const G_DS: u8 = 0x00;
const H_DS: u8 = 0x01;
const J_DS: u8 = 0x03;
/// The KEM XOF absorbs `seed_kem ‖ k/8` (k = 256 bits).
const KEM_XOF_DS: u8 = 0x20;
const _: () = assert!(KEM_XOF_DS as usize == K_BITS / 8);

/// Error returned when parsing keys or ciphertexts of the wrong length or encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidLength;

impl core::fmt::Display for InvalidLength {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("invalid HQC-5 encoding")
    }
}

#[cfg(feature = "std")]
impl std::error::Error for InvalidLength {}

/// HQC-5 encapsulation (public) key: `seed_ek ‖ s` ([`EK_BYTES`] bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct EncapsulationKey([u8; EK_BYTES]);

/// HQC-5 decapsulation (secret) key: the 32-byte `seed_kem`. Wiped on drop.
#[derive(Clone)]
pub struct DecapsulationKey([u8; DK_BYTES]);

/// HQC-5 ciphertext: `u ‖ v ‖ salt` ([`CT_BYTES`] bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct Ciphertext([u8; CT_BYTES]);

/// 32-byte shared secret. Wiped on drop.
#[derive(Clone)]
pub struct SharedSecret([u8; SS_BYTES]);

macro_rules! bytes_impl {
    ($t:ty, $n:expr) => {
        impl $t {
            /// Borrow the canonical byte encoding.
            pub fn as_bytes(&self) -> &[u8; $n] {
                &self.0
            }
        }
        impl AsRef<[u8]> for $t {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }
    };
}
bytes_impl!(EncapsulationKey, EK_BYTES);
bytes_impl!(DecapsulationKey, DK_BYTES);
bytes_impl!(Ciphertext, CT_BYTES);
bytes_impl!(SharedSecret, SS_BYTES);

impl EncapsulationKey {
    /// Parse an encapsulation key. Rejects wrong lengths and non-zero padding bits in `s`.
    pub fn from_bytes(b: &[u8]) -> Result<Self, InvalidLength> {
        let arr: [u8; EK_BYTES] = b.try_into().map_err(|_| InvalidLength)?;
        if arr[EK_BYTES - 1] & !MASK_N != 0 {
            return Err(InvalidLength);
        }
        Ok(Self(arr))
    }
}

impl DecapsulationKey {
    /// Parse a decapsulation key (any 32 bytes is valid).
    pub fn from_bytes(b: &[u8]) -> Result<Self, InvalidLength> {
        Ok(Self(b.try_into().map_err(|_| InvalidLength)?))
    }
}

impl Ciphertext {
    /// Parse a ciphertext. Only the length is checked; malformed contents yield the
    /// implicit-rejection key on decapsulation, as the spec requires.
    pub fn from_bytes(b: &[u8]) -> Result<Self, InvalidLength> {
        Ok(Self(b.try_into().map_err(|_| InvalidLength)?))
    }
}

impl SharedSecret {
    /// Constant-time equality.
    pub fn ct_eq(&self, other: &SharedSecret) -> bool {
        ct::eq_bytes(&self.0, &other.0) == 0xFF
    }
}

impl Drop for DecapsulationKey {
    fn drop(&mut self) {
        ct::wipe(&mut self.0);
    }
}
impl Drop for SharedSecret {
    fn drop(&mut self) {
        ct::wipe(&mut self.0);
    }
}

impl core::fmt::Debug for DecapsulationKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DecapsulationKey(..)")
    }
}
impl core::fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SharedSecret(..)")
    }
}
impl core::fmt::Debug for EncapsulationKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "EncapsulationKey({:02x?}..)", &self.0[..8])
    }
}
impl core::fmt::Debug for Ciphertext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Ciphertext({:02x?}..)", &self.0[..8])
    }
}

/// seed_kem → (seed_pke, σ), from the KEM XOF over `seed_kem ‖ k/8`.
pub(crate) fn expand_seed_kem(seed_kem: &[u8; SEED_BYTES]) -> ([u8; SEED_BYTES], [u8; MSG_BYTES]) {
    let mut xof = Shake256::new();
    xof.absorb(seed_kem);
    xof.absorb(&[KEM_XOF_DS]);
    let mut seed_pke = [0u8; SEED_BYTES];
    let mut sigma = [0u8; MSG_BYTES];
    xof.squeeze(&mut seed_pke);
    xof.squeeze(&mut sigma);
    (seed_pke, sigma)
}

/// G(H(ek) ‖ m ‖ salt) → (K, θ).
fn derive_k_theta(h_ek: &[u8; 32], m: &[u8; MSG_BYTES], salt: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut hs = Sha3_512::new();
    hs.absorb(h_ek);
    hs.absorb(m);
    hs.absorb(salt);
    hs.absorb(&[G_DS]);
    let mut g = hs.finish();
    let mut k = [0u8; 32];
    let mut theta = [0u8; 32];
    k.copy_from_slice(&g[..32]);
    theta.copy_from_slice(&g[32..]);
    ct::wipe(&mut g);
    (k, theta)
}

fn hash_ek(ek: &[u8; EK_BYTES]) -> [u8; 32] {
    let mut hs = Sha3_256::new();
    hs.absorb(ek);
    hs.absorb(&[H_DS]);
    hs.finish()
}

/// Deterministic HQC-KEM.Keygen from a 32-byte `seed_kem` (the only randomness used).
pub fn keygen_derand(seed_kem: &[u8; SEED_BYTES]) -> (EncapsulationKey, DecapsulationKey) {
    let (mut seed_pke, mut sigma) = expand_seed_kem(seed_kem);
    let (ek, mut dk_pke) = pke::keygen(&seed_pke);
    ct::wipe(&mut seed_pke);
    ct::wipe(&mut sigma);
    ct::wipe(&mut dk_pke);
    (EncapsulationKey(ek), DecapsulationKey(*seed_kem))
}

/// Deterministic HQC-KEM.Encaps from explicit message `m` and `salt`.
///
/// `m` must be fresh uniform randomness for every call. This entry point exists
/// for testing and for callers that manage their own entropy.
pub fn encaps_derand(
    ek: &EncapsulationKey,
    m: &[u8; MSG_BYTES],
    salt: &[u8; SALT_BYTES],
) -> (SharedSecret, Ciphertext) {
    let h_ek = hash_ek(&ek.0);
    let (k, mut theta) = derive_k_theta(&h_ek, m, salt);
    let c_pke = pke::encrypt(&ek.0, m, &theta);
    ct::wipe(&mut theta);
    let mut c = [0u8; CT_BYTES];
    c[..CT_PKE_BYTES].copy_from_slice(&c_pke);
    c[CT_PKE_BYTES..].copy_from_slice(salt);
    (SharedSecret(k), Ciphertext(c))
}

/// HQC-KEM.Keygen with caller-supplied randomness. `rng` must fill the buffer
/// with cryptographically secure random bytes.
pub fn keygen(mut rng: impl FnMut(&mut [u8])) -> (EncapsulationKey, DecapsulationKey) {
    let mut seed = [0u8; SEED_BYTES];
    rng(&mut seed);
    let r = keygen_derand(&seed);
    ct::wipe(&mut seed);
    r
}

/// HQC-KEM.Encaps with caller-supplied randomness: draws `m` (32 bytes), then `salt` (16 bytes).
pub fn encaps(ek: &EncapsulationKey, mut rng: impl FnMut(&mut [u8])) -> (SharedSecret, Ciphertext) {
    let mut m = [0u8; MSG_BYTES];
    let mut salt = [0u8; SALT_BYTES];
    rng(&mut m);
    rng(&mut salt);
    let r = encaps_derand(ek, &m, &salt);
    ct::wipe(&mut m);
    r
}

/// Internals of decapsulation, exposed to unit tests.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) struct DecapsTrace {
    pub k_prime: [u8; 32],
    pub k_bar: [u8; 32],
    pub accept: bool,
}

pub(crate) fn decaps_inner(dk: &DecapsulationKey, ct_in: &Ciphertext) -> DecapsTrace {
    let (mut seed_pke, mut sigma) = expand_seed_kem(&dk.0);
    let (ek, mut dk_pke) = pke::keygen(&seed_pke);
    ct::wipe(&mut seed_pke);

    let c = &ct_in.0;
    let c_pke: &[u8; CT_PKE_BYTES] = c[..CT_PKE_BYTES].try_into().unwrap();
    let salt = &c[CT_PKE_BYTES..];

    let mut m_prime = pke::decrypt(&dk_pke, c_pke);
    let h_ek = hash_ek(&ek);
    let (mut k_prime, mut theta) = derive_k_theta(&h_ek, &m_prime, salt);
    let c2 = pke::encrypt(&ek, &m_prime, &theta);
    let mut hs = Sha3_256::new();
    hs.absorb(&h_ek);
    hs.absorb(&sigma);
    hs.absorb(c);
    hs.absorb(&[J_DS]);
    let k_bar = hs.finish();

    // c'_KEM = (c'_PKE, salt) shares the salt, so only c_PKE needs comparing.
    let ok = ct::eq_bytes(&c2, c_pke);
    let accept = ok == 0xFF;
    ct::cmov(&mut k_prime, &k_bar, !ok);

    ct::wipe(&mut sigma);
    ct::wipe(&mut dk_pke);
    ct::wipe(&mut m_prime);
    ct::wipe(&mut theta);
    DecapsTrace {
        k_prime,
        k_bar,
        accept,
    }
}

/// HQC-KEM.Decaps. Never fails: an invalid ciphertext yields the pseudorandom
/// implicit-rejection key K̄ = J(H(ek) ‖ σ ‖ c).
pub fn decaps(dk: &DecapsulationKey, ct_in: &Ciphertext) -> SharedSecret {
    let t = decaps_inner(dk, ct_in);
    SharedSecret(t.k_prime)
}

/// OS randomness via `/dev/urandom` (unix, `std` feature).
#[cfg(all(feature = "std", unix))]
fn os_fill(buf: &mut [u8]) {
    use std::io::Read;
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(buf))
        .expect("reading /dev/urandom failed");
}

/// [`keygen`] using `/dev/urandom`.
#[cfg(all(feature = "std", unix))]
pub fn keygen_os() -> (EncapsulationKey, DecapsulationKey) {
    keygen(os_fill)
}

/// [`encaps`] using `/dev/urandom`.
#[cfg(all(feature = "std", unix))]
pub fn encaps_os(ek: &EncapsulationKey) -> (SharedSecret, Ciphertext) {
    encaps(ek, os_fill)
}
