//! Supports the pure FIPS 205 SHA2-256s component of a versioned route signature.
//! [`crate::signing::Triplet`] signs with the same parameter set through its own member code.

use crate::Domain;
use slh_dsa::{Sha2_256s, Signature, VerifyingKey};

/// Selects the pure FIPS 205 SHA2-256s signing key used for triple route signatures.
///
/// # Examples
/// ```
/// # use umbra_hybrid_crypto::sha2_256s::SigningKey;
/// # fn public_bytes(key: &SigningKey) -> Vec<u8> {
/// key.as_ref().to_vec()
/// # }
/// ```
pub type SigningKey = slh_dsa::SigningKey<Sha2_256s>;

/// Length of the FIPS 205 public seed and root together.
pub const KEY_BYTES: usize = 64;
/// Length of a FIPS 205 SHA2-256s signature.
pub const SIGNATURE_BYTES: usize = 29_792;

/// Checks a pure SLH-DSA-SHA2-256s signature with `domain` as its FIPS 205 context.
///
/// Returns false for malformed encodings or failed verification. The caller must
/// separately authenticate the public key and check every other required component.
///
/// # Examples
/// ```
/// use umbra_hybrid_crypto::{Domain, sha2_256s};
/// let domain = Domain::new("nimbus/v2/route").unwrap();
/// assert!(!sha2_256s::verifies(&domain, &[], b"message", &[]));
/// ```
#[must_use]
pub fn verifies(domain: &Domain, key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let (Ok(key), Ok(signature)) = (
        VerifyingKey::<Sha2_256s>::try_from(key),
        Signature::<Sha2_256s>::try_from(signature),
    ) else {
        return false;
    };
    key.try_verify_with_context(message, domain.as_bytes(), &signature)
        .is_ok()
}
