//! The committee signature: ML-DSA-87 and ECDSA P-521, each over a bare 32-byte digest, for a
//! verifier on chain that cannot reproduce [`crate::signing`]'s Keccak-512 binding. Both members
//! sign and both must verify.
//!
//! ML-DSA-87 signs the digest as its FIPS 204 message in the pure, deterministic variant, with the
//! [`Domain`] as its context; the domain is where a caller names the chain the signature is for.
//! ECDSA P-521 signs the digest as `z`, left-padded to the field so its 256 bits are the integer,
//! with the nonce [`crate::signing`] uses and in the low-`s` form. The digest must already name
//! what it signs: a statement digest is domain-tagged before it gets here.
//!
//! # Encoding
//!
//! | Part | Seed | Verifying key | Signature |
//! | --- | --- | --- | --- |
//! | ML-DSA-87 | ξ, 32 bytes | FIPS 204 `pk`, 2,592 bytes | FIPS 204 `σ`, 4,627 bytes |
//! | ECDSA P-521 | 64 bytes, the scalar sampled as [`crate::signing`] samples it | SEC1 uncompressed, 133 bytes | `r ‖ s` big-endian, 132 bytes |
//!
//! Seeds, keys and signatures concatenate ML-DSA-87 then ECDSA P-521, with no framing.
//!
//! # Examples
//!
//! ```
//! use umbra_hybrid_crypto::committee::{
//!     COMMITTEE_SEED_BYTES, CommitteeSignature, CommitteeSigningKey, CommitteeVerifyingKey,
//! };
//! use umbra_hybrid_crypto::{Domain, Error};
//!
//! let key = CommitteeSigningKey::derive(&[7u8; COMMITTEE_SEED_BYTES]);
//! let solana = Domain::new("umbra/guardian-committee/v1/solana")?;
//! let digest = [9u8; 32];
//! let signature = key.sign(&solana, &digest)?;
//!
//! let verifying = CommitteeVerifyingKey::from_bytes(key.verifying_key().as_bytes())?;
//! verifying.verify(&solana, &digest, &CommitteeSignature::from_bytes(signature.as_bytes())?)?;
//!
//! let evm = Domain::new("umbra/guardian-committee/v1/evm/4646")?;
//! assert_eq!(verifying.verify(&evm, &digest, &signature), Err(Error::SignatureRefused));
//! # Ok::<(), Error>(())
//! ```

use core::fmt;

use fips204::ml_dsa_87;

use crate::domain::Domain;
use crate::error::{Error, Result};
use crate::members::{ecdsa_p521, ml_dsa};

/// Length of a committee seed.
pub const COMMITTEE_SEED_BYTES: usize = ml_dsa::SEED_BYTES + ecdsa_p521::SEED_BYTES;

/// Length of an encoded [`CommitteeVerifyingKey`].
pub const COMMITTEE_VERIFYING_KEY_BYTES: usize =
    ml_dsa::VERIFYING_KEY_BYTES + ecdsa_p521::VERIFYING_KEY_BYTES;

/// Length of an encoded [`CommitteeSignature`].
pub const COMMITTEE_SIGNATURE_BYTES: usize = ml_dsa::SIGNATURE_BYTES + ecdsa_p521::SIGNATURE_BYTES;

/// Length of the digest a committee key signs.
pub const COMMITTEE_DIGEST_BYTES: usize = 32;

/// A committee signing key. Made only from a seed and never encoded; its secrets are zeroed on
/// drop.
pub struct CommitteeSigningKey {
    ml_dsa: ml_dsa_87::PrivateKey,
    ecdsa_p521: ecdsa_p521::Key,
    verifying_key: CommitteeVerifyingKey,
}

impl CommitteeSigningKey {
    /// Derives the key `seed` fixes: ML-DSA-87's ξ, then the 64 bytes the P-521 scalar is sampled
    /// from. The seed is the whole secret: it must come from a uniform source and seed no other
    /// key.
    #[must_use]
    pub fn derive(seed: &[u8; COMMITTEE_SEED_BYTES]) -> Self {
        let (ml_dsa_seed, ecdsa_seed) = seed.split_at(ml_dsa::SEED_BYTES);
        let (ml_dsa, ml_dsa_public) = ml_dsa::derive(ml_dsa_seed);
        let (ecdsa_p521, ecdsa_public) = ecdsa_p521::derive(ecdsa_seed);
        Self {
            ml_dsa,
            ecdsa_p521,
            verifying_key: CommitteeVerifyingKey {
                bytes: [ml_dsa_public, ecdsa_public].concat(),
            },
        }
    }

    /// Returns the verifying key that checks this key's signatures.
    #[must_use]
    pub fn verifying_key(&self) -> &CommitteeVerifyingKey {
        &self.verifying_key
    }

    /// Signs `digest` for `domain`, the ML-DSA-87 context. The same key, domain and digest always
    /// give the same signature.
    ///
    /// # Errors
    ///
    /// Returns [`Error::SigningFailed`] when a member's signing routine fails, which a derived key
    /// and a [`Domain`] do not cause.
    pub fn sign(
        &self,
        domain: &Domain,
        digest: &[u8; COMMITTEE_DIGEST_BYTES],
    ) -> Result<CommitteeSignature> {
        let ml_dsa =
            ml_dsa::sign(&self.ml_dsa, digest, domain.as_bytes()).ok_or(Error::SigningFailed)?;
        let ecdsa = ecdsa_p521::sign(&self.ecdsa_p521, digest).ok_or(Error::SigningFailed)?;
        Ok(CommitteeSignature {
            bytes: [ml_dsa, ecdsa].concat(),
        })
    }
}

impl fmt::Debug for CommitteeSigningKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CommitteeSigningKey")
            .field("secret", &"redacted")
            .finish()
    }
}

/// A committee verifying key, in the encoding the module describes.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CommitteeVerifyingKey {
    bytes: Vec<u8>,
}

impl CommitteeVerifyingKey {
    /// Parses a verifying key and checks both members.
    ///
    /// # Errors
    ///
    /// [`Error::LengthMismatch`] for the wrong length, and [`Error::InvalidVerifyingKey`] when the
    /// ML-DSA-87 key does not decode or the P-521 key is not an uncompressed point on the curve
    /// other than the identity.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != COMMITTEE_VERIFYING_KEY_BYTES {
            return Err(Error::LengthMismatch);
        }
        let (ml_dsa_key, ecdsa_key) = bytes.split_at(ml_dsa::VERIFYING_KEY_BYTES);
        if !ml_dsa::key_decodes(ml_dsa_key) || !ecdsa_p521::key_decodes(ecdsa_key) {
            return Err(Error::InvalidVerifyingKey);
        }
        Ok(Self {
            bytes: bytes.to_vec(),
        })
    }

    /// Returns the key's encoding.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Checks that `signature` signs `digest` for `domain` under this key. Both members are
    /// checked, whatever the first returned.
    ///
    /// # Errors
    ///
    /// Returns [`Error::SignatureRefused`] unless both members verify.
    pub fn verify(
        &self,
        domain: &Domain,
        digest: &[u8; COMMITTEE_DIGEST_BYTES],
        signature: &CommitteeSignature,
    ) -> Result<()> {
        let (ml_dsa_key, ecdsa_key) = self.bytes.split_at(ml_dsa::VERIFYING_KEY_BYTES);
        let (ml_dsa_signature, ecdsa_signature) = signature.bytes.split_at(ml_dsa::SIGNATURE_BYTES);
        let ml_dsa_verifies =
            ml_dsa::verifies(ml_dsa_key, digest, domain.as_bytes(), ml_dsa_signature);
        let ecdsa_verifies = ecdsa_p521::verifies(ecdsa_key, digest, ecdsa_signature);
        if ml_dsa_verifies && ecdsa_verifies {
            Ok(())
        } else {
            Err(Error::SignatureRefused)
        }
    }
}

/// A committee signature, in the encoding the module describes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitteeSignature {
    bytes: Vec<u8>,
}

impl CommitteeSignature {
    /// Wraps a signature's encoding. Nothing is verified; [`CommitteeVerifyingKey::verify`] does
    /// that.
    ///
    /// # Errors
    ///
    /// Returns [`Error::LengthMismatch`] unless `bytes` is [`COMMITTEE_SIGNATURE_BYTES`] long.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != COMMITTEE_SIGNATURE_BYTES {
            return Err(Error::LengthMismatch);
        }
        Ok(Self {
            bytes: bytes.to_vec(),
        })
    }

    /// Returns the signature's encoding.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the ML-DSA-87 member's signature.
    #[must_use]
    pub fn ml_dsa_87(&self) -> &[u8] {
        &self.bytes[..ml_dsa::SIGNATURE_BYTES]
    }

    /// Returns the ECDSA P-521 member's `r ‖ s`.
    #[must_use]
    pub fn ecdsa_p521(&self) -> &[u8] {
        &self.bytes[ml_dsa::SIGNATURE_BYTES..]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn domain(name: &str) -> Domain {
        Domain::new(name).expect("a test domain is printable ASCII")
    }

    #[test]
    fn the_lengths_are_the_standards_tables() {
        assert_eq!(COMMITTEE_SEED_BYTES, 32 + 64);
        assert_eq!(COMMITTEE_VERIFYING_KEY_BYTES, 2_592 + 133);
        assert_eq!(COMMITTEE_SIGNATURE_BYTES, 4_627 + 132);
    }

    #[test]
    fn a_signature_verifies_only_for_its_digest_domain_and_key() {
        let key = CommitteeSigningKey::derive(&[0x11; COMMITTEE_SEED_BYTES]);
        let other = CommitteeSigningKey::derive(&[0x12; COMMITTEE_SEED_BYTES]);
        let solana = domain("umbra/guardian-committee/v1/solana");
        let signature = key.sign(&solana, &[0x21; 32]).expect("signs");
        assert_eq!(
            signature,
            key.sign(&solana, &[0x21; 32]).expect("signs"),
            "both members sign deterministically"
        );
        let verifying = key.verifying_key();
        assert_eq!(verifying.verify(&solana, &[0x21; 32], &signature), Ok(()));
        assert_eq!(
            verifying.verify(&solana, &[0x22; 32], &signature),
            Err(Error::SignatureRefused)
        );
        assert_eq!(
            verifying.verify(
                &domain("umbra/guardian-committee/v1/evm/1"),
                &[0x21; 32],
                &signature
            ),
            Err(Error::SignatureRefused),
            "the domain names the chain, so a Solana signature is no EVM one"
        );
        assert_eq!(
            other
                .verifying_key()
                .verify(&solana, &[0x21; 32], &signature),
            Err(Error::SignatureRefused)
        );
    }

    #[test]
    fn both_members_must_verify() {
        let key = CommitteeSigningKey::derive(&[0x31; COMMITTEE_SEED_BYTES]);
        let solana = domain("umbra/guardian-committee/v1/solana");
        let signature = key.sign(&solana, &[0x41; 32]).expect("signs");
        for (member, position) in [
            ("ML-DSA-87", 0),
            ("ECDSA P-521", COMMITTEE_SIGNATURE_BYTES - 1),
        ] {
            let mut bytes = signature.as_bytes().to_vec();
            bytes[position] ^= 1;
            assert_eq!(
                key.verifying_key().verify(
                    &solana,
                    &[0x41; 32],
                    &CommitteeSignature::from_bytes(&bytes).expect("same length")
                ),
                Err(Error::SignatureRefused),
                "a committee signature with a broken {member} member must be refused"
            );
        }
    }

    #[test]
    fn the_ml_dsa_member_is_plain_fips_204_over_the_digest() {
        use fips204::traits::{SerDes, Verifier};

        let key = CommitteeSigningKey::derive(&[0x51; COMMITTEE_SEED_BYTES]);
        let solana = domain("umbra/guardian-committee/v1/solana");
        let signature = key.sign(&solana, &[0x61; 32]).expect("signs");
        let public = ml_dsa_87::PublicKey::try_from_bytes(
            key.verifying_key().as_bytes()[..ml_dsa::VERIFYING_KEY_BYTES]
                .try_into()
                .expect("the ML-DSA-87 key's width"),
        )
        .expect("decodes");
        assert!(
            public.verify(
                &[0x61; 32],
                &signature
                    .ml_dsa_87()
                    .try_into()
                    .expect("the ML-DSA-87 signature's width"),
                solana.as_bytes()
            ),
            "a chain verifier runs standard FIPS 204 over the 32-byte digest with the domain as \
             context, so the member must be exactly that"
        );
    }

    #[test]
    fn the_p521_member_is_plain_ecdsa_over_the_digest_as_z() {
        use ecdsa::hazmat::verify_prehashed;
        use p521::elliptic_curve::sec1::FromEncodedPoint;
        use p521::{AffinePoint, EncodedPoint, FieldBytes, NistP521, ProjectivePoint};

        let key = CommitteeSigningKey::derive(&[0x71; COMMITTEE_SEED_BYTES]);
        let signature = key
            .sign(&domain("umbra/guardian-committee/v1/solana"), &[0x81; 32])
            .expect("signs");
        let point = EncodedPoint::from_bytes(
            &key.verifying_key().as_bytes()[ml_dsa::VERIFYING_KEY_BYTES..],
        )
        .expect("an encoded point");
        let point = AffinePoint::from_encoded_point(&point)
            .into_option()
            .expect("on the curve");
        let mut z = FieldBytes::default();
        z[66 - 32..].copy_from_slice(&[0x81; 32]);
        let parsed =
            ecdsa::Signature::<NistP521>::from_slice(signature.ecdsa_p521()).expect("r ‖ s");
        assert!(
            verify_prehashed::<NistP521>(&ProjectivePoint::from(point), &z, &parsed).is_ok(),
            "a chain verifier runs standard ECDSA with the 32-byte digest as the integer z"
        );
    }
}
