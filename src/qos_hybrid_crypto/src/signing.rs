//! The two signing schemes: [`Pair`] (ML-DSA-87 + ECDSA P-521) and [`Triplet`] (ML-DSA-87 +
//! SLH-DSA-SHA2-256s + ECDSA P-521). Every member signs and every member must verify.
//!
//! A [`SigningKey`] comes only from a seed, through [`SigningKey::derive`]; its signing halves are
//! never encoded. [`SigningKey::sign`] signs a message under a [`Domain`], and
//! [`VerifyingKey::verify`] accepts the [`Signature`] only under that domain, that scheme and that
//! key.
//!
//! # Construction
//!
//! Each member signs the 64-byte [`bound_message`]: [`keccak512_fields`] over
//! [`SIGNATURE_CUSTOMIZATION`], the scheme name, the domain, the whole verifying key and the
//! message. ML-DSA-87 and SLH-DSA-SHA2-256s sign it with the domain as their FIPS 204 and FIPS 205
//! context, both in their deterministic variants. ECDSA P-521 signs it as the digest `z` with a
//! nonce sampled from KMAC256 keyed by the private scalar over `z`, and emits the low-`s` form;
//! verification refuses a high-`s` signature, a compressed or off-curve key and the identity.
//!
//! The scheme name is inside the bound message, so neither scheme's members verify as the other
//! scheme, and stripping SLH-DSA from a triplet signature does not leave a pair signature. The whole
//! verifying key is inside it too, so no member's signature verifies beside another key's members.
//!
//! # Encoding
//!
//! Seeds, verifying keys and signatures concatenate their members in [`Scheme::MEMBERS`] order
//! with no framing: ML-DSA-87, then SLH-DSA-SHA2-256s for the triplet, then ECDSA P-521.
//!
//! | Member             | Seed                               | Verifying key                        | Signature                 |
//! | ------------------ | ---------------------------------- | ------------------------------------ | ------------------------- |
//! | ML-DSA-87          | ξ, 32 bytes                        | FIPS 204 `pk`                        | FIPS 204 `σ`              |
//! | SLH-DSA-SHA2-256s  | `SK.seed ‖ SK.prf ‖ PK.seed`, 96   | `PK.seed ‖ PK.root`, 64              | FIPS 205 `SIG`            |
//! | ECDSA P-521        | 64 bytes, the scalar sampled from it | SEC1 uncompressed `0x04 ‖ x ‖ y`, 133 | `r ‖ s`, big-endian, 132 |
//!
//! The P-521 scalar is the first of `KMAC256(seed, counter, 528, S)`, counter a byte from zero and
//! `S` `umbra/hybrid-crypto/v2/ecdsa-p521/key`, that lies in `[1, n)` once its top seven bits are
//! cleared.
//!
//! # Examples
//!
//! ```
//! use umbra_hybrid_crypto::signing::{Pair, Scheme, Signature, SigningKey, VerifyingKey};
//! use umbra_hybrid_crypto::{Domain, Error};
//!
//! let domain = Domain::new("umbra/example/v1/claim")?;
//! let key = SigningKey::<Pair>::derive(&[7u8; Pair::SEED_BYTES])?;
//! let signature = key.sign(&domain, b"claim")?;
//!
//! let verifying_key = VerifyingKey::<Pair>::from_bytes(key.verifying_key().as_bytes())?;
//! let signature = Signature::<Pair>::from_bytes(signature.as_bytes())?;
//! verifying_key.verify(&domain, b"claim", &signature)?;
//!
//! let other = Domain::new("umbra/example/v1/receipt")?;
//! assert_eq!(
//!     verifying_key.verify(&other, b"claim", &signature),
//!     Err(Error::SignatureRefused)
//! );
//! # Ok::<(), Error>(())
//! ```

use core::fmt;
use core::marker::PhantomData;

use fips204::ml_dsa_87;
use slh_dsa::{Sha2_256s, SigningKey as SlhSigningKey};

use crate::domain::Domain;
use crate::error::{Error, Result};
use crate::hash::{KECCAK512_BYTES, keccak512_fields};
use crate::members::{ecdsa_p521, ml_dsa, slh_dsa_sha2_256s};

/// The first field of every [`bound_message`].
pub const SIGNATURE_CUSTOMIZATION: &str = "umbra/hybrid-crypto/v2/signature";

/// Length of the [`bound_message`] every member signs.
pub const BOUND_MESSAGE_BYTES: usize = KECCAK512_BYTES;

/// One algorithm a scheme signs with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Member {
    /// ML-DSA-87 (FIPS 204), pure, deterministic.
    MlDsa87,
    /// SLH-DSA-SHA2-256s (FIPS 205), pure, deterministic.
    SlhDsaSha2_256s,
    /// ECDSA over P-521 (FIPS 186-5), deterministic, low-`s`.
    EcdsaP521,
}

impl Member {
    const fn seed_bytes(self) -> usize {
        match self {
            Self::MlDsa87 => ml_dsa::SEED_BYTES,
            Self::SlhDsaSha2_256s => slh_dsa_sha2_256s::SEED_BYTES,
            Self::EcdsaP521 => ecdsa_p521::SEED_BYTES,
        }
    }

    const fn verifying_key_bytes(self) -> usize {
        match self {
            Self::MlDsa87 => ml_dsa::VERIFYING_KEY_BYTES,
            Self::SlhDsaSha2_256s => slh_dsa_sha2_256s::VERIFYING_KEY_BYTES,
            Self::EcdsaP521 => ecdsa_p521::VERIFYING_KEY_BYTES,
        }
    }

    const fn signature_bytes(self) -> usize {
        match self {
            Self::MlDsa87 => ml_dsa::SIGNATURE_BYTES,
            Self::SlhDsaSha2_256s => slh_dsa_sha2_256s::SIGNATURE_BYTES,
            Self::EcdsaP521 => ecdsa_p521::SIGNATURE_BYTES,
        }
    }

    fn key_decodes(self, verifying_key: &[u8]) -> bool {
        match self {
            Self::MlDsa87 => ml_dsa::key_decodes(verifying_key),
            Self::SlhDsaSha2_256s => slh_dsa_sha2_256s::key_decodes(verifying_key),
            Self::EcdsaP521 => ecdsa_p521::key_decodes(verifying_key),
        }
    }

    fn verifies(
        self,
        verifying_key: &[u8],
        bound: &[u8],
        domain: &Domain,
        signature: &[u8],
    ) -> bool {
        match self {
            Self::MlDsa87 => ml_dsa::verifies(verifying_key, bound, domain.as_bytes(), signature),
            Self::SlhDsaSha2_256s => {
                slh_dsa_sha2_256s::verifies(verifying_key, bound, domain.as_bytes(), signature)
            }
            Self::EcdsaP521 => ecdsa_p521::verifies(verifying_key, bound, signature),
        }
    }
}

#[derive(Clone, Copy)]
enum Part {
    Seed,
    VerifyingKey,
    Signature,
}

const fn total(members: &[Member], part: Part) -> usize {
    let mut sum = 0;
    let mut index = 0;
    while index < members.len() {
        sum += match part {
            Part::Seed => members[index].seed_bytes(),
            Part::VerifyingKey => members[index].verifying_key_bytes(),
            Part::Signature => members[index].signature_bytes(),
        };
        index += 1;
    }
    sum
}

mod sealed {
    pub trait Sealed {}
}

/// A signing scheme: [`Pair`] or [`Triplet`], and no other.
pub trait Scheme:
    sealed::Sealed + Copy + Clone + fmt::Debug + PartialEq + Eq + Send + Sync + 'static
{
    /// The scheme's name, the first element of its [`bound_message`].
    const NAME: &'static str;
    /// The members, in the order seeds, keys and signatures concatenate them.
    const MEMBERS: &'static [Member];
    /// Length of the seed [`SigningKey::derive`] takes.
    const SEED_BYTES: usize;
    /// Length of an encoded [`VerifyingKey`].
    const VERIFYING_KEY_BYTES: usize;
    /// Length of an encoded [`Signature`].
    const SIGNATURE_BYTES: usize;
}

/// ML-DSA-87 + ECDSA P-521: the scheme for the routes any user calls, kept free of SLH-DSA's slow
/// signing and 29,792-byte signatures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pair;

/// ML-DSA-87 + SLH-DSA-SHA2-256s + ECDSA P-521: the scheme for everything an administrator,
/// committee or holder signs, which stays sound while any one of a lattice, a hash-based or a
/// classical assumption holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Triplet;

impl sealed::Sealed for Pair {}
impl sealed::Sealed for Triplet {}

impl Scheme for Pair {
    const NAME: &'static str = "ML-DSA-87+ECDSA-P521";
    const MEMBERS: &'static [Member] = &[Member::MlDsa87, Member::EcdsaP521];
    const SEED_BYTES: usize = total(Self::MEMBERS, Part::Seed);
    const VERIFYING_KEY_BYTES: usize = total(Self::MEMBERS, Part::VerifyingKey);
    const SIGNATURE_BYTES: usize = total(Self::MEMBERS, Part::Signature);
}

impl Scheme for Triplet {
    const NAME: &'static str = "ML-DSA-87+SLH-DSA-SHA2-256s+ECDSA-P521";
    const MEMBERS: &'static [Member] =
        &[Member::MlDsa87, Member::SlhDsaSha2_256s, Member::EcdsaP521];
    const SEED_BYTES: usize = total(Self::MEMBERS, Part::Seed);
    const VERIFYING_KEY_BYTES: usize = total(Self::MEMBERS, Part::VerifyingKey);
    const SIGNATURE_BYTES: usize = total(Self::MEMBERS, Part::Signature);
}

/// Returns what every member of a scheme `S` signature by `verifying_key` signs for `message`
/// under `domain`: [`keccak512_fields`] over [`SIGNATURE_CUSTOMIZATION`], `S::NAME`, the domain,
/// the verifying key's encoding and the message.
///
/// Public so an independent implementation can check this step on its own.
#[must_use]
pub fn bound_message<S: Scheme>(
    domain: &Domain,
    verifying_key: &VerifyingKey<S>,
    message: &[u8],
) -> [u8; BOUND_MESSAGE_BYTES] {
    keccak512_fields(&[
        SIGNATURE_CUSTOMIZATION.as_bytes(),
        S::NAME.as_bytes(),
        domain.as_bytes(),
        verifying_key.as_bytes(),
        message,
    ])
}

/// A scheme `S` signing key.
///
/// It is made only from a seed and never encoded; its members' secrets are zeroed on drop, and
/// its `Debug` output shows only its verifying key's length.
pub struct SigningKey<S: Scheme> {
    ml_dsa: ml_dsa_87::PrivateKey,
    slh_dsa: Option<SlhSigningKey<Sha2_256s>>,
    ecdsa_p521: ecdsa_p521::Key,
    verifying_key: VerifyingKey<S>,
}

impl<S: Scheme> SigningKey<S> {
    /// Derives the signing key `seed` fixes, laid out as in the module's encoding table.
    ///
    /// The seed is the whole secret: it must come from a uniform source and never seed another
    /// key, of either scheme.
    ///
    /// # Errors
    ///
    /// Returns [`Error::LengthMismatch`] when `seed` is not [`Scheme::SEED_BYTES`] long.
    pub fn derive(seed: &[u8]) -> Result<Self> {
        if seed.len() != S::SEED_BYTES {
            return Err(Error::LengthMismatch);
        }
        let mut offset = 0;
        let mut ml_dsa = None;
        let mut slh_dsa = None;
        let mut ecdsa_p521 = None;
        let mut verifying_key = Vec::with_capacity(S::VERIFYING_KEY_BYTES);
        for member in S::MEMBERS {
            let member_seed = &seed[offset..offset + member.seed_bytes()];
            offset += member.seed_bytes();
            let public = match member {
                Member::MlDsa87 => {
                    let (key, public) = ml_dsa::derive(member_seed);
                    ml_dsa = Some(key);
                    public
                }
                Member::SlhDsaSha2_256s => {
                    let (key, public) = slh_dsa_sha2_256s::derive(member_seed);
                    slh_dsa = Some(key);
                    public
                }
                Member::EcdsaP521 => {
                    let (key, public) = ecdsa_p521::derive(member_seed);
                    ecdsa_p521 = Some(key);
                    public
                }
            };
            verifying_key.extend_from_slice(&public);
        }
        Ok(Self {
            ml_dsa: ml_dsa.expect("every scheme has an ML-DSA-87 member"),
            slh_dsa,
            ecdsa_p521: ecdsa_p521.expect("every scheme has an ECDSA P-521 member"),
            verifying_key: VerifyingKey {
                bytes: verifying_key,
                scheme: PhantomData,
            },
        })
    }

    /// Returns the verifying key that checks this key's signatures.
    #[must_use]
    pub fn verifying_key(&self) -> &VerifyingKey<S> {
        &self.verifying_key
    }

    /// Signs `message` under `domain`. The same key, domain and message always give the same
    /// signature.
    ///
    /// # Errors
    ///
    /// Returns [`Error::SigningFailed`] when a member's signing routine fails, which a key from
    /// [`SigningKey::derive`] and a [`Domain`] do not cause.
    pub fn sign(&self, domain: &Domain, message: &[u8]) -> Result<Signature<S>> {
        let bound = bound_message::<S>(domain, &self.verifying_key, message);
        let mut signature = Vec::with_capacity(S::SIGNATURE_BYTES);
        for member in S::MEMBERS {
            let part = match member {
                Member::MlDsa87 => ml_dsa::sign(&self.ml_dsa, &bound, domain.as_bytes()),
                Member::SlhDsaSha2_256s => self
                    .slh_dsa
                    .as_ref()
                    .and_then(|key| slh_dsa_sha2_256s::sign(key, &bound, domain.as_bytes())),
                Member::EcdsaP521 => ecdsa_p521::sign(&self.ecdsa_p521, &bound),
            }
            .ok_or(Error::SigningFailed)?;
            signature.extend_from_slice(&part);
        }
        Ok(Signature {
            bytes: signature,
            scheme: PhantomData,
        })
    }
}

impl<S: Scheme> fmt::Debug for SigningKey<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SigningKey")
            .field("scheme", &S::NAME)
            .field("secret", &"redacted")
            .finish()
    }
}

/// A scheme `S` verifying key, in the encoding the module describes.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct VerifyingKey<S: Scheme> {
    bytes: Vec<u8>,
    scheme: PhantomData<S>,
}

impl<S: Scheme> VerifyingKey<S> {
    /// Parses a verifying key and checks every member's key.
    ///
    /// # Errors
    ///
    /// - [`Error::LengthMismatch`] when `bytes` is not [`Scheme::VERIFYING_KEY_BYTES`] long.
    /// - [`Error::InvalidVerifyingKey`] when a member's key fails its check, as described on
    ///   that variant.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != S::VERIFYING_KEY_BYTES {
            return Err(Error::LengthMismatch);
        }
        let mut offset = 0;
        for member in S::MEMBERS {
            let length = member.verifying_key_bytes();
            if !member.key_decodes(&bytes[offset..offset + length]) {
                return Err(Error::InvalidVerifyingKey);
            }
            offset += length;
        }
        Ok(Self {
            bytes: bytes.to_vec(),
            scheme: PhantomData,
        })
    }

    /// Returns the key's encoding, which [`VerifyingKey::from_bytes`] reads.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns `member`'s public key within this key, or `None` when the scheme has no such
    /// member, so two keys can be checked for a shared member.
    #[must_use]
    pub fn member(&self, member: Member) -> Option<&[u8]> {
        let mut offset = 0;
        for candidate in S::MEMBERS {
            let length = candidate.verifying_key_bytes();
            if *candidate == member {
                return Some(&self.bytes[offset..offset + length]);
            }
            offset += length;
        }
        None
    }

    /// Checks that `signature` signs `message` under `domain` with this key. Every member is
    /// checked, whatever an earlier one returned.
    ///
    /// # Errors
    ///
    /// Returns [`Error::SignatureRefused`] unless every member's signature verifies.
    pub fn verify(&self, domain: &Domain, message: &[u8], signature: &Signature<S>) -> Result<()> {
        let bound = bound_message::<S>(domain, self, message);
        let mut key_offset = 0;
        let mut signature_offset = 0;
        let mut every_member_verifies = true;
        for member in S::MEMBERS {
            let key = &self.bytes[key_offset..key_offset + member.verifying_key_bytes()];
            let part =
                &signature.bytes[signature_offset..signature_offset + member.signature_bytes()];
            every_member_verifies &= member.verifies(key, &bound, domain, part);
            key_offset += member.verifying_key_bytes();
            signature_offset += member.signature_bytes();
        }
        if every_member_verifies {
            Ok(())
        } else {
            Err(Error::SignatureRefused)
        }
    }
}

impl<S: Scheme> fmt::Debug for VerifyingKey<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerifyingKey")
            .field("scheme", &S::NAME)
            .field("bytes", &self.bytes.len())
            .finish()
    }
}

/// A scheme `S` signature, in the encoding the module describes.
#[derive(Clone, PartialEq, Eq)]
pub struct Signature<S: Scheme> {
    bytes: Vec<u8>,
    scheme: PhantomData<S>,
}

impl<S: Scheme> Signature<S> {
    /// Wraps a signature's encoding. Nothing is verified; [`VerifyingKey::verify`] does that.
    ///
    /// # Errors
    ///
    /// Returns [`Error::LengthMismatch`] when `bytes` is not [`Scheme::SIGNATURE_BYTES`] long.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != S::SIGNATURE_BYTES {
            return Err(Error::LengthMismatch);
        }
        Ok(Self {
            bytes: bytes.to_vec(),
            scheme: PhantomData,
        })
    }

    /// Returns the signature's encoding, which [`Signature::from_bytes`] reads.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl<S: Scheme> fmt::Debug for Signature<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Signature")
            .field("scheme", &S::NAME)
            .field("bytes", &self.bytes.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn domain(name: &str) -> Domain {
        Domain::new(name).expect("a test domain is printable ASCII")
    }

    fn pair_key() -> SigningKey<Pair> {
        SigningKey::derive(&[0x11; Pair::SEED_BYTES]).expect("a full seed derives")
    }

    fn triplet_key() -> SigningKey<Triplet> {
        SigningKey::derive(&[0x22; Triplet::SEED_BYTES]).expect("a full seed derives")
    }

    fn flipped<S: Scheme>(signature: &Signature<S>, position: usize) -> Signature<S> {
        let mut bytes = signature.as_bytes().to_vec();
        bytes[position] ^= 1;
        Signature::from_bytes(&bytes).expect("same length")
    }

    #[test]
    fn the_lengths_are_the_standards_tables() {
        assert_eq!(Pair::SEED_BYTES, 32 + 64);
        assert_eq!(
            Pair::VERIFYING_KEY_BYTES,
            2_592 + 133,
            "FIPS 204 table 2, and an uncompressed SEC1 P-521 point"
        );
        assert_eq!(
            Pair::SIGNATURE_BYTES,
            4_627 + 132,
            "FIPS 204 table 2, and r and s of 66 bytes each"
        );
        assert_eq!(Triplet::SEED_BYTES, 32 + 96 + 64);
        assert_eq!(
            Triplet::VERIFYING_KEY_BYTES,
            2_592 + 64 + 133,
            "FIPS 205 table 2 adds 64"
        );
        assert_eq!(
            Triplet::SIGNATURE_BYTES,
            4_627 + 29_792 + 132,
            "FIPS 205 table 2 adds 29,792"
        );
        assert_eq!(
            pair_key().verifying_key().as_bytes().len(),
            Pair::VERIFYING_KEY_BYTES
        );
        assert_eq!(
            triplet_key().verifying_key().as_bytes().len(),
            Triplet::VERIFYING_KEY_BYTES
        );
    }

    #[test]
    fn a_seed_of_the_wrong_length_is_refused() {
        assert!(matches!(
            SigningKey::<Pair>::derive(&[0; Pair::SEED_BYTES - 1]),
            Err(Error::LengthMismatch)
        ));
        assert!(
            matches!(
                SigningKey::<Triplet>::derive(&[0; Pair::SEED_BYTES]),
                Err(Error::LengthMismatch)
            ),
            "a pair seed is not a triplet seed"
        );
    }

    #[test]
    fn each_member_takes_only_its_own_seed_bytes() {
        let base = [0x33; Triplet::SEED_BYTES];
        let base_key = SigningKey::<Triplet>::derive(&base).expect("derives");
        let mut ecdsa_changed = base;
        ecdsa_changed[Triplet::SEED_BYTES - 1] ^= 1;
        let other = SigningKey::<Triplet>::derive(&ecdsa_changed).expect("derives");
        let split = ml_dsa::VERIFYING_KEY_BYTES + slh_dsa_sha2_256s::VERIFYING_KEY_BYTES;
        assert_eq!(
            base_key.verifying_key().as_bytes()[..split],
            other.verifying_key().as_bytes()[..split],
            "the ECDSA P-521 seed bytes reach neither post-quantum member"
        );
        assert_ne!(
            base_key.verifying_key().as_bytes()[split..],
            other.verifying_key().as_bytes()[split..],
            "the last 64 seed bytes fix the ECDSA P-521 key"
        );
    }

    #[test]
    fn a_genuine_signature_verifies_and_is_deterministic() {
        let key = pair_key();
        let first = key
            .sign(&domain("umbra/test/v1/a"), b"message")
            .expect("signs");
        let second = key
            .sign(&domain("umbra/test/v1/a"), b"message")
            .expect("signs");
        assert_eq!(
            first, second,
            "both post-quantum members sign deterministically"
        );
        assert_eq!(
            key.verifying_key()
                .verify(&domain("umbra/test/v1/a"), b"message", &first),
            Ok(())
        );

        let key = triplet_key();
        let signature = key
            .sign(&domain("umbra/test/v1/a"), b"message")
            .expect("signs");
        assert_eq!(
            key.verifying_key()
                .verify(&domain("umbra/test/v1/a"), b"message", &signature),
            Ok(())
        );
    }

    #[test]
    fn the_domain_and_message_are_bound() {
        let key = pair_key();
        let signature = key
            .sign(&domain("umbra/test/v1/a"), b"message")
            .expect("signs");
        assert_eq!(
            key.verifying_key()
                .verify(&domain("umbra/test/v1/b"), b"message", &signature),
            Err(Error::SignatureRefused),
            "a signature under one domain must not verify under another"
        );
        assert_eq!(
            key.verifying_key()
                .verify(&domain("umbra/test/v1/a"), b"other", &signature),
            Err(Error::SignatureRefused)
        );
    }

    #[test]
    fn every_pair_member_must_verify() {
        let key = pair_key();
        let signature = key
            .sign(&domain("umbra/test/v1/a"), b"message")
            .expect("signs");
        for (member, position) in [("ML-DSA-87", 0), ("ECDSA P-521", Pair::SIGNATURE_BYTES - 1)] {
            assert_eq!(
                key.verifying_key().verify(
                    &domain("umbra/test/v1/a"),
                    b"message",
                    &flipped(&signature, position)
                ),
                Err(Error::SignatureRefused),
                "a pair signature with a broken {member} member must be refused"
            );
        }
    }

    #[test]
    fn every_triplet_member_must_verify() {
        let key = triplet_key();
        let signature = key
            .sign(&domain("umbra/test/v1/a"), b"message")
            .expect("signs");
        let positions = [
            ("ML-DSA-87", 0),
            ("SLH-DSA-SHA2-256s", ml_dsa::SIGNATURE_BYTES + 100),
            ("ECDSA P-521", Triplet::SIGNATURE_BYTES - 1),
        ];
        for (member, position) in positions {
            assert_eq!(
                key.verifying_key().verify(
                    &domain("umbra/test/v1/a"),
                    b"message",
                    &flipped(&signature, position)
                ),
                Err(Error::SignatureRefused),
                "a triplet signature with a broken {member} member must be refused"
            );
        }
    }

    #[test]
    fn a_triplet_signature_stripped_of_slh_dsa_is_not_a_pair_signature() {
        let seed = [0x44; Triplet::SEED_BYTES];
        let triplet = SigningKey::<Triplet>::derive(&seed).expect("derives");
        let signature = triplet
            .sign(&domain("umbra/test/v1/a"), b"message")
            .expect("signs");

        let mut pair_seed = seed[..ml_dsa::SEED_BYTES].to_vec();
        pair_seed.extend_from_slice(&seed[Triplet::SEED_BYTES - ecdsa_p521::SEED_BYTES..]);
        let pair = SigningKey::<Pair>::derive(&pair_seed).expect("derives");

        let mut stripped = signature.as_bytes()[..ml_dsa::SIGNATURE_BYTES].to_vec();
        stripped.extend_from_slice(
            &signature.as_bytes()[Triplet::SIGNATURE_BYTES - ecdsa_p521::SIGNATURE_BYTES..],
        );
        assert_eq!(
            pair.verifying_key().verify(
                &domain("umbra/test/v1/a"),
                b"message",
                &Signature::from_bytes(&stripped).expect("pair length")
            ),
            Err(Error::SignatureRefused),
            "the scheme name in the bound message keeps a triplet's members from passing as a pair"
        );
    }

    #[test]
    fn a_key_or_signature_of_the_wrong_length_is_refused() {
        let key = pair_key().verifying_key().as_bytes().to_vec();
        assert!(matches!(
            VerifyingKey::<Pair>::from_bytes(&key[..key.len() - 1]),
            Err(Error::LengthMismatch)
        ));
        assert!(matches!(
            VerifyingKey::<Triplet>::from_bytes(&key),
            Err(Error::LengthMismatch)
        ));
        assert!(matches!(
            Signature::<Pair>::from_bytes(&[0; Pair::SIGNATURE_BYTES + 1]),
            Err(Error::LengthMismatch)
        ));
    }

    #[test]
    fn an_invalid_ecdsa_p521_key_is_refused() {
        let key = pair_key().verifying_key().as_bytes().to_vec();
        let start = ml_dsa::VERIFYING_KEY_BYTES;

        let mut compressed_tag = key.clone();
        compressed_tag[start] = 0x02;
        assert!(
            matches!(
                VerifyingKey::<Pair>::from_bytes(&compressed_tag),
                Err(Error::InvalidVerifyingKey)
            ),
            "only the uncompressed SEC1 form is a key, so each point has one encoding"
        );

        let mut off_curve = key.clone();
        off_curve[key.len() - 1] ^= 1;
        assert!(
            matches!(
                VerifyingKey::<Pair>::from_bytes(&off_curve),
                Err(Error::InvalidVerifyingKey)
            ),
            "a point off the curve would admit an invalid-curve attack"
        );

        let mut zero = key;
        zero[start + 1..].fill(0);
        assert!(
            matches!(
                VerifyingKey::<Pair>::from_bytes(&zero),
                Err(Error::InvalidVerifyingKey)
            ),
            "(0, 0) is not on P-521"
        );
    }

    #[test]
    fn a_high_s_ecdsa_p521_signature_is_refused() {
        use core::ops::Neg;

        use p521::elliptic_curve::PrimeField;

        let key = pair_key();
        let signature = key
            .sign(&domain("umbra/test/v1/a"), b"message")
            .expect("signs");
        let start = ml_dsa::SIGNATURE_BYTES;
        let low = ecdsa::Signature::<p521::NistP521>::from_slice(&signature.as_bytes()[start..])
            .expect("a P-521 signature");
        assert!(low.normalize_s().is_none(), "signing emits the low-s form");
        let high = ecdsa::Signature::<p521::NistP521>::from_scalars(
            low.r().to_repr(),
            (*low.s()).neg().to_repr(),
        )
        .expect("n - s is in range");
        let mut bytes = signature.as_bytes().to_vec();
        bytes[start..].copy_from_slice(&high.to_bytes());
        assert_eq!(
            key.verifying_key().verify(
                &domain("umbra/test/v1/a"),
                b"message",
                &Signature::from_bytes(&bytes).expect("same length")
            ),
            Err(Error::SignatureRefused),
            "(r, n - s) also satisfies ECDSA, so accepting it would make signatures malleable"
        );
    }

    #[test]
    fn a_signature_does_not_verify_under_another_key() {
        let signature = pair_key()
            .sign(&domain("umbra/test/v1/a"), b"message")
            .expect("signs");
        let other = SigningKey::<Pair>::derive(&[0x55; Pair::SEED_BYTES]).expect("derives");
        assert_eq!(
            other
                .verifying_key()
                .verify(&domain("umbra/test/v1/a"), b"message", &signature),
            Err(Error::SignatureRefused)
        );
    }

    #[test]
    fn the_triplet_slh_dsa_member_is_pure_fips_205_sha2_256s() {
        let key = triplet_key();
        let domain = domain("umbra/test/v1/a");
        let signature = key.sign(&domain, b"message").expect("signs");
        assert_eq!(
            key.verifying_key().verify(&domain, b"message", &signature),
            Ok(())
        );
        let bound = bound_message(&domain, key.verifying_key(), b"message");
        let start = ml_dsa::SIGNATURE_BYTES;
        let member = &signature.as_bytes()[start..start + slh_dsa_sha2_256s::SIGNATURE_BYTES];
        let member_key = key
            .verifying_key()
            .member(Member::SlhDsaSha2_256s)
            .expect("a triplet has an SLH-DSA member");
        assert!(
            crate::sha2_256s::verifies(&domain, member_key, &bound, member),
            "the SLH-DSA member verifies as SLH-DSA-SHA2-256s with the domain as its context"
        );
    }

    #[test]
    fn each_member_key_is_its_slice_of_the_encoding() {
        let key = triplet_key();
        let bytes = key.verifying_key().as_bytes();
        let ml_dsa_end = ml_dsa::VERIFYING_KEY_BYTES;
        let slh_dsa_end = ml_dsa_end + slh_dsa_sha2_256s::VERIFYING_KEY_BYTES;
        assert_eq!(
            key.verifying_key().member(Member::MlDsa87),
            Some(&bytes[..ml_dsa_end])
        );
        assert_eq!(
            key.verifying_key().member(Member::SlhDsaSha2_256s),
            Some(&bytes[ml_dsa_end..slh_dsa_end])
        );
        assert_eq!(
            key.verifying_key().member(Member::EcdsaP521),
            Some(&bytes[slh_dsa_end..])
        );
        assert_eq!(
            pair_key().verifying_key().member(Member::SlhDsaSha2_256s),
            None,
            "a pair has no SLH-DSA member"
        );
    }

    #[test]
    fn a_derived_key_parses_back() {
        let key = triplet_key();
        let parsed = VerifyingKey::<Triplet>::from_bytes(key.verifying_key().as_bytes())
            .expect("a derived key passes every member check");
        assert_eq!(&parsed, key.verifying_key());
    }

    #[test]
    fn debug_output_shows_no_secret() {
        let rendered = format!("{:?}", pair_key());
        assert_eq!(
            rendered,
            "SigningKey { scheme: \"ML-DSA-87+ECDSA-P521\", secret: \"redacted\" }"
        );
    }
}
