use fips203::ml_kem_1024;
use fips203::traits::{KeyGen, SerDes};
use p521::elliptic_curve::PrimeField;
use p521::elliptic_curve::sec1::ToEncodedPoint;
use p521::{NonZeroScalar, PublicKey};
use zeroize::Zeroize;

use crate::error::{Error, Result};
use crate::members::p521_scalar;
use crate::sealing::{
    HQC_PUBLIC_KEY_BYTES, ML_KEM_PUBLIC_KEY_BYTES, P521_POINT_BYTES, RECIPIENT_PUBLIC_KEY_BYTES,
    RECIPIENT_SEED_BYTES,
};
use crate::secret::SecretBytes;

/// The KMAC256 customisation a recipient key's P-521 scalar is sampled under.
const RECIPIENT_SCALAR_CUSTOMIZATION: &str = "umbra/hybrid-crypto/v2/seal/p521-recipient";

const ML_KEM_SEED_BYTES: usize = 64;
const HQC_SEED_BYTES: usize = hqc5::params::SEED_BYTES;

/// Parses an uncompressed SEC1 P-521 point, refusing every other form, a point off the curve and
/// the identity.
pub(crate) fn p521_point(bytes: &[u8]) -> Option<PublicKey> {
    if bytes.len() != P521_POINT_BYTES || bytes[0] != 0x04 {
        return None;
    }
    PublicKey::from_sec1_bytes(bytes).ok()
}

/// The public half of a sealing key: an ML-KEM-1024 encapsulation key, an HQC-5 encapsulation key
/// and a P-521 point.
///
/// # Encoding
///
/// The ML-KEM-1024 encapsulation key ([`ML_KEM_PUBLIC_KEY_BYTES`]), the HQC-5 encapsulation key
/// ([`HQC_PUBLIC_KEY_BYTES`]), then the P-521 point in uncompressed SEC1 form
/// ([`P521_POINT_BYTES`]).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RecipientPublicKey {
    ml_kem: [u8; ML_KEM_PUBLIC_KEY_BYTES],
    hqc: Box<[u8; HQC_PUBLIC_KEY_BYTES]>,
    p521: [u8; P521_POINT_BYTES],
}

impl RecipientPublicKey {
    /// Parses a recipient public key from its encoding, described on [`RecipientPublicKey`].
    ///
    /// # Errors
    ///
    /// - [`Error::LengthMismatch`] when `bytes` is not [`RECIPIENT_PUBLIC_KEY_BYTES`] long.
    /// - [`Error::InvalidRecipientKey`] when the ML-KEM-1024 part fails FIPS 203's encapsulation
    ///   key check (section 7.2), the HQC-5 part has a padding bit set, or the P-521 part is not an
    ///   uncompressed point on the curve other than the identity.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != RECIPIENT_PUBLIC_KEY_BYTES {
            return Err(Error::LengthMismatch);
        }
        let (ml_kem_bytes, rest) = bytes.split_at(ML_KEM_PUBLIC_KEY_BYTES);
        let (hqc_bytes, p521_bytes) = rest.split_at(HQC_PUBLIC_KEY_BYTES);
        let mut ml_kem = [0u8; ML_KEM_PUBLIC_KEY_BYTES];
        ml_kem.copy_from_slice(ml_kem_bytes);
        ml_kem_1024::EncapsKey::try_from_bytes(ml_kem).map_err(|_| Error::InvalidRecipientKey)?;
        hqc5::EncapsulationKey::from_bytes(hqc_bytes).map_err(|_| Error::InvalidRecipientKey)?;
        p521_point(p521_bytes).ok_or(Error::InvalidRecipientKey)?;
        let mut hqc = Box::new([0u8; HQC_PUBLIC_KEY_BYTES]);
        hqc.copy_from_slice(hqc_bytes);
        let mut p521 = [0u8; P521_POINT_BYTES];
        p521.copy_from_slice(p521_bytes);
        Ok(Self { ml_kem, hqc, p521 })
    }

    /// Returns the key's encoding, described on [`RecipientPublicKey`].
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        [
            self.ml_kem.as_slice(),
            self.hqc.as_slice(),
            self.p521.as_slice(),
        ]
        .concat()
    }

    /// Returns the ML-KEM-1024 encapsulation key.
    #[must_use]
    pub fn ml_kem(&self) -> &[u8; ML_KEM_PUBLIC_KEY_BYTES] {
        &self.ml_kem
    }

    /// Returns the HQC-5 encapsulation key.
    #[must_use]
    pub fn hqc(&self) -> &[u8; HQC_PUBLIC_KEY_BYTES] {
        &self.hqc
    }

    /// Returns the P-521 point in uncompressed SEC1 form.
    #[must_use]
    pub fn p521(&self) -> &[u8; P521_POINT_BYTES] {
        &self.p521
    }
}

/// A sealing key that opens bodies sealed to its [`RecipientPublicKey`].
///
/// Its secret parts are zeroed on drop, and its `Debug` output shows no secret byte.
#[derive(Clone, Debug)]
pub struct RecipientKeypair {
    ml_kem_decapsulation_key: SecretBytes,
    hqc_decapsulation_key: SecretBytes,
    p521_scalar: SecretBytes,
    public_key: RecipientPublicKey,
}

impl RecipientKeypair {
    /// Derives the sealing key a [`RECIPIENT_SEED_BYTES`] seed fixes.
    ///
    /// The seed is ML-KEM-1024's `d` and `z` (32 bytes each) for FIPS 203's
    /// `ML-KEM.KeyGen_internal`, then HQC-5's `seed_kem` (32 bytes), then 64 bytes from which the
    /// P-521 scalar is sampled: the first of `KMAC256(those bytes, counter, 528, S)`, counter a byte
    /// from zero and `S` `umbra/hybrid-crypto/v2/seal/p521-recipient`, that lies in `[1, n)` once
    /// its top seven bits are cleared. The seed is the whole secret: it must come from a uniform
    /// source and never seed another key.
    ///
    /// # Examples
    ///
    /// ```
    /// use umbra_hybrid_crypto::sealing::{
    ///     RECIPIENT_PUBLIC_KEY_BYTES, RECIPIENT_SEED_BYTES, RecipientKeypair,
    /// };
    ///
    /// let keypair = RecipientKeypair::derive(&[1u8; RECIPIENT_SEED_BYTES]);
    /// assert_eq!(keypair.public_key().to_bytes().len(), RECIPIENT_PUBLIC_KEY_BYTES);
    /// ```
    #[must_use]
    pub fn derive(seed: &[u8; RECIPIENT_SEED_BYTES]) -> Self {
        let (ml_kem_seed, rest) = seed.split_at(ML_KEM_SEED_BYTES);
        let (hqc_seed, p521_seed) = rest.split_at(HQC_SEED_BYTES);

        let mut generation_seed = [0u8; 32];
        let mut rejection_seed = [0u8; 32];
        generation_seed.copy_from_slice(&ml_kem_seed[..32]);
        rejection_seed.copy_from_slice(&ml_kem_seed[32..]);
        let (ml_kem_encapsulation_key, ml_kem_decapsulation_key) =
            ml_kem_1024::KG::keygen_from_seed(generation_seed, rejection_seed);
        generation_seed.fill(0);
        rejection_seed.fill(0);

        let mut hqc_seed_array = [0u8; HQC_SEED_BYTES];
        hqc_seed_array.copy_from_slice(hqc_seed);
        let (hqc_encapsulation_key, hqc_decapsulation_key) = hqc5::keygen_derand(&hqc_seed_array);
        hqc_seed_array.fill(0);

        let mut scalar = p521_scalar::sample(p521_seed, &[], RECIPIENT_SCALAR_CUSTOMIZATION);
        let mut point = [0u8; P521_POINT_BYTES];
        point.copy_from_slice(
            PublicKey::from_secret_scalar(&scalar)
                .to_encoded_point(false)
                .as_bytes(),
        );

        let mut hqc = Box::new([0u8; HQC_PUBLIC_KEY_BYTES]);
        hqc.copy_from_slice(hqc_encapsulation_key.as_bytes());
        let p521_scalar = SecretBytes::new(scalar.to_repr().to_vec());
        scalar.zeroize();
        Self {
            ml_kem_decapsulation_key: SecretBytes::new(
                ml_kem_decapsulation_key.into_bytes().to_vec(),
            ),
            hqc_decapsulation_key: SecretBytes::new(hqc_decapsulation_key.as_bytes().to_vec()),
            p521_scalar,
            public_key: RecipientPublicKey {
                ml_kem: ml_kem_encapsulation_key.into_bytes(),
                hqc,
                p521: point,
            },
        }
    }

    /// Returns the public key senders seal to.
    #[must_use]
    pub fn public_key(&self) -> &RecipientPublicKey {
        &self.public_key
    }

    pub(crate) fn ml_kem_decapsulation_key(&self) -> &SecretBytes {
        &self.ml_kem_decapsulation_key
    }

    pub(crate) fn hqc_decapsulation_key(&self) -> hqc5::DecapsulationKey {
        hqc5::DecapsulationKey::from_bytes(self.hqc_decapsulation_key.expose())
            .expect("the key was derived at HQC-5's decapsulation key width")
    }

    pub(crate) fn p521_scalar(&self) -> NonZeroScalar {
        let mut representation = p521::FieldBytes::default();
        representation.copy_from_slice(self.p521_scalar.expose());
        let scalar = NonZeroScalar::from_repr(representation)
            .into_option()
            .expect("the scalar was sampled in [1, n)");
        representation.fill(0);
        scalar
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derivation_is_deterministic_and_each_part_takes_its_own_seed_bytes() {
        let first = RecipientKeypair::derive(&[1u8; RECIPIENT_SEED_BYTES]);
        let again = RecipientKeypair::derive(&[1u8; RECIPIENT_SEED_BYTES]);
        assert_eq!(
            first.public_key(),
            again.public_key(),
            "a seed fixes its key"
        );

        let mut p521_changed = [1u8; RECIPIENT_SEED_BYTES];
        p521_changed[RECIPIENT_SEED_BYTES - 1] = 2;
        let other = RecipientKeypair::derive(&p521_changed);
        assert_eq!(first.public_key().ml_kem(), other.public_key().ml_kem());
        assert_eq!(first.public_key().hqc(), other.public_key().hqc());
        assert_ne!(
            first.public_key().p521(),
            other.public_key().p521(),
            "the last 64 seed bytes fix the P-521 scalar"
        );

        let mut hqc_changed = [1u8; RECIPIENT_SEED_BYTES];
        hqc_changed[ML_KEM_SEED_BYTES] = 2;
        let other = RecipientKeypair::derive(&hqc_changed);
        assert_eq!(first.public_key().ml_kem(), other.public_key().ml_kem());
        assert_ne!(
            first.public_key().hqc(),
            other.public_key().hqc(),
            "the 32 bytes after ML-KEM's are HQC-5's seed_kem"
        );
        assert_eq!(first.public_key().p521(), other.public_key().p521());
    }

    #[test]
    fn a_public_key_round_trips_and_refuses_bad_lengths() {
        let public_key = RecipientKeypair::derive(&[3u8; RECIPIENT_SEED_BYTES])
            .public_key()
            .clone();
        let encoded = public_key.to_bytes();
        assert_eq!(RecipientPublicKey::from_bytes(&encoded), Ok(public_key));
        assert_eq!(
            RecipientPublicKey::from_bytes(&encoded[..encoded.len() - 1]),
            Err(Error::LengthMismatch)
        );
        assert_eq!(
            RecipientPublicKey::from_bytes(&[encoded.as_slice(), &[0]].concat()),
            Err(Error::LengthMismatch)
        );
    }

    #[test]
    fn an_ml_kem_part_outside_the_modulus_is_refused() {
        let mut encoded = RecipientKeypair::derive(&[4u8; RECIPIENT_SEED_BYTES])
            .public_key()
            .to_bytes();
        encoded[..ML_KEM_PUBLIC_KEY_BYTES].fill(0xFF);
        assert_eq!(
            RecipientPublicKey::from_bytes(&encoded),
            Err(Error::InvalidRecipientKey),
            "FIPS 203 requires every encapsulation key coefficient to be reduced modulo q"
        );
    }

    #[test]
    fn an_hqc_part_with_a_padding_bit_set_is_refused() {
        let mut encoded = RecipientKeypair::derive(&[4u8; RECIPIENT_SEED_BYTES])
            .public_key()
            .to_bytes();
        encoded[ML_KEM_PUBLIC_KEY_BYTES + HQC_PUBLIC_KEY_BYTES - 1] |= 0x80;
        assert_eq!(
            RecipientPublicKey::from_bytes(&encoded),
            Err(Error::InvalidRecipientKey),
            "the bits of s past n are zero in every HQC-5 encapsulation key"
        );
    }

    #[test]
    fn a_p521_part_that_is_no_uncompressed_curve_point_is_refused() {
        let encoded = RecipientKeypair::derive(&[4u8; RECIPIENT_SEED_BYTES])
            .public_key()
            .to_bytes();
        let start = RECIPIENT_PUBLIC_KEY_BYTES - P521_POINT_BYTES;
        let mut compressed_tag = encoded.clone();
        compressed_tag[start] = 0x03;
        let mut off_curve = encoded;
        off_curve[RECIPIENT_PUBLIC_KEY_BYTES - 1] ^= 1;
        for (case, bytes) in [
            ("compressed tag", compressed_tag),
            ("off the curve", off_curve),
        ] {
            assert_eq!(
                RecipientPublicKey::from_bytes(&bytes),
                Err(Error::InvalidRecipientKey),
                "a P-521 part {case} is refused, which shuts out invalid-curve points"
            );
        }
    }

    #[test]
    fn debug_output_redacts_the_secret_parts() {
        let rendered = format!(
            "{:?}",
            RecipientKeypair::derive(&[5u8; RECIPIENT_SEED_BYTES])
        );
        assert_eq!(
            rendered.matches("redacted").count(),
            3,
            "all three secret parts must print redacted: {rendered}"
        );
    }
}
