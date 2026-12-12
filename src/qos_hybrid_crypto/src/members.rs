use ed25519_dalek::{Signature as EdSignature, VerifyingKey};
use fips204::ml_dsa_87;
use fips204::traits::{KeyGen, SerDes, Signer as _, Verifier as _};
use slh_dsa::{
    Shake256s, Signature as SlhSignature, SigningKey as SlhSigningKey,
    VerifyingKey as SlhVerifyingKey,
};

pub(crate) mod ml_dsa {
    use super::*;

    pub(crate) const SEED_BYTES: usize = 32;
    pub(crate) const VERIFYING_KEY_BYTES: usize = ml_dsa_87::PK_LEN;
    pub(crate) const SIGNATURE_BYTES: usize = ml_dsa_87::SIG_LEN;

    pub(crate) fn derive(seed: &[u8]) -> (ml_dsa_87::PrivateKey, Vec<u8>) {
        let mut expansion_seed = [0u8; SEED_BYTES];
        expansion_seed.copy_from_slice(seed);
        let (verifying, signing) = ml_dsa_87::KG::keygen_from_seed(&expansion_seed);
        expansion_seed.fill(0);
        (signing, verifying.into_bytes().to_vec())
    }

    pub(crate) fn sign(
        key: &ml_dsa_87::PrivateKey,
        message: &[u8],
        context: &[u8],
    ) -> Option<Vec<u8>> {
        // FIPS 204 section 3.4 allows the deterministic variant; it keeps signatures reproducible
        // for the vectors and needs no randomness inside the enclave.
        key.try_sign_with_seed(&[0u8; 32], message, context)
            .ok()
            .map(|signature| signature.to_vec())
    }

    pub(crate) fn key_decodes(verifying_key: &[u8]) -> bool {
        <[u8; VERIFYING_KEY_BYTES]>::try_from(verifying_key)
            .ok()
            .and_then(|bytes| ml_dsa_87::PublicKey::try_from_bytes(bytes).ok())
            .is_some()
    }

    pub(crate) fn verifies(
        verifying_key: &[u8],
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> bool {
        let (Ok(key), Ok(signature)) = (
            <[u8; VERIFYING_KEY_BYTES]>::try_from(verifying_key),
            <[u8; SIGNATURE_BYTES]>::try_from(signature),
        ) else {
            return false;
        };
        ml_dsa_87::PublicKey::try_from_bytes(key)
            .map(|key| key.verify(message, &signature, context))
            .unwrap_or(false)
    }
}

pub(crate) mod slh_dsa_shake_256s {
    use super::*;

    const N: usize = 32;
    pub(crate) const SEED_BYTES: usize = 3 * N;
    pub(crate) const VERIFYING_KEY_BYTES: usize = 2 * N;
    pub(crate) const SIGNATURE_BYTES: usize = 29_792;

    pub(crate) fn derive(seed: &[u8]) -> (SlhSigningKey<Shake256s>, Vec<u8>) {
        let signing =
            SlhSigningKey::slh_keygen_internal(&seed[..N], &seed[N..2 * N], &seed[2 * N..3 * N]);
        let verifying: &SlhVerifyingKey<Shake256s> = signing.as_ref();
        let verifying = verifying.to_vec();
        (signing, verifying)
    }

    pub(crate) fn sign(
        key: &SlhSigningKey<Shake256s>,
        message: &[u8],
        context: &[u8],
    ) -> Option<Vec<u8>> {
        key.try_sign_with_context(message, context, None)
            .ok()
            .map(|signature| signature.to_vec())
    }

    pub(crate) fn key_decodes(verifying_key: &[u8]) -> bool {
        SlhVerifyingKey::<Shake256s>::try_from(verifying_key).is_ok()
    }

    pub(crate) fn verifies(
        verifying_key: &[u8],
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> bool {
        let (Ok(key), Ok(signature)) = (
            SlhVerifyingKey::<Shake256s>::try_from(verifying_key),
            SlhSignature::<Shake256s>::try_from(signature),
        ) else {
            return false;
        };
        key.try_verify_with_context(message, context, &signature)
            .is_ok()
    }
}

/// P-521 scalars from KMAC256 output, shared by the ECDSA member and the sealing key.
pub(crate) mod p521_scalar {
    use p521::NonZeroScalar;
    use p521::elliptic_curve::PrimeField;
    use zeroize::Zeroize;

    use crate::hash::kmac256;

    /// Length of a P-521 scalar's big-endian encoding.
    pub(crate) const SCALAR_BYTES: usize = 66;

    /// Returns the first of `KMAC256(key, data ‖ counter, 528, customization)`, counter a byte
    /// from zero, that is a scalar in `[1, n)` once its top seven bits are cleared. `n` lies within
    /// `2^260` of `2^521`, so a candidate fails with probability below `2^-260` and the result is
    /// uniform in practice.
    pub(crate) fn sample(key: &[u8], data: &[u8], customization: &str) -> NonZeroScalar {
        let mut input = Vec::with_capacity(data.len() + 1);
        input.extend_from_slice(data);
        input.push(0);
        let counter_position = data.len();
        for counter in 0..=u8::MAX {
            input[counter_position] = counter;
            let mut candidate = [0u8; SCALAR_BYTES];
            kmac256(key, &input, customization, &mut candidate);
            candidate[0] &= 0x01;
            let mut representation = p521::FieldBytes::default();
            representation.copy_from_slice(&candidate);
            let scalar = p521::Scalar::from_repr(representation)
                .into_option()
                .and_then(|scalar| NonZeroScalar::new(scalar).into_option());
            candidate.zeroize();
            representation.as_mut_slice().zeroize();
            if let Some(scalar) = scalar {
                return scalar;
            }
        }
        unreachable!("256 candidates each fail with probability below 2^-260")
    }
}

pub(crate) mod ecdsa_p521 {
    use ecdsa::hazmat::{sign_prehashed, verify_prehashed};
    use p521::elliptic_curve::PrimeField;
    use p521::elliptic_curve::sec1::ToEncodedPoint;
    use p521::{FieldBytes, NistP521, NonZeroScalar, ProjectivePoint, PublicKey};
    use zeroize::Zeroize;

    use super::p521_scalar::{SCALAR_BYTES, sample};

    type Signature = ecdsa::Signature<NistP521>;

    /// The KMAC256 customisation a signing key's scalar is sampled under.
    pub(crate) const KEY_CUSTOMIZATION: &str = "umbra/hybrid-crypto/v2/ecdsa-p521/key";
    /// The KMAC256 customisation a signature's nonce is sampled under.
    pub(crate) const NONCE_CUSTOMIZATION: &str = "umbra/hybrid-crypto/v2/ecdsa-p521/nonce";

    pub(crate) const SEED_BYTES: usize = 64;
    /// An uncompressed SEC1 point: `0x04 ‖ x ‖ y`.
    pub(crate) const VERIFYING_KEY_BYTES: usize = 1 + 2 * SCALAR_BYTES;
    /// `r ‖ s`, each big-endian.
    pub(crate) const SIGNATURE_BYTES: usize = 2 * SCALAR_BYTES;

    /// The private scalar is sampled from the seed by [`sample`]; it is zeroed on drop.
    pub(crate) struct Key(NonZeroScalar);

    impl Drop for Key {
        fn drop(&mut self) {
            self.0.zeroize();
        }
    }

    pub(crate) fn derive(seed: &[u8]) -> (Key, Vec<u8>) {
        let scalar = sample(seed, &[], KEY_CUSTOMIZATION);
        let verifying = PublicKey::from_secret_scalar(&scalar)
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        (Key(scalar), verifying)
    }

    /// A digest of at most 66 bytes as the ECDSA `z`, left-padded: its bits are the integer, so no
    /// bit is truncated against the 521-bit order. A 64-byte bound message and a 32-byte statement
    /// digest are both read whole.
    fn digest(bound: &[u8]) -> Option<FieldBytes> {
        let mut field = FieldBytes::default();
        let start = field.len().checked_sub(bound.len())?;
        field[start..].copy_from_slice(bound);
        Some(field)
    }

    /// Signs deterministically with a nonce sampled from KMAC256 keyed by the private scalar over
    /// `z`, and returns the low-`s` form, so each key and message have exactly one signature.
    /// The scalar's encoding and the nonce are zeroed before it returns.
    pub(crate) fn sign(key: &Key, bound: &[u8]) -> Option<Vec<u8>> {
        let z = digest(bound)?;
        let mut secret = key.0.to_repr();
        let mut nonce = sample(&secret, &z, NONCE_CUSTOMIZATION);
        secret.as_mut_slice().zeroize();
        let signed = sign_prehashed::<NistP521, _>(key.0.as_ref(), *nonce, &z);
        nonce.zeroize();
        let (signature, _) = signed.ok()?;
        let signature = signature.normalize_s().unwrap_or(signature);
        Some(signature.to_bytes().to_vec())
    }

    fn point(verifying_key: &[u8]) -> Option<PublicKey> {
        if verifying_key.len() != VERIFYING_KEY_BYTES || verifying_key[0] != 0x04 {
            return None;
        }
        PublicKey::from_sec1_bytes(verifying_key).ok()
    }

    pub(crate) fn key_decodes(verifying_key: &[u8]) -> bool {
        point(verifying_key).is_some()
    }

    /// Accepts only a low-`s` signature with `r` and `s` in `[1, n)`, under an uncompressed point
    /// on the curve that is not the identity.
    pub(crate) fn verifies(verifying_key: &[u8], bound: &[u8], signature: &[u8]) -> bool {
        let (Some(key), Some(z), Ok(signature)) = (
            point(verifying_key),
            digest(bound),
            Signature::from_slice(signature),
        ) else {
            return false;
        };
        if signature.normalize_s().is_some() {
            return false;
        }
        verify_prehashed::<NistP521>(&ProjectivePoint::from(*key.as_affine()), &z, &signature)
            .is_ok()
    }
}

/// Verification alone: Ed25519 signs nothing here, and stays only for the NimbusOS set signatures
/// a Warden device makes.
pub(crate) mod ed25519 {
    use super::*;

    pub(crate) const VERIFYING_KEY_BYTES: usize = 32;
    pub(crate) const SIGNATURE_BYTES: usize = 64;

    fn strict_key(verifying_key: &[u8]) -> Option<VerifyingKey> {
        let bytes = <[u8; VERIFYING_KEY_BYTES]>::try_from(verifying_key).ok()?;
        let key = VerifyingKey::from_bytes(&bytes).ok()?;
        (key.to_edwards().compress().to_bytes() == bytes && !key.is_weak()).then_some(key)
    }

    pub(crate) fn verifies(verifying_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        let (Some(key), Ok(signature)) = (
            strict_key(verifying_key),
            <[u8; SIGNATURE_BYTES]>::try_from(signature),
        ) else {
            return false;
        };
        key.verify_strict(message, &EdSignature::from_bytes(&signature))
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn cases(file: &str, fields: usize) -> Vec<Vec<String>> {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("vectors")
            .join(file);
        let text = std::fs::read_to_string(&path).expect("the vendored vector file is present");
        let cases: Vec<Vec<String>> = text
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| line.split('|').map(str::to_owned).collect())
            .collect();
        assert!(
            !cases.is_empty(),
            "{file} holds no cases, so it checks nothing"
        );
        for case in &cases {
            assert_eq!(case.len(), fields, "{file}: case {} is malformed", case[0]);
        }
        cases
    }

    fn bytes(field: &str) -> Vec<u8> {
        hex::decode(field).expect("vector fields are hex")
    }

    #[test]
    fn ecdsa_p521_verification_agrees_with_every_wycheproof_case() {
        use sha2::{Digest, Sha512};

        let mut accepted = 0;
        let mut high_s = 0;
        for case in cases("ecdsa-p521-wycheproof.txt", 6) {
            let signature = bytes(&case[5]);
            let low_s = ecdsa::Signature::<p521::NistP521>::from_slice(&signature)
                .map(|parsed| parsed.normalize_s().is_none())
                .unwrap_or(true);
            let expected = case[1] == "valid" && low_s;
            let verifies = ecdsa_p521::verifies(
                &bytes(&case[3]),
                &Sha512::digest(bytes(&case[4])),
                &signature,
            );
            assert_eq!(
                verifies, expected,
                "tcId {} ({}, {}): a valid low-s signature verifies, a valid high-s one is refused \
                 as malleable, and every invalid one is refused",
                case[0], case[1], case[2]
            );
            accepted += usize::from(verifies);
            high_s += usize::from(case[1] == "valid" && !low_s);
        }
        assert!(
            accepted > 0 && high_s > 0,
            "the cases must include accepted low-s and refused high-s signatures, or the check \
             proves nothing"
        );
    }

    #[test]
    fn slh_dsa_key_generation_matches_every_acvp_shake_256s_case() {
        for case in cases("slh-dsa-shake-256s-keygen.txt", 6) {
            let seed = [bytes(&case[1]), bytes(&case[2]), bytes(&case[3])].concat();
            let (signing, verifying) = slh_dsa_shake_256s::derive(&seed);
            assert_eq!(
                verifying,
                bytes(&case[4]),
                "tcId {}: the public key is not the one FIPS 205 derives from SK.seed, SK.prf, PK.seed",
                case[0]
            );
            assert_eq!(
                signing.to_vec(),
                bytes(&case[5]),
                "tcId {}: the private key is not the FIPS 205 encoding",
                case[0]
            );
        }
    }

    #[test]
    fn slh_dsa_deterministic_signing_matches_the_acvp_shake_256s_cases() {
        for case in cases("slh-dsa-shake-256s-siggen.txt", 6) {
            let private_key = bytes(&case[1]);
            let (signing, verifying) =
                slh_dsa_shake_256s::derive(&private_key[..slh_dsa_shake_256s::SEED_BYTES]);
            assert_eq!(
                verifying,
                bytes(&case[2]),
                "tcId {}: the seeds in the ACVP private key derive its public key",
                case[0]
            );
            let (context, message) = (bytes(&case[3]), bytes(&case[4]));
            let signature = slh_dsa_shake_256s::sign(&signing, &message, &context).expect("signs");
            assert!(
                signature == bytes(&case[5]),
                "tcId {}: the deterministic signature is not the one ACVP expects",
                case[0]
            );
            assert!(
                slh_dsa_shake_256s::verifies(&verifying, &message, &context, &signature),
                "tcId {}: the expected signature must verify under its public key",
                case[0]
            );
        }
    }

    #[test]
    fn slh_dsa_verification_agrees_with_every_selected_acvp_shake_256s_case() {
        let mut accepted = 0;
        for case in cases("slh-dsa-shake-256s-sigver.txt", 7) {
            let expected = match case[1].as_str() {
                "true" => true,
                "false" => false,
                other => panic!("tcId {}: testPassed is {other}, not a boolean", case[0]),
            };
            let verifies = slh_dsa_shake_256s::verifies(
                &bytes(&case[3]),
                &bytes(&case[5]),
                &bytes(&case[4]),
                &bytes(&case[6]),
            );
            assert_eq!(verifies, expected, "tcId {}: {}", case[0], case[2]);
            accepted += usize::from(verifies);
        }
        assert!(
            accepted > 0,
            "the selection must include a valid case, or a verifier refusing everything passes"
        );
    }
}
